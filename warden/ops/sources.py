"""Read-only observation. Persist each cursor and its resulting work in the same transaction."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import threading

from warden.observer.worker import ConfigChanged
from . import daily, git_source, github, notify, services
from .registry import SHA, clean, digest, dump, iso
from .store import ticket


def source_row(db, binding, name):
    return db.execute("SELECT * FROM ops_sources WHERE binding=? AND name=?", (binding, name)).fetchone()


def source_state(db, binding, name):
    row = source_row(db, binding, name)
    return json.loads(row["state"]) if row else {}


def has_source(target, project):
    return bool(target.local_path or project.get("github", {}).get("sync_source"))


def code_head(ops, tid):
    target, project = ops.target(tid)
    if "github" not in project:
        return daily.local_head(target)
    with ops.queue.transaction(write=False) as (db, now):
        entry = source_row(db, ops.keys[tid], "github")
        if not entry or entry["status"] not in ("ok", "partial"):
            raise ValueError("等待一次有效的 GitHub 同步")
        state = json.loads(entry["state"])
        sha = state.get("head_sha", "")
        if not SHA.fullmatch(sha) or not state.get("repo_id"):
            raise ValueError("缺少已核实的 GitHub 提交")
        return sha


@contextmanager
def pinned_source(ops, tid, sha):
    """Fetch only a trusted default branch. Always validate again before delivering."""
    target, project = ops.target(tid)
    if not SHA.fullmatch(sha):
        raise ValueError("此任务没有有效的基准提交")
    spec = project.get("github")
    if not spec:
        if daily.local_head(target) != sha:
            raise github.GitHubError("head_changed")
        yield target, False
        if daily.local_head(target) != sha:
            raise github.GitHubError("head_changed")
        return
    with ops.queue.transaction(write=False) as (db, _):
        state = source_state(db, ops.keys[tid], "github")
    visibility = project.get("engineering", {}).get("visibility", state.get("visibility"))
    if (not state.get("repo_id") or state.get("head_sha") != sha
            or visibility != state.get("visibility") or visibility not in ("private", "public")):
        raise github.GitHubError("identity_changed")
    check = dict(expected_repo_id=state["repo_id"], expected_visibility=visibility)
    if spec["sync_source"]:
        with tempfile.TemporaryDirectory(prefix="warden-git-", dir=ops.config.state_dir) as root:
            source = git_source.prepare_source(target, spec, sha, Path(root), **check)
            yield replace(target, local_path=source), True
    else:
        if daily.local_head(target) != sha:
            raise github.GitHubError("head_changed")
        github.verify_head(target, spec, sha, **check)
        yield target, False
        if daily.local_head(target) != sha:
            raise github.GitHubError("head_changed")
    github.verify_head(target, spec, sha, **check)


def _gates(ops, tid):
    ops.control.fleet.maintain(due_only=True, target_ids=[tid], stop=ops.pump.stop)
    row, _ = ops.control.fleet.detail(tid)
    frame = row["last"] or {}
    failed = frame.get("failed", [])
    events = []
    if (failed and row["status"] == "blocked" and not row["due"] and not row["busy"]
            and frame.get("instance_id") == ops.instances[tid]):
        events.append({"key": digest("gate", [(g, frame.get("first_seen_at", {}).get(g)) for g in failed]),
                       "kind": "gate", "priority": 80, "title": "项目巡检发现阻断",
                       "context": "未通过的检查项：" + "、".join(failed)})
    return {"status": row["status"], "summary": row["action"], "events": events,
            "state": {}, "evidence": {"failed": failed, "audited_at": frame.get("audited_at"),
                                      "next_due_at": frame.get("next_due_at")}}


def _sample(ops, tid, name, previous, now):
    target, project = ops.target(tid)
    when = datetime.fromtimestamp(now, timezone.utc)
    if name == "github":
        result = github.poll(target, project[name], previous, now=when)
        result["evidence"] = {k: result[k] for k in ("head_sha", "visibility")}
        result["evidence"]["changes"] = len(result["events"])
        return result
    if name == "daily":
        sha = code_head(ops, tid)
        with pinned_source(ops, tid, sha) as (source, bare):
            return daily.inspect_commit(source, project, sha, bare=bare)
    if name == "gate":
        return _gates(ops, tid)
    service = ops.service(tid, name.split(":", 1)[1])
    result = services.probe(service, previous, now=when)
    state = result["state"]
    state.update(fingerprint=result["fingerprint"], opened=previous.get("opened", ""),
                 runtime_fingerprint=result["evidence"].get("runtime_fingerprint"))
    if result["transition"] == "opened":
        state["opened"] = ticket()
    result["evidence"].update({k: state[k] for k in ("failures", "successes", "incident")})
    return result


def _interval(project, name):
    if name == "gate":
        return 60
    if name == "daily":
        return 86400
    if name == "github":
        return project["github"]["poll_seconds"]
    return next(s["poll_seconds"] for s in project["services"] if name == "service:" + s["id"])


def _on_service(ops, db, tid, name, result, now):
    queue, binding = ops.queue, ops.keys[tid]
    sid = name.split(":", 1)[1]
    state = result["state"]
    previous = source_state(db, binding, name)
    # Even a transient change invalidates every outstanding approval.
    if (state.get("fingerprint") != previous.get("fingerprint") or not state.get("incident")
            or result["status"] != "incident"):
        for row in db.execute("""SELECT * FROM ops_jobs WHERE binding=? AND service_id=?
                              AND status='pending_approval'""", (binding, sid)).fetchall():
            queue._end(db, row, now, "stale", {"summary": "服务状态变化，原确认单已失效。"})
    transition = result.get("transition")
    if transition not in ("opened", "recovered"):
        return []
    sid_name = ops.service(tid, sid)["name"]
    if transition == "recovered":
        # No new execution after recovery, including a queued repair derived from the incident.
        for row in db.execute("""SELECT * FROM ops_jobs WHERE binding=? AND service_id=?
                              AND kind!='action' AND status IN ('queued','waiting','running')""",
                              (binding, sid)).fetchall():
            if row["status"] == "running":
                db.execute("UPDATE ops_jobs SET cancel=1 WHERE id=?", (row["id"],))
            else:
                queue._end(db, row, now, "cancelled", {"summary": "服务已经恢复，跳过待处理任务。"})
        record, created = queue.insert(
            db, now, target_id=tid, origin="recovery", event=state["opened"], kind="diagnose",
            title=f"{sid_name} 已恢复", service_id=sid, status="recovered",
            result={"summary": "连续两次复查通过。", "evidence": result["evidence"]})
        return [record] if created else []
    revision = source_state(db, binding, "github").get("head_sha", "")
    if not revision:
        revision = source_state(db, binding, "daily").get("base_sha", "")
    evidence = result["evidence"]
    return ops.register_event(db, now, tid, {
        "kind": "incident", "key": state["opened"], "service_id": sid, "priority": 100,
        "title": f"{sid_name} 连续三次健康检查失败",
        "context": dump({"health": evidence, "recent_revision": revision}),
        "evidence": evidence,
    })


def _single_legacy_link(ops, db, tid, previous, result, now):
    """Adopt only a provable one-to-one 0.3 observation. Titles are not identifiers."""
    sha = result["state"]["base_sha"]
    events = result.get("events", [])
    if ("link_issues" in previous or previous.get("base_sha") != sha or result["status"] != "attention"
            or len(events) != 1 or not events[0].get("legacy_key")):
        return {}
    event = events[0]
    row = db.execute("""SELECT * FROM ops_jobs WHERE binding=? AND target_id=? AND dedup=?
                        AND origin='daily' AND kind='diagnose' AND base_sha=? AND attempt=0
                        AND status IN ('needs_review','archived')""",
                     (ops.keys[tid], tid, digest(tid, "daily", event["legacy_key"]), sha)).fetchone()
    if not row:
        return {}
    if row["status"] == "needs_review":
        data = json.loads(row["result"])
        data.setdefault("evidence", {}).update(observation="open", latest_sha=sha,
                                                latest_line=event["line"], observations=1)
        db.execute("UPDATE ops_jobs SET result=?,updated=? WHERE id=?", (dump(data), now, row["id"]))
        ops.queue.step(db, row["id"], now, row["status"], f"已核对旧版同一提交的唯一断链 · {sha}")
    return {event["finding_id"]: {"id": row["id"], "doc": event["document"]}}


def _observed_links(ops, db, tid, previous, result, now):
    """Keep observation history and cursor in the same lease transaction as the job."""
    binding = ops.keys[tid]
    active = dict(previous.get("link_issues", {}))
    active.update(_single_legacy_link(ops, db, tid, previous, result, now))
    seen, created = {}, []
    sha = result["state"]["base_sha"]
    for event in result.get("events", []):
        key = event.get("finding_id")
        if not key:
            continue
        seen[key] = event["line"]
        prior = active.get(key)
        if not prior:
            # A genuine recurrence starts a new incident, even on a reverted SHA.
            job, = ops.register_event(db, now, tid, event | {
                "key": digest(key, ticket()),
                "evidence": {"observation": "open", "latest_sha": sha, "latest_line": seen[key], "observations": 1}})
            created.append(job)
            active[key] = {"id": job["id"], "doc": event["document"]}
    fresh = {job["id"] for job in created}
    checked = set(result.get("checked_docs", ()))
    for key, item in list(active.items()):
        recovered = key not in seen
        if item["id"] in fresh:
            continue
        if recovered:
            # An unreadable, deleted or out-of-window document is not proof of recovery.
            if result["status"] not in ("healthy", "attention") or item["doc"] not in checked:
                continue
            del active[key]
        row = db.execute("""SELECT * FROM ops_jobs WHERE binding=? AND id=? AND origin='daily'
                            AND kind='diagnose' AND status='needs_review'""",
                         (binding, item["id"])).fetchone()
        if not row:
            continue  # Respect manual archival and any independent decisions.
        response = json.loads(row["result"])
        evidence = response["evidence"]
        if not recovered and evidence["latest_sha"] == sha:
            continue
        state = "recovered" if recovered else "open"
        evidence.update(observation=state, latest_sha=sha, observations=evidence["observations"] + 1)
        if not recovered:
            evidence["latest_line"] = seen[key]
        note = "已恢复，待确认" if recovered else f"再次观察到同一断链 · 第 {seen[key]} 行"
        response["summary"] = note
        db.execute("UPDATE ops_jobs SET result=?,updated=? WHERE id=?", (dump(response), now, row["id"]))
        ops.queue.step(db, row["id"], now, row["status"], f"{note} · {sha}")
    result["state"]["link_issues"] = active
    return created


class SourcePump:
    """Short independent leases let different hosts or processes inspect distinct sources."""
    def __init__(self, ops):
        self.ops, self.queue = ops, ops.queue
        self.stop = threading.Event()
        self.thread = None
        self.instance = ticket()
        self.catalog = {}
        for tid, binding in ops.keys.items():
            target, p = ops.target(tid)
            names = ["service:" + s["id"] for s in p["services"]]
            if "github" in p:
                names.append("github")
            if target.local_path:
                names.append("gate")
            if p["daily"] and (target.local_path or p.get("github", {}).get("sync_source")):
                names.append("daily")
            for name in names:
                self.catalog[tid, name] = binding

    def due(self, tid=None, force=False):
        with self.queue.transaction(write=False) as (db, now):
            rows = {(r["binding"], r["name"]): r for r in db.execute(
                f"""SELECT binding,name,lease,leased,expires,due,status,updated FROM ops_sources
                    WHERE binding IN ({self.queue.placeholders})""", self.queue.active)}
            chosen = []
            for (target, name), binding in self.catalog.items():
                if tid and target != tid:
                    continue
                r = rows.get((binding, name))
                if r and r["lease"] and r["leased"] <= now < r["expires"]:
                    continue
                if (r and now < r["due"] and (r["status"] == "rate_limited"
                        or (not force and (r["updated"] or 0) <= now))):
                    continue
                chosen.append((target, name))
            return chosen

    def sample(self, tid, name, *, force=False):
        queue, binding = self.queue, self.catalog[tid, name]
        lease = ticket()
        with queue.transaction() as (db, now):
            db.execute("INSERT OR IGNORE INTO ops_sources(binding,name) VALUES(?,?)", (binding, name))
            row = source_row(db, binding, name)
            if ((row["lease"] and row["leased"] <= now < row["expires"])
                    or (now < row["due"] and (row["status"] == "rate_limited"
                        or (not force and (row["updated"] or 0) <= now)))):
                return None
            previous = json.loads(row["state"])
            db.execute("UPDATE ops_sources SET lease=?,leased=?,expires=? WHERE binding=? AND name=?",
                       (lease, now, now + (45 if name.startswith("service:") else 600), binding, name))
            started = now
        try:
            result = _sample(self.ops, tid, name, previous, started)
        except ConfigChanged:
            raise
        except Exception:
            # Exceptions can include tokens, local paths or remote response bodies.
            result = {"state": previous, "status": "error", "summary": "采集未完成，请检查权限、版本和数据源。"}
        with queue.transaction() as (db, now):
            row = source_row(db, binding, name)
            if row["lease"] != lease or not row["leased"] <= now < row["expires"]:
                return None
            events = []
            status, report = result["status"], clean(result["summary"], 320)
            if name == "github" and result.get("retry_seconds", 0) > 0:
                status = "rate_limited"
            if name.startswith("service:"):
                events.extend(_on_service(self.ops, db, tid, name, result, now))
            if name == "daily" and status not in {"error", "unconfigured"}:
                open_items = queue.overdue(db, binding, now)
                result.setdefault("evidence", {})["older_than_seven_days"] = open_items
                if open_items:
                    report += f" 另有 {sum(open_items.values())} 项超过七天未处理。"
                    if status == "healthy":
                        status = "attention"
            observe_links = (name == "daily" and self.ops.projects[tid]["mode"] == "observe"
                             and status in ("healthy", "attention", "partial"))
            if observe_links:
                events.extend(_observed_links(self.ops, db, tid, previous, result, now))
            for event in result.get("events", []):
                if not (observe_links and event.get("finding_id")):
                    events.extend(self.ops.register_event(db, now, tid, event))
            period = _interval(self.ops.projects[tid], name)
            failed = row["failures"] + 1 if status in ("error", "unconfigured") else 0
            if failed and not name.startswith("service:"):
                period = min(3600 if name == "daily" else max(3600, period),
                             (30 if name == "daily" else period) * 2 ** min(failed - 1, 7))
            due = max(started + period, now + result.get("retry_seconds", 0))
            db.execute("""UPDATE ops_sources SET state=?,status=?,summary=?,evidence=?,updated=?,due=?,
                          lease=NULL,leased=NULL,expires=NULL,failures=? WHERE binding=? AND name=?""",
                       (dump(result["state"]), status, report, dump(result.get("evidence", {})),
                        now, due, failed, binding, name))
            return dict(target_id=tid, name=name, status=status, summary=report, due_at=iso(due),
                        new_jobs=[j["id"] for j in events])

    def deliver(self, tid=None):
        q = self.queue
        if not q.notices:
            return False
        with q.transaction() as (db, now):
            slots = (q.keys[tid],) if tid else q.active
            ph = ",".join("?" for _ in slots) or "NULL"
            row = db.execute(f"""SELECT * FROM ops_outbox WHERE binding IN ({ph}) AND routing=?
                  AND ((status='pending' AND due<=?) OR (status='sending' AND expires<=?))
                  ORDER BY due LIMIT 1""", (*slots, digest(q.notices), now, now)).fetchone()
            if not row:
                return False
            lease = ticket()
            db.execute("""UPDATE ops_outbox SET status='sending',attempt=attempt+1,lease=?,expires=?
                          WHERE id=?""", (lease, now + 60, row["id"]))
        try:
            ok = notify.send_notice(q.notices, json.loads(row["payload"]))["ok"]
        except Exception:
            ok = False
        with q.transaction() as (db, now):
            status = "sent" if ok else "failed" if row["attempt"] >= 4 else "pending"
            db.execute("""UPDATE ops_outbox SET status=?,due=?,stamp=?,lease=NULL,expires=NULL
                          WHERE id=? AND lease=?""",
                       (status, now + 60 * 2 ** min(row["attempt"], 5), now, row["id"], lease))
        return True

    def tick(self, tid=None, force=False):
        if tid is not None:
            self.ops.target(tid)
        with self.queue.transaction() as (db, now):
            self.queue.recover(db, now, tid)
        results = []
        with ThreadPoolExecutor(max_workers=6, thread_name_prefix="tick") as pool:
            due = self.due(tid, force)
            for daily_phase in (False, True):
                work = [pool.submit(self.sample, t, n, force=force) for t, n in due if (n == "daily") == daily_phase]
                for future in work:
                    if result := future.result():
                        results.append(result)
        self.deliver(tid)
        return results

    def run(self):
        active = {}
        try:
            with (ThreadPoolExecutor(max_workers=6, thread_name_prefix="health") as checks,
                  ThreadPoolExecutor(max_workers=3, thread_name_prefix="sync") as sync):
                while not self.stop.is_set():
                    failed = False
                    for key, future in list(active.items()):
                        if future.done():
                            del active[key]
                            try:
                                future.result()
                            except ConfigChanged:
                                return
                            except Exception:
                                failed = True
                    self.queue.beat("scheduler", self.instance, "degraded" if failed else "running")
                    with self.queue.transaction() as (db, now):
                        self.queue.recover(db, now)
                    for tid, name in self.due():
                        if (tid, name) in active or (name == "daily" and (tid, "github") in active):
                            continue
                        pool = checks if name.startswith("service:") else sync
                        active[tid, name] = pool.submit(self.sample, tid, name)
                    if self.queue.notices and "mail" not in active:
                        active["mail"] = sync.submit(self.deliver)
                    self.stop.wait(3)
        except ConfigChanged:
            return
        finally:
            if not self.ops.control.fleet.restart_required():
                self.queue.beat("scheduler", self.instance, "stopped")

    def start(self):
        if not self.ops.keys:
            raise ValueError("请先在 control_plane.operations 中启用项目")
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()
        self.thread = threading.Thread(target=self.run, daemon=True, name="warden-scheduler")
        self.thread.start()

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(5)
