"""Project-level ownership, evidence, dispatch and durable operator decisions."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import shutil
import time

from . import agent_cli, approvals, sources
from .registry import JOB_ID, SHA, allowed_file, bindings, checked_text, clean, digest, dump, instance, iso
from .store import JobStore, job_view


def ordinary_paths(engine):
    profile = (engine.get("test_argv") or [""])[0]
    if profile == "warden-json-parity":
        names = [p for p in engine["patch_paths"] if p.endswith(".json") and not p.endswith("package.json")]
        return names if len(names) == 1 else []
    if profile == "python3":
        return [p for p in engine["patch_paths"] if p.endswith(".py")]
    return []


class Operations:
    def __init__(self, control, *, now=time.time):
        self.control = control
        self.config = control.config
        self.instances = {tid: instance(self.config.targets[tid]) for tid in self.config.operations.get("projects", {})
                          if self.config.operations.get("enabled") and self.config.targets[tid].enabled}
        self.keys = bindings(self.config, self.instances)
        self.projects = {t: self.config.operations["projects"][t] for t in self.keys}
        self.queue = JobStore(control.store, self.keys, control.fleet.require_current, now=now,
                              notifications=self.config.operations.get("avalon"))
        self.pump = sources.SourcePump(self)

    def target(self, tid):
        if not isinstance(tid, str) or tid not in self.keys:
            raise KeyError("项目未启用 AI 运维")
        target = self.config.get_target(tid)
        if instance(target) != self.instances[tid]:
            raise ValueError("本地项目身份已变化，停止派工，请重载服务。")
        return target, self.projects[tid]

    def service(self, tid, sid):
        for spec in self.target(tid)[1]["services"]:
            if spec["id"] == sid:
                return spec
        raise KeyError("服务未登记")

    def dashboard(self, tid=None, limit=60, before=None):
        if tid is not None:
            self.target(tid)
        if (type(limit) is not int or not 1 <= limit <= 100 or
                before is not None and (type(before) is not int or not 0 < before < 2**63)):
            raise ValueError("分页参数无效")
        view = self.queue.dashboard(tid, limit, before)
        projects = []
        for name, project in self.projects.items():
            if tid is not None and name != tid:
                continue
            t = self.config.get_target(name)
            engine = project.get("engineering", {})
            services = [{k: s[k] for k in ("id", "name", "runtime", "poll_seconds", "actions")}
                        for s in project["services"]]
            projects.append(dict(id=name, name=t.name, mode=project["mode"],
                triggers=project["triggers"], github="github" in project, daily=project["daily"],
                has_source=sources.has_source(t, project),
                writer=engine.get("writer"), reviewer=engine.get("reviewer"), model=engine.get("model"),
                review_model=engine.get("review_model"), effort=engine.get("effort"),
                profile=(engine.get("test_argv") or [None])[0], paths=engine.get("patch_paths", []),
                services=services, paused=name in view["paused"], branch=t.default_branch))
        return view | {"enabled": bool(self.keys), "projects": projects, "agents": agent_cli.doctor(),
                       "avalon": bool(self.queue.notices), "operator": approvals.key_path(self.config).is_file(),
                       "platform": platform.system()}

    def doctor(self):
        view = self.dashboard(limit=1)
        return {k: view[k] for k in ("enabled", "projects", "agents", "processes", "avalon", "operator",
                                     "platform", "monthly_limit_usd", "sources", "counts")} | {
            "python": platform.python_version(), "git": bool(shutil.which("git")),
            "configuration_current": not self.control.fleet.restart_required(),
            "authentication_checked": False, "production_approval": "operator-cli-only",
        }

    def dossier(self, tid):
        target, project = self.target(tid)
        with self.queue.transaction(write=False) as (db, now):
            key = self.keys[tid]
            decisions = [dict(at=iso(r["stamp"]), decision=r["decision"], note=r["note"], job_id=r["job_id"])
                         for r in db.execute("SELECT * FROM ops_decisions WHERE binding=? ORDER BY seq DESC LIMIT 25",
                                             (key,))]
            recent = [job_view(r) for r in db.execute(
                "SELECT * FROM ops_jobs WHERE binding=? ORDER BY updated DESC LIMIT 20", (key,))]
            counts = self.queue.overdue(db, key, now)
        engine = project.get("engineering", {})
        return {"target_id": tid, "name": target.name, "brief": project["brief"], "mode": project["mode"],
                "branch": target.default_branch, "test_argv": engine.get("test_argv", []),
                "patch_paths": engine.get("patch_paths", []), "protected": "只可提出已明确登记文件的候选补丁",
                "decisions": decisions, "recent": recent, "older_than_seven_days": counts}

    def remember(self, tid, note, *, job_id="", decision="note"):
        self.target(tid)
        note = checked_text(note, "项目决策", 1200, required=True)
        if decision not in ("note", "accepted", "declined", "resolved") or (decision != "note" and not job_id):
            raise ValueError("操作不适用于此任务")
        with self.queue.transaction() as (db, now):
            if job_id:
                row = self.queue.by_id(db, job_id)
                if (row["target_id"] != tid or row["status"] in ("queued", "running", "pending_approval", "waiting")
                        or decision in ("accepted", "declined") and row["status"] not in ("ready", "diagnosed")):
                    raise ValueError("此任务尚未结束或不在当前项目中")
                if decision != "note":
                    db.execute("UPDATE ops_jobs SET status='archived',updated=? WHERE id=?", (now, job_id))
                self.queue.step(db, job_id, now, decision, note)
            db.execute("INSERT INTO ops_decisions(binding,job_id,stamp,decision,note) VALUES(?,?,?,?,?)",
                       (self.keys[tid], job_id, now, decision, note))
        return {"target_id": tid, "decision": decision, "job_id": job_id}

    def context(self, job):
        """Only human decisions and bounded historical facts are used as untrusted context."""
        tid = job["target_id"]
        with self.queue.transaction(write=False) as (db, now):
            key = self.keys[tid]
            decisions = [r[0][:300] for r in db.execute(
                "SELECT note FROM ops_decisions WHERE binding=? ORDER BY seq DESC LIMIT 4", (key,))]
            prior = [{"kind": r["kind"], "outcome": r["status"], "age_days": int((now-r["updated"])/86400)}
                     for r in db.execute("""SELECT kind,status,updated FROM ops_jobs WHERE binding=? AND id!=?
                                      AND (origin=? OR (service_id!='' AND service_id=?))
                                      ORDER BY updated DESC LIMIT 6""",
                                      (key, job["id"], job["origin"], job["service_id"]))]
        return clean(job["context"] + "\n项目档案（仅作参考）\n" + dump({
            "brief": self.projects[tid]["brief"], "decisions": decisions, "history": prior}), 10400)

    def check_scope(self, tid, kind, paths, rule=None):
        target, project = self.target(tid)
        if project["mode"] == "observe" or kind not in ("plan", "diagnose", "patch"):
            raise ValueError("该项目未授权此类工程任务")
        if kind != "diagnose" and not sources.has_source(target, project):
            raise ValueError("方案或补丁需要受信源码，请先登记本地默认分支或启用 GitHub sync_source")
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ValueError("文件范围须为数组")
        if kind != "patch":
            if paths or rule:
                raise ValueError("只读任务不可申请写入文件")
            return []
        engine = project["engineering"]
        dependency = (rule or {}).get("kind") == "dependency"
        if rule:
            if rule.get("kind") not in ("dependency", "markdown") or paths != [rule.get("file")]:
                raise ValueError("每日更新证据不匹配")
            if dependency and {k: rule.get(k) for k in ("file", "registry", "package")} not in project["dependencies"]:
                raise ValueError("依赖未明确登记")
        paths = paths or ordinary_paths(engine)
        if (project["mode"] != "patch" or not paths or len(paths) != len(set(paths))
                or not set(paths) <= set(engine["patch_paths"])
                or not all(allowed_file(target, p, dependency=dependency) for p in paths)):
            raise ValueError("候选修改必须位于项目显式授权的低风险文件内")
        profile = engine["test_argv"][0]
        if not rule and (profile == "warden-daily" or
                profile == "warden-json-parity" and (len(paths) != 1 or not paths[0].endswith(".json"))
                or profile == "python3" and any(not p.endswith(".py") for p in paths)):
            raise ValueError("选定文件与验证方式不匹配")
        return sorted(paths)

    def add(self, tid, kind, title, *, context="", accept="", paths=None, parent="", priority=60):
        if not isinstance(parent, str) or parent and not JOB_ID.fullmatch(parent):
            raise ValueError("关联方案的任务标识无效")
        title = checked_text(title, "任务标题", 160, required=True)
        context = checked_text(context, "说明", 5000)
        accept = checked_text(accept, "验收标准", 1200, required=kind == "patch")
        paths = self.check_scope(tid, kind, [] if paths is None else paths)
        if parent and kind != "patch":
            raise ValueError("方案只能关联候选补丁")
        if type(priority) is not int or not 1 <= priority <= 95:
            raise ValueError("任务优先级应为 1 至 95")
        target, project = self.target(tid)
        sha = sources.code_head(self, tid) if target.local_path or "github" in project else ""
        if not sha and kind != "diagnose":
            raise ValueError("此任务需要有源码的受信提交")
        with self.queue.transaction() as (db, now):
            if self.queue.is_paused(db, tid):
                raise ValueError("该项目已暂停")
            if parent:
                previous = self.queue.by_id(db, parent)
                if (previous["target_id"] != tid or previous["status"] not in ("diagnosed", "archived")
                        or previous["kind"] != "plan"):
                    raise ValueError("只能从已完成的同项目方案发起实施")
                if previous["status"] == "archived" and not db.execute(
                        "SELECT 1 FROM ops_decisions WHERE binding=? AND job_id=? AND decision='accepted'",
                        (self.keys[tid], parent)).fetchone():
                    raise ValueError("归档方案须有采纳记录才能继续实施")
                if previous["base_sha"] != sha:
                    raise ValueError("方案的基准已变化，请先针对当前版本重新核对方案")
                previous_result = json.loads(previous["result"])
                steps = previous_result.get("evidence", {}).get("steps", [])
                if previous_result.get("code") != "diagnosed" or not steps:
                    raise ValueError("未找到有效方案或实施步骤")
                # Preserve the approved steps alongside operator constraints, even for CLI submissions.
                plan = "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))
                context = checked_text(context + "\n经操作员选择的方案步骤（仅供参考）\n" + plan,
                                       "说明与方案步骤", 6000)
            job, created = self.queue.insert(db, now, target_id=tid, origin="manual",
                event=digest(kind, title, context, accept, paths, sha, parent), kind=kind, title=title,
                context=context, accept=accept, paths=paths, base_sha=sha, priority=priority, parent=parent)
        return job | {"created": created}

    def retry(self, job_id):
        # An explicit human request only. Never replay an action or assume that a lost receipt means failure.
        q = self.queue
        with q.transaction(write=False) as (db, _):
            row = q.by_id(db, job_id)
            manual_cancel = row["origin"] == "manual" and row["status"] == "cancelled"
            if ((not manual_cancel and (row["attempt"] < 1 or row["status"] not in ("failed", "needs_review", "waiting")))
                    or row["kind"] not in ("plan", "diagnose", "patch")):
                raise ValueError("不可重试此任务，请核对现有结果")
            tid, rule = row["target_id"], json.loads(row["rule"])
            paths = self.check_scope(tid, row["kind"], json.loads(row["paths"]), rule)
        sha = sources.code_head(self, tid) if row["base_sha"] else ""
        if sha != row["base_sha"]:
            raise ValueError("基准已变化，请重新发起任务")
        with q.transaction() as (db, now):
            if q.is_paused(db, tid) or q.by_id(db, job_id)["status"] != row["status"]:
                raise ValueError("项目或任务状态已变化")
            if row["workflow"] and db.execute("""SELECT 1 FROM ops_jobs WHERE binding=? AND workflow=?
                    AND base_sha=? AND origin='ci_recovered' AND rowid>(SELECT rowid FROM ops_jobs WHERE id=?)""",
                    (row["binding"], row["workflow"], row["base_sha"], row["id"])).fetchone():
                raise ValueError("当前版本的同一项 CI 已恢复，不可重试")
            if row["service_id"]:
                state = sources.source_state(db, self.keys[tid], "service:" + row["service_id"])
                entry = sources.source_row(db, self.keys[tid], "service:" + row["service_id"])
                if (not entry or entry["status"] != "incident" or not state.get("incident")
                        or state.get("opened") != row["incident"]):
                    raise ValueError("请核对当前活跃故障")
            if row["status"] == "waiting":
                q._end(db, row, now, "cancelled", {"summary": "已由操作员发起新的尝试。"})
            job, created = q.insert(db, now, target_id=tid, origin="retry", event=job_id, parent=job_id,
                kind=row["kind"], title=row["title"], context=row["context"], accept=row["criteria"],
                incident=row["incident"], workflow=row["workflow"],
                paths=paths, base_sha=sha, priority=row["priority"], service_id=row["service_id"], rule=rule)
        return job | {"created": created}

    def register_event(self, db, now, tid, event):
        p, binding = self.projects[tid], self.keys[tid]
        origin, sha = event["kind"], event.get("base_sha", "")
        if sha and not SHA.fullmatch(sha):
            sha = ""
        allowed = origin in p["triggers"] and p["mode"] != "observe"
        if origin == "ci_failed" and not sha:
            allowed = False
        if origin in ("incident", "issue", "pr"):
            # The incident is sufficient for a first diagnosis. No code, arbitrary URLs or logs are required.
            sha = ""
        paths, rule = [], {}
        if p["mode"] == "patch" and allowed and sha and sources.has_source(self.config.get_target(tid), p):
            if origin == "daily" and event.get("patchable"):
                paths, rule = event["paths"], event.get("rule", {})
            elif origin == "ci_failed":
                paths = ordinary_paths(p["engineering"])
        kind = "patch" if paths else "diagnose"
        if allowed:
            paths = self.check_scope(tid, kind, paths, rule)
        status = "queued" if allowed else "needs_review"
        if origin in ("ci_recovered", "commit"):
            status = "recovered" if origin == "ci_recovered" else "archived"
        priority = event.get("priority", 50)
        repeat = db.execute("""SELECT count(*),min(created) FROM ops_jobs WHERE binding=? AND origin=?
            AND created>=? AND status IN ('failed','needs_review','waiting','unknown','stale')""",
                            (binding, origin, now - 30 * 86400)).fetchone()
        priority = min(100, priority + min(12, 2 * repeat[0]) + (5 if repeat[1] and now-repeat[1] > 86400 else 0))
        evidence = dict(event.get("evidence", {}))
        if event.get("url"):
            evidence["url"] = event["url"]
        message = {"archived": "已记录默认分支变化。", "recovered": "已观察到 CI 恢复。",
                   "needs_review": "已记录，未授权自动处理或缺少受信基线。"}.get(status, "")
        # Do not turn an event flood into an unbounded number of paid model calls.
        if status == "queued" and origin in ("issue", "pr", "release", "ci_failed", "gate", "incident"):
            recent = db.execute("""SELECT COUNT(*) FROM ops_jobs WHERE binding=? AND origin=?
                   AND service_id=? AND created>=? AND (attempt>0 OR status='queued')""",
                                (binding, origin, event.get("service_id", ""), now - 3600)).fetchone()[0]
            if recent >= 10:
                status, message = "needs_review", "短时间收到大量同源变化，暂停新增自动调用。"
        workflow = str(event.get("workflow") or "")
        if origin == "ci_recovered" and sha and workflow:
            for previous in db.execute("""SELECT * FROM ops_jobs WHERE binding=? AND workflow=? AND base_sha=?
                                       AND status IN ('queued','waiting','running')""",
                                       (binding, workflow, sha)).fetchall():
                if previous["status"] == "running":
                    db.execute("UPDATE ops_jobs SET cancel=1 WHERE id=?", (previous["id"],))
                else:
                    self.queue._end(db, previous, now, "cancelled", {"summary": "同一提交的 CI 已恢复。"})
        if origin == "ci_failed" and allowed and sha:
            # Reruns on the same code do not authorize an unlimited repair loop.
            event = event | {"key": digest("ci", workflow, sha, paths)}
        job, created = self.queue.insert(
            db, now, target_id=tid, event=event["key"], origin=origin, kind=kind,
            title=event["title"], context=event.get("context", ""), base_sha=sha,
            accept="复现原始问题，验证最小修改，保持接口兼容。" if paths else "给出可验证的原因、建议和回退办法。",
            paths=paths, rule=rule, priority=priority, status=status, service_id=event.get("service_id", ""),
            workflow=workflow, incident=event["key"] if origin == "incident" else "",
            result={"summary": message, "evidence": evidence})
        return [job] if created else []

    def export(self, job_id, out):
        job = self.queue.get(job_id, include_patch=True)
        patch = job["patch"]
        if (job["status"] not in ("ready", "archived") or job["code"] != "verified" or not patch
                or hashlib.sha256(patch.encode()).hexdigest() != job["evidence"].get("patch_sha256")):
            raise ValueError("没有可导出的已验证补丁")
        dest = self.config.output_path(Path(out))
        if dest.suffix not in (".patch", ".diff"):
            raise ValueError("请使用新的 .patch 或 .diff 文件")
        with sources.pinned_source(self, job["target_id"], job["base_sha"]):
            pass
        with dest.open("xb") as f:
            f.write(patch.encode())
        return {"id": job_id, "file": str(dest), "base_sha": job["base_sha"],
                "sha256": job["evidence"]["patch_sha256"]}
