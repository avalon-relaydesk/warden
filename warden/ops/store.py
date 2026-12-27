"""Durable leases, evidence and one-use approvals. No network calls inside transactions."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import secrets
import sqlite3
import time
from typing import Callable

from warden.observer.snapshot_store import SnapshotStore
from warden.observer.worker import ConfigChanged
from .registry import clean, digest, dump, iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS ops_jobs (
    id TEXT PRIMARY KEY, target_id TEXT NOT NULL, binding TEXT NOT NULL, dedup TEXT NOT NULL,
    origin TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, context TEXT NOT NULL,
    criteria TEXT NOT NULL, base_sha TEXT NOT NULL, paths TEXT NOT NULL,
    priority INTEGER NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL DEFAULT '',
    attempt INTEGER NOT NULL DEFAULT 0, service_id TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, updated REAL NOT NULL, available REAL NOT NULL,
    owner TEXT, leased REAL, expires REAL, cancel INTEGER NOT NULL DEFAULT 0,
    result TEXT NOT NULL DEFAULT '{}', patch TEXT NOT NULL DEFAULT '', rule TEXT NOT NULL DEFAULT '{}',
    incident TEXT NOT NULL DEFAULT '', workflow TEXT NOT NULL DEFAULT '',
    parent TEXT NOT NULL DEFAULT '', UNIQUE(binding, dedup)
);
CREATE INDEX IF NOT EXISTS ops_selection ON ops_jobs(status,available,priority DESC,created);
CREATE INDEX IF NOT EXISTS ops_recent ON ops_jobs(binding,updated DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ops_running ON ops_jobs(target_id) WHERE status='running';
CREATE TABLE IF NOT EXISTS ops_trail (
    seq INTEGER PRIMARY KEY, job_id TEXT NOT NULL, stamp REAL NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ops_steps ON ops_trail(job_id,seq);
CREATE TABLE IF NOT EXISTS ops_decisions (
    seq INTEGER PRIMARY KEY, binding TEXT NOT NULL, job_id TEXT NOT NULL, stamp REAL NOT NULL,
    decision TEXT NOT NULL, note TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ops_knowledge ON ops_decisions(binding,seq DESC);
CREATE TABLE IF NOT EXISTS ops_sources (
    binding TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    summary TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '{}', evidence TEXT NOT NULL DEFAULT '{}',
    updated REAL, due REAL NOT NULL DEFAULT 0, lease TEXT, leased REAL, expires REAL,
    failures INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(binding,name)
);
CREATE TABLE IF NOT EXISTS ops_flags (
    binding TEXT PRIMARY KEY, paused INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ops_usage (
    seq INTEGER PRIMARY KEY, job_id TEXT NOT NULL, binding TEXT NOT NULL, agent TEXT NOT NULL,
    model TEXT NOT NULL, stage TEXT NOT NULL, tokens_in INTEGER, tokens_out INTEGER,
    cost_usd REAL, created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ops_usage_project ON ops_usage(binding,created DESC);
CREATE INDEX IF NOT EXISTS ops_usage_job ON ops_usage(job_id,seq);
CREATE TABLE IF NOT EXISTS ops_provider_failures (
    binding TEXT NOT NULL, job_id TEXT NOT NULL, stamp REAL NOT NULL, PRIMARY KEY(binding,job_id)
);
CREATE TABLE IF NOT EXISTS ops_outbox (
    id TEXT PRIMARY KEY, binding TEXT NOT NULL, routing TEXT NOT NULL, payload TEXT NOT NULL,
    status TEXT NOT NULL, due REAL NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
    stamp REAL NOT NULL, lease TEXT, expires REAL
);
CREATE INDEX IF NOT EXISTS ops_outbox_due ON ops_outbox(status,due);
CREATE TABLE IF NOT EXISTS ops_heartbeat (
    registry TEXT NOT NULL, role TEXT NOT NULL, instance TEXT NOT NULL,
    stamp REAL NOT NULL, status TEXT NOT NULL, PRIMARY KEY(registry,role,instance)
);
"""

LEASE = 90
STAGES = ("preparing", "diagnosing", "writing", "testing", "reviewing", "revising")
FINISHED = {"ready", "diagnosed", "failed", "needs_review", "cancelled", "unknown",
            "rejected", "expired", "succeeded", "stale", "recovered"}
NOTIFY = {"ready", "failed", "unknown", "diagnosed", "needs_review", "succeeded",
          "incident", "recovered", "waiting", "stale", "pending_approval"}
PROVIDER_FAILURES = {
    "codex_login_unavailable", "provider_key_unavailable", "agent_exit", "agent_unavailable",
    "cli_proxy_unavailable", "invalid_cli_proxy", "incomplete_agent_result", "invalid_agent_result",
    "unexpected_agent_event", "unexpected_agent_tool", "agent_credential_echo", "multiple_agent_messages",
}


def ticket() -> str:
    return secrets.token_hex(16)


def encode_result(result: dict) -> str:
    value = dump(result)
    if len(value.encode()) > 192 * 1024:
        raise ValueError("运维证据超过容量限制")
    return value


def job_view(row, *, details=False, include_patch=False) -> dict:
    found = {k: row[k] for k in ("id", "target_id", "origin", "kind", "title", "base_sha", "priority",
                                  "status", "stage", "attempt", "service_id", "parent")}
    result = json.loads(row["result"])
    observation = result.get("evidence", {}).get("observation") if isinstance(result.get("evidence"), dict) else None
    if observation in ("open", "recovered") and row["origin"] == "daily" and row["status"] == "needs_review":
        found["observation"] = observation
    found.update(created_at=iso(row["created"]), updated_at=iso(row["updated"]),
                 available_at=iso(row["available"]), summary=result.get("summary", ""),
                 code=result.get("code", ""), cancellation_requested=bool(row["cancel"]),
                 patch_size=len(row["patch"].encode()), paths=json.loads(row["paths"]))
    if row["kind"] == "action":
        found["action"] = result.get("action", "")
        found["expires_at"] = iso(result.get("deadline"))
    if details:
        found.update(context=row["context"], accept=row["criteria"], evidence=result.get("evidence", {}))
    if include_patch:
        found["patch"] = row["patch"]
    return found


class JobStore:
    def __init__(self, store: SnapshotStore, keys: dict[str, str], require_current: Callable,
                 *, now: Callable[[], float] = time.time, notifications: dict | None = None):
        self.store, self.keys, self.require_current, self.now = store, keys, require_current, now
        self.registry = digest("ops-heartbeat", keys)
        self.notices = (notifications or {}) if (notifications or {}).get("enabled") else {}
        self.placeholders = ",".join("?" for _ in keys) or "NULL"
        self.active = tuple(keys.values())
        with self.store._connect() as db:
            db.executescript(SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            columns = {r["name"] for r in db.execute("PRAGMA table_info(ops_jobs)")}
            for name, default in (("rule", "{}"), ("incident", ""), ("workflow", "")):
                if name not in columns:
                    db.execute(f"ALTER TABLE ops_jobs ADD COLUMN {name} TEXT NOT NULL DEFAULT '{default}'")

    @contextmanager
    def transaction(self, *, write: bool = True, current: bool = True):
        with self.store._connect() as db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if current:
                self.require_current()
            yield db, self.now()
            if write and current:
                self.require_current()

    def by_id(self, db, job_id):
        row = db.execute("SELECT * FROM ops_jobs WHERE id=?", (job_id,)).fetchone()
        if not row or self.keys.get(row["target_id"]) != row["binding"]:
            raise KeyError("任务不存在，或项目和规则已经改变")
        return row

    @staticmethod
    def step(db, job_id: str, now: float, status: str, note: str):
        db.execute("INSERT INTO ops_trail(job_id,stamp,status,note) VALUES(?,?,?,?)",
                   (job_id, now, status, clean(note, 400)))

    def notice(self, db, row, now: float, status: str):
        if not self.notices or status not in NOTIFY:
            return
        key = digest("notice", row["id"], status)
        event = {k: row[k] for k in ("target_id", "service_id", "kind")}
        event.update(key=key, job_id=row["id"], status=status)
        db.execute("""INSERT OR IGNORE INTO ops_outbox(id,binding,routing,payload,status,due,stamp)
                      VALUES(?,?,?,?,'pending',?,?)""",
                   (key, row["binding"], digest(self.notices), dump(event), now, now))

    def insert(self, db, now, *, target_id: str, event: str, origin: str, kind: str, title: str,
               context: str = "", accept: str = "", base_sha: str = "", paths=(), priority=50,
               status="queued", service_id="", result=None, parent="", rule=None, incident="", workflow="") -> tuple[dict, bool]:
        binding = self.keys[target_id]
        dedup = digest(target_id, origin, event)
        row = db.execute("SELECT * FROM ops_jobs WHERE binding=? AND dedup=?", (binding, dedup)).fetchone()
        if row:
            return job_view(row), False
        job_id = ticket()
        db.execute("""INSERT INTO ops_jobs(id,target_id,binding,dedup,origin,kind,title,context,criteria,
                     base_sha,paths,priority,status,service_id,created,updated,available,result,parent,rule,incident,workflow)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                   (job_id, target_id, binding, dedup, origin, kind, clean(title, 160), clean(context, 6000),
                    clean(accept, 1200), base_sha, dump(list(paths)), max(0, min(int(priority), 100)),
                    status, service_id, now, now, now, encode_result(result or {}), parent, dump(rule or {}),
                    incident, workflow))
        self.step(db, job_id, now, status, "新任务已登记" if status == "queued" else (result or {}).get("summary", "已记录"))
        row = self.by_id(db, job_id)
        self.notice(db, row, now, "incident" if origin == "incident" else status)
        return job_view(row), True

    def get(self, job_id: str, *, include_patch=False) -> dict:
        with self.transaction(write=False) as (db, now):
            row = self.by_id(db, job_id)
            job = job_view(row, details=True, include_patch=include_patch)
            job["timeline"] = [dict(at=iso(r["stamp"]), status=r["status"], note=r["note"])
                               for r in db.execute("SELECT * FROM ops_trail WHERE job_id=? ORDER BY seq", (job_id,))]
            job["usage"] = [dict(r) for r in db.execute(
                "SELECT agent,model,stage,tokens_in,tokens_out,cost_usd FROM ops_usage WHERE job_id=? ORDER BY seq",
                (job_id,))]
            job["decisions"] = [dict(at=iso(r["stamp"]), decision=r["decision"], note=r["note"])
                                for r in db.execute("SELECT * FROM ops_decisions WHERE job_id=? ORDER BY seq", (job_id,))]
            return job

    def is_paused(self, db, tid: str) -> bool:
        return db.execute("SELECT 1 FROM ops_flags WHERE binding=? AND paused=1", (self.keys[tid],)).fetchone() is not None

    @staticmethod
    def overdue(db, binding, now):
        return {r[0]: r[1] for r in db.execute("""SELECT status,COUNT(*) FROM ops_jobs
                WHERE binding=? AND created<? AND status IN ('queued','waiting','failed','needs_review',
                'ready','unknown','stale','diagnosed') GROUP BY status""", (binding, now - 7 * 86400))}

    def _set_pause(self, db, now, tid, state, note):
        key = self.keys[tid]
        db.execute("""INSERT INTO ops_flags(binding,paused,note) VALUES(?,?,?)
                      ON CONFLICT(binding) DO UPDATE SET paused=excluded.paused,note=excluded.note""",
                   (key, int(state), note))
        db.execute("DELETE FROM ops_provider_failures WHERE binding=?", (key,))
        if state:
            db.execute("UPDATE ops_jobs SET cancel=1 WHERE binding=? AND status='running' AND kind!='action'", (key,))
            for row in db.execute("SELECT * FROM ops_jobs WHERE binding=? AND status='pending_approval'",
                                  (key,)).fetchall():
                self._end(db, row, now, "cancelled", {"summary": "项目已暂停，原确认单失效。"})

    def pause(self, tid: str, state: bool) -> dict:
        with self.transaction() as (db, now):
            self._set_pause(db, now, tid, state, "操作员手动暂停。" if state else "")
        return {"target_id": tid, "paused": state}

    def _check_provider(self, db, now, row, status, code, provider_failure):
        key = row["binding"]
        if status in ("ready", "diagnosed"):
            db.execute("DELETE FROM ops_provider_failures WHERE binding=?", (key,))
            return
        if status not in ("failed", "needs_review", "waiting"):
            return
        if not (provider_failure or code in PROVIDER_FAILURES or code.startswith("agy_")):
            return
        # Count distinct jobs, never multiple credential preflight checks of the same job.
        db.execute("DELETE FROM ops_provider_failures WHERE binding=? AND stamp<?", (key, now - 3600))
        db.execute("INSERT OR REPLACE INTO ops_provider_failures(binding,job_id,stamp) VALUES(?,?,?)",
                   (key, row["id"], now))
        if db.execute("SELECT COUNT(*) FROM ops_provider_failures WHERE binding=?", (key,)).fetchone()[0] >= 3:
            note = "1 小时内有 3 个任务的模型调用或凭据检查失败。请核对执行器与授权，手动恢复派工。"
            self._set_pause(db, now, row["target_id"], True, note)
            self.step(db, row["id"], now, "paused", note)

    def cancel(self, job_id: str) -> dict:
        with self.transaction() as (db, now):
            row = self.by_id(db, job_id)
            if row["status"] == "running" and row["kind"] != "action":
                db.execute("UPDATE ops_jobs SET cancel=1 WHERE id=?", (job_id,))
                self.step(db, job_id, now, "cancelling", "已请求停止，将丢弃未验收结果。")
            elif row["status"] in {"queued", "waiting", "pending_approval"}:
                self._end(db, row, now, "cancelled", {"summary": "已取消，未执行。"})
            else:
                raise ValueError("该任务已经结束或操作已执行，不能撤销")
            return job_view(self.by_id(db, job_id))

    def _end(self, db, row, now, status: str, result: dict, *, patch="", delay=0):
        if row["kind"] == "action":
            result = json.loads(row["result"]) | result
        db.execute("""UPDATE ops_jobs SET status=?,stage='',updated=?,available=?,owner=NULL,leased=NULL,
                      expires=NULL,result=?,patch=?,cancel=0 WHERE id=?""",
                   (status, now, now + delay, encode_result(result), patch, row["id"]))
        self.step(db, row["id"], now, status, result.get("summary", ""))
        self.notice(db, row, now, status)

    def recover(self, db, now, tid=None):
        # A lost process may have started a paid call or an external action. Never replay it on assumption.
        for row in db.execute("""SELECT * FROM ops_jobs WHERE status='running' AND
                       (expires<=? OR leased>?) AND (? IS NULL OR target_id=?)""",
                              (now, now, tid, tid)).fetchall():
            if self.keys.get(row["target_id"]) == row["binding"]:
                self._end(db, row, now, "unknown", {"summary": "执行心跳中断，结果待核对，禁止自动重做。"})
            else:
                # Do not copy prior tenant data or send a notice to the new tenant.
                db.execute("""UPDATE ops_jobs SET status='unknown',updated=?,owner=NULL,
                              leased=NULL,expires=NULL WHERE id=?""", (now, row["id"]))
                self.step(db, row["id"], now, "unknown", "租约已失效，未自动重试。")
        for row in db.execute("""SELECT * FROM ops_jobs WHERE status='pending_approval'
                              AND (? IS NULL OR target_id=?)""", (tid, tid)).fetchall():
            if now >= json.loads(row["result"]).get("deadline", 0) or now < row["created"]:
                if self.keys.get(row["target_id"]) == row["binding"]:
                    self._end(db, row, now, "expired", {"summary": "审批窗口已过，请重新获取服务状态。"})
                else:
                    db.execute("UPDATE ops_jobs SET status='expired',updated=? WHERE id=?", (now, row["id"]))
                    self.step(db, row["id"], now, "expired", "旧确认单已失效。")

    def claim(self, tid: str | None = None) -> dict | None:
        with self.transaction() as (db, now):
            self.recover(db, now, tid)
            row = db.execute(f"""SELECT j.* FROM ops_jobs j WHERE j.binding IN ({self.placeholders})
                AND (? IS NULL OR j.target_id=?) AND j.status IN ('queued','waiting') AND j.available<=?
                AND j.kind IN ('diagnose','plan','patch')
                AND NOT EXISTS (SELECT 1 FROM ops_flags f WHERE f.binding=j.binding AND f.paused=1)
                AND NOT EXISTS (SELECT 1 FROM ops_sources s WHERE j.service_id!='' AND s.binding=j.binding
                    AND s.name='service:'||j.service_id AND s.status IN ('recovering','unknown','error'))
                AND NOT EXISTS (SELECT 1 FROM ops_jobs r WHERE r.target_id=j.target_id AND r.status='running')
                ORDER BY j.priority + MIN(20,CAST((?-j.created)/21600 AS INTEGER)) DESC,j.created,j.rowid LIMIT 1""",
                             (*self.active, tid, tid, now, now)).fetchone()
            if not row:
                return None
            token = ticket()
            db.execute("""UPDATE ops_jobs SET owner=?,leased=?,expires=?,status='running',stage='preparing',
                          updated=?,attempt=attempt+1 WHERE id=?""", (token, now, now + LEASE, now, row["id"]))
            self.step(db, row["id"], now, "running", "执行器已接单，正在核对项目和基准版本。")
            return job_view(self.by_id(db, row["id"]), details=True) | {
                "lease": token, "rule": json.loads(row["rule"]), "incident": row["incident"]}

    @staticmethod
    def matches(row, lease, now) -> bool:
        return (row["status"] == "running" and row["owner"] == lease
                and row["leased"] <= now < row["expires"])

    def pulse(self, job, stage: str = "") -> bool:
        with self.transaction() as (db, now):
            row = self.by_id(db, job["id"])
            if (not self.matches(row, job["lease"], now) or row["cancel"]
                    or self.is_paused(db, row["target_id"])):
                return False
            if stage in STAGES and row["stage"] != stage:
                self.step(db, row["id"], now, stage, "")
                db.execute("UPDATE ops_jobs SET stage=?,updated=? WHERE id=?", (stage, now, row["id"]))
            db.execute("UPDATE ops_jobs SET leased=?,expires=? WHERE id=?", (now, now + LEASE, row["id"]))
            return True

    @staticmethod
    def _usage(db, row, now, items):
        if not isinstance(items, list) or not items:
            return
        prior = db.execute("SELECT seq,agent,model,stage FROM ops_usage WHERE job_id=? ORDER BY seq",
                           (row["id"],)).fetchall()
        for index, u in enumerate(v for v in items[:12] if isinstance(v, dict)):
            def tokens(value):
                return value if type(value) is int and 0 <= value < 2**50 else None
            cost = u.get("cost_usd")
            if type(cost) not in (float, int) or not 0 <= cost <= 1e9 or not math.isfinite(cost):
                cost = None
            identity = (clean(str(u.get("agent") or "unknown"), 32), clean(str(u.get("model") or "unknown"), 80),
                        clean(str(u.get("stage") or "unknown"), 32))
            totals = (tokens(u.get("input_tokens")), tokens(u.get("output_tokens")), cost)
            if index < len(prior):
                seq, *initial = prior[index]
                if tuple(initial) != identity:
                    raise ValueError("调用序号与模型记录不一致")
                db.execute("""UPDATE ops_usage SET tokens_in=COALESCE(tokens_in,?),tokens_out=COALESCE(tokens_out,?),
                              cost_usd=COALESCE(cost_usd,?) WHERE seq=?""", (*totals, seq))
                continue
            db.execute("""INSERT INTO ops_usage(job_id,binding,agent,model,stage,tokens_in,tokens_out,cost_usd,created)
                          VALUES(?,?,?,?,?,?,?,?,?)""",
                       (row["id"], row["binding"], *identity, *totals, now))

    def record_usage(self, job, items):
        with self.transaction() as (db, now):
            row = self.by_id(db, job["id"])
            if not self.matches(row, job["lease"], now) or row["cancel"] or self.is_paused(db, row["target_id"]):
                return False
            self._usage(db, row, now, items)
            return True

    def finish(self, job, result: dict, *, on_finish=None) -> dict:
        with self.transaction() as (db, now):
            row = self.by_id(db, job["id"])
            if not self.matches(row, job["lease"], now):
                raise ValueError("任务租约已失效，拒绝迟到结果")
            status = result["status"]
            self._usage(db, row, now, result.get("usage", []))
            attempted = db.execute("SELECT 1 FROM ops_usage WHERE job_id=? LIMIT 1", (row["id"],)).fetchone()
            if row["cancel"] or self.is_paused(db, row["target_id"]):
                status, result = "cancelled", {"summary": "执行已取消，未接收补丁。"}
            delay = 0
            if status == "unavailable":
                # Only retry if the runner never started a model. No implicit paid fallback.
                if row["attempt"] < 4 and not attempted and not result.get("usage"):
                    status, delay = "waiting", 300 * 2 ** (row["attempt"] - 1)
                else:
                    status = "needs_review"
            if status not in {"ready", "diagnosed", "failed", "needs_review", "waiting", "cancelled",
                              "stale", "unknown"}:
                raise ValueError("错误的工程任务状态")
            final = {"summary": clean(result.get("summary", ""), 1200), "code": clean(result.get("code", ""), 80),
                     "evidence": result.get("evidence", {})}
            previous = json.loads(row["result"]).get("evidence", {})
            if previous and not row["cancel"]:
                final["evidence"].setdefault("observation", previous.get("observation", previous))
            self._end(db, row, now, status, final, patch=result.get("patch", "") if status == "ready" else "",
                      delay=delay)
            self._check_provider(db, now, row, status, final["code"], result.get("provider_failure") is True)
            if on_finish and status == "diagnosed":
                on_finish(db, now, row, result)
            return job_view(self.by_id(db, job["id"]))

    def beat(self, role, instance, status):
        with self.transaction() as (db, now):
            db.execute("DELETE FROM ops_heartbeat WHERE stamp<? OR stamp>?", (now - 86400, now))
            db.execute("""INSERT OR REPLACE INTO ops_heartbeat(registry,role,instance,stamp,status)
                          VALUES(?,?,?,?,?)""", (self.registry, role, instance, now, status))

    def approvals(self, tid=None):
        with self.transaction(write=False) as (db, now):
            slots = self.active if tid is None else (self.keys[tid],)
            ph = ",".join("?" for _ in slots) or "NULL"
            rows = db.execute(f"""SELECT * FROM ops_jobs WHERE binding IN ({ph}) AND kind='action'
                                  ORDER BY status='pending_approval' DESC,updated DESC LIMIT 100""", slots)
            return {"approvals": [job_view(r) for r in rows]}

    def dashboard(self, tid=None, limit=60, before=None) -> dict:
        with self.transaction(write=False) as (db, now):
            slots = self.active if tid is None else (self.keys[tid],)
            ph = ",".join("?" for _ in slots) or "NULL"
            counts = {r[0]: r[1] for r in db.execute(
                f"SELECT status,count(*) FROM ops_jobs WHERE binding IN ({ph}) GROUP BY status", slots)}
            rows = db.execute(f"""SELECT rowid AS cursor,* FROM ops_jobs WHERE binding IN ({ph})
                                  AND (? IS NULL OR rowid<?) ORDER BY rowid DESC LIMIT ?""",
                              (*slots, before, before, limit + 1)).fetchall()
            jobs = [job_view(r) for r in rows[:limit]]
            sources = []
            for r in db.execute(f"SELECT * FROM ops_sources WHERE binding IN ({ph}) ORDER BY name", slots):
                key = next(t for t, b in self.keys.items() if b == r["binding"])
                sources.append({"target_id": key, "name": r["name"], "status": r["status"],
                                "summary": r["summary"], "updated_at": iso(r["updated"]), "due_at": iso(r["due"]),
                                "busy": bool(r["lease"] and r["leased"] <= now < r["expires"]),
                                "evidence": json.loads(r["evidence"])})
            roles, coverage = {}, set()
            for r in db.execute("SELECT * FROM ops_heartbeat WHERE registry=? ORDER BY stamp", (self.registry,)):
                role, _, scope = r["role"].partition(":")
                if scope and (scope not in self.keys or tid and tid != scope):
                    continue
                live = 0 <= now - r["stamp"] < 90 and r["status"] != "stopped"
                if role == "worker" and live:
                    coverage.update([scope] if scope else self.keys)
                prior = roles.get(role, {})
                if prior.get("alive") and (not live or prior["state"] == "busy"):
                    continue
                roles[role] = {"state": r["status"], "at": iso(r["stamp"]), "alive": live}
            if "worker" in roles:
                roles["worker"]["covered_targets"] = sorted(coverage & ({tid} if tid else set(self.keys)))
            reasons = {r["binding"]: r["note"] for r in db.execute(
                f"SELECT binding,note FROM ops_flags WHERE paused=1 AND binding IN ({ph})", slots)}
            notes = {t: reasons[key] for t, key in self.keys.items() if key in reasons}
            mail = {r[0]: r[1] for r in db.execute(
                f"SELECT status,count(*) FROM ops_outbox WHERE binding IN ({ph}) AND routing=? GROUP BY status",
                (*slots, digest(self.notices)))}
            m = datetime.fromtimestamp(now, timezone.utc).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            uses = [dict(r) for r in db.execute(f"""SELECT j.target_id,u.agent,u.model,
                    COUNT(*) AS calls,SUM(u.tokens_in) AS input_tokens,SUM(u.tokens_out) AS output_tokens,
                    SUM(u.cost_usd) AS known_usd,COUNT(*)-COUNT(u.cost_usd) AS unknown_cost
                    FROM ops_usage u JOIN ops_jobs j ON j.id=u.job_id WHERE u.binding IN ({ph}) AND u.created>=?
                    GROUP BY j.target_id,u.agent,u.model ORDER BY j.target_id,calls DESC""", (*slots, m.timestamp()))]
            return {"counts": counts, "jobs": jobs, "next": rows[limit-1]["cursor"] if len(rows) > limit else None,
                    "sources": sources, "paused": list(notes), "pause_reasons": notes, "processes": roles, "notices": mail,
                    "usage": uses, "month": m.strftime("%Y-%m"), "monthly_limit_usd": None, "as_of": iso(now)}
