"""Human-only operator boundary. An AI response, notification or a URL cannot approve an action."""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat

from . import services
from .registry import digest, iso
from .sources import source_row
from .store import job_view, ticket

_KEY = re.compile(r"[a-zA-Z0-9_-]{43,100}")


def key_path(config) -> Path:
    return config.output_path(config.state_dir / "operator.key")


def initialize(config):
    """Create a local operator key without putting it into log output or command arguments."""
    path = key_path(config)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(secrets.token_urlsafe(36).encode("ascii") + b"\n")
    return {"created": True, "key_file": str(path)}


def authorized(config, supplied):
    if not isinstance(supplied, str) or not _KEY.fullmatch(supplied):
        return False
    try:
        with key_path(config).open("rb") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 110 or
                    (os.name == "posix" and info.st_mode & 0o077)):
                return False
            return hmac.compare_digest(f.read(111).strip(), supplied.encode("ascii"))
    except (ValueError, OSError):
        return False


def _current(ops, db, now, tid, spec):
    if ops.queue.is_paused(db, tid):
        raise ValueError("该项目已暂停")
    entry = source_row(db, ops.keys[tid], "service:" + spec["id"])
    if (not entry or entry["status"] != "incident" or entry["lease"]
            or not 0 <= now - entry["updated"] <= spec["poll_seconds"] * 2):
        raise ValueError("需要当前仍在持续的故障及近期观测证据")
    state = json.loads(entry["state"])
    if (not state.get("incident") or not state.get("opened") or not state.get("fingerprint")
            or not state.get("runtime_fingerprint")):
        raise ValueError("缺少当前故障标识")
    return digest(state["opened"], state["fingerprint"]), state["runtime_fingerprint"]


def propose(ops, tid, sid, action):
    q, spec = ops.queue, ops.service(tid, sid)
    if action not in spec["actions"]:
        raise ValueError("未登记此固定操作")
    with q.transaction(write=False) as (db, now):
        previous, runtime = _current(ops, db, now, tid, spec)
    proposal = services.propose_action(spec, action)
    with q.transaction() as (db, now):
        q.recover(db, now, tid)
        if (proposal["runtime_fingerprint"] != runtime
                or (previous, runtime) != _current(ops, db, now, tid, spec)):
            raise ValueError("提议期间服务状态已变化")
        other = db.execute("""SELECT * FROM ops_jobs WHERE target_id=? AND service_id=? AND kind='action'
            AND (status IN ('running','unknown') OR status='pending_approval' AND binding=?)""",
                           (tid, sid, ops.keys[tid])).fetchone()
        if other:
            raise ValueError("同一服务已有待确认、执行中或回执不明的操作，请先复核")
        # The approval binds one incident, a specific preset, a short validity period and a fresh nonce.
        nonce, deadline = ticket(), now + 600
        fingerprint = digest("approve", ops.keys[tid], sid, action, proposal, previous, nonce, deadline)
        evidence = {"fingerprint": fingerprint, "preset": proposal["preset"], "deadline": iso(deadline),
                    "service_fingerprint": proposal["fingerprint"]}
        result = dict(action=action, deadline=deadline, observation=previous,
                      summary=proposal["summary"], evidence=evidence)
        job, _ = q.insert(db, now, target_id=tid, event=nonce, origin="operator", kind="action",
                          service_id=sid, title=proposal["summary"], result=result, priority=100,
                          status="pending_approval")
        return job | {"evidence": evidence}


def reject(ops, job_id):
    q = ops.queue
    with q.transaction() as (db, now):
        q.recover(db, now, q.by_id(db, job_id)["target_id"])
        row = q.by_id(db, job_id)
        if row["kind"] != "action" or row["status"] != "pending_approval":
            raise ValueError("没有可拒绝的确认单")
        q._end(db, row, now, "rejected", json.loads(row["result"]) | {"summary": "操作员已拒绝，未执行。"})
        return job_view(q.by_id(db, job_id))


def approve(ops, job_id, fingerprint, token):
    """Only the local operator CLI calls this method. Consume before crossing the process boundary."""
    if not authorized(ops.config, token):
        raise PermissionError("操作员身份验证失败")
    q, lease = ops.queue, ticket()
    with q.transaction(write=False) as (db, now):
        row = q.by_id(db, job_id)
        result = json.loads(row["result"])
        if (row["kind"] != "action" or row["status"] != "pending_approval"
                or not row["created"] <= now < result.get("deadline", 0)
                or not isinstance(fingerprint, str) or not re.fullmatch("[0-9a-f]{64}", fingerprint)
                or not hmac.compare_digest(result["evidence"]["fingerprint"], fingerprint)):
            raise ValueError("确认单或操作指纹无效")
    if not ops.pump.sample(row["target_id"], "service:" + row["service_id"], force=True):
        raise ValueError("尚未取得最新服务状态，请稍后再试")
    with q.transaction() as (db, now):
        q.recover(db, now, row["target_id"])
        row = q.by_id(db, job_id)
        if row["kind"] != "action" or row["status"] != "pending_approval":
            raise ValueError("确认单已失效或已使用")
        result = json.loads(row["result"])
        evidence, action = result["evidence"], result["action"]
        if (not isinstance(fingerprint, str) or not re.fullmatch("[0-9a-f]{64}", fingerprint)
                or not hmac.compare_digest(evidence["fingerprint"], fingerprint)):
            raise ValueError("操作确认指纹不匹配")
        tid, sid = row["target_id"], row["service_id"]
        spec = ops.service(tid, sid)
        if result["observation"] != _current(ops, db, now, tid, spec)[0] or action not in spec["actions"]:
            raise ValueError("服务状态或权限已变化")
        if db.execute("SELECT 1 FROM ops_jobs WHERE target_id=? AND status='running'", (tid,)).fetchone():
            raise ValueError("请等待该项目当前任务结束")
        db.execute("""UPDATE ops_jobs SET owner=?, leased=?, expires=?, updated=?, attempt=attempt+1,
                      status='running',stage='applying' WHERE id=?""", (lease, now, now + 180, now, job_id))
        q.step(db, job_id, now, "approved", "操作员已核对指纹并使用一次性确认。")
    try:
        q.require_current()
        reply = services.execute_action(spec, action, evidence["service_fingerprint"])
        status = "succeeded" if reply["ok"] else "unknown" if reply.get("uncertain") else "stale"
        summary = reply["summary"]
    except Exception:
        status, summary = "unknown", "未收到确定的操作结果，请人工核对。"
    with q.transaction() as (db, now):
        row = q.by_id(db, job_id)
        if not q.matches(row, lease, now):
            raise ValueError("回执已超时，请人工核对，禁止自动重试")
        q._end(db, row, now, status, result | {"summary": summary})
        db.execute("UPDATE ops_sources SET due=? WHERE binding=? AND name=?",
                   (now, ops.keys[tid], "service:" + sid))
    # Recheck even after an uncertain response. This can never authorize a second action.
    ops.pump.sample(tid, "service:" + sid, force=True)
    return q.get(job_id)
