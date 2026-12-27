"""Bounded local UI API. There is deliberately no route to apply a production operation."""
from __future__ import annotations

from . import approvals
from .registry import JOB_ID


def _public_job(job):
    # A free-form title or a model summary can repeat private context verbatim.
    labels = {"diagnose": "问题分析", "plan": "实施方案", "patch": "候选修改", "action": "服务操作"}
    job["title"] = labels.get(job["kind"], "运维任务") + " · " + job["id"][:8]
    if job.get("observation") in ("open", "recovered"):
        job["title"] = "文档相对链接失效 · " + job["id"][:8]
    job["summary"] = ""
    job["paths"] = []
    for field in ("context", "accept", "patch", "evidence", "decisions"):
        job.pop(field, None)
    for step in job.get("timeline", []):
        step.pop("note", None)


def read(ops, path, qs, *, operator=False):
    if any(k not in ("target", "limit", "before") or len(v) != 1 for k, v in qs.items()):
        raise ValueError("无效的运维查询")
    target = qs.get("target", [None])[0]
    limit = int(qs.get("limit", ["60"])[0])
    before = int(qs["before"][0]) if "before" in qs else None
    if path.startswith("/api/ops/jobs/") and JOB_ID.fullmatch(job_id := path.rsplit("/", 1)[1]):
        if path != "/api/ops/jobs/" + job_id or qs:
            raise ValueError("无效的任务标识")
        job = ops.queue.get(job_id, include_patch=operator)
        ev = job.get("evidence", {})
        job["verification"] = {
            name: {k: ev[name].get(k) for k in ("profile", "cases", "failures")}
            for name in ("baseline", "candidate") if isinstance(ev.get(name), dict)
        }
        if isinstance(ev.get("review"), dict):
            job["verification"]["decision"] = ev["review"].get("decision")
        if ev.get("patch_sha256"):
            job["verification"]["sha256"] = ev["patch_sha256"]
        if not operator:
            _public_job(job)
        return job
    if path == "/api/ops/dossier" and target:
        if not operator:
            raise PermissionError()
        return ops.dossier(target)
    view = ops.dashboard(target, limit, before)
    if not operator:
        for job in view["jobs"]:
            _public_job(job)
        for project in view["projects"]:
            project["path_count"] = len(project["paths"])
            project["paths"] = []
        for source in view["sources"]:
            source["evidence"].pop("logs", None)
            source["evidence"].pop("versions", None)
    if path == "/api/ops":
        if operator:
            view["config_file"] = str(ops.config.config_path)
        return view | {"unlocked": operator}
    if path == "/api/ops/jobs":
        return {k: view[k] for k in ("jobs", "next", "counts")}
    if path == "/api/ops/agents":
        return {k: view[k] for k in ("agents", "processes")}
    if path == "/api/ops/usage":
        return {k: view[k] for k in ("usage", "month", "monthly_limit_usd")}
    if path == "/api/ops/incidents":
        return {"services": [s for s in view["sources"] if s["name"].startswith("service:")]}
    if path == "/api/ops/approvals":
        records = ops.queue.approvals(target)
        if not operator:
            for job in records["approvals"]:
                _public_job(job)
        return records
    raise KeyError("没有此运维接口")


def write(ops, path, body):
    action = path.removeprefix("/api/ops/")
    fields = {
        "unlock": set(), "pause": {"target"}, "resume": {"target"},
        "jobs": {"target", "kind", "title", "context", "accept", "paths", "parent", "priority"},
        "cancel": {"id"}, "retry": {"id"}, "reject": {"id"},
        "propose": {"target", "service", "action"},
        "resolve": {"id", "note", "decision"}, "note": {"target", "note"},
    }
    if action not in fields:
        raise KeyError("未知操作，线上操作只允许使用本地审批命令")
    if body.keys() - fields[action]:
        raise ValueError("此操作包含不支持的字段")
    if "id" in fields[action] and (not isinstance(body.get("id"), str) or not JOB_ID.fullmatch(body["id"])):
        raise ValueError("任务标识无效")
    if "target" in fields[action]:
        ops.target(body.get("target"))
    if action == "unlock":
        return {"unlocked": True}
    if action in ("pause", "resume"):
        return ops.queue.pause(body["target"], action == "pause")
    if action == "jobs":
        return ops.add(body["target"], body.get("kind"), body.get("title"), context=body.get("context", ""),
                       accept=body.get("accept", ""), paths=body.get("paths"), parent=body.get("parent", ""),
                       priority=body.get("priority", 60))
    if action == "cancel":
        return ops.queue.cancel(body["id"])
    if action == "retry":
        return ops.retry(body["id"])
    if action == "reject":
        return approvals.reject(ops, body["id"])
    if action == "propose":
        return approvals.propose(ops, body["target"], body.get("service"), body.get("action"))
    if action == "resolve":
        target = ops.queue.get(body["id"])["target_id"]
        return ops.remember(target, body.get("note"), job_id=body["id"], decision=body.get("decision", "resolved"))
    return ops.remember(body["target"], body.get("note"))
