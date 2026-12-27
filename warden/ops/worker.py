"""Disposable agent sessions, lease renewal and independent checks before accepting a receipt."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import threading

from warden.engine.patch_check import parse_patch
from warden.observer.worker import ConfigChanged
from . import engineering, github, sources
from .isolation import RunnerError
from .registry import digest
from .runtime import ordinary_paths
from .store import ticket


def _github_status(code):
    stale = {"head_changed", "visibility_changed", "identity_changed", "repository_changed",
             "default_branch_mismatch", "repository_mismatch", "invalid_head"}
    return "stale" if code in stale else "unavailable"


def verified(job, result):
    """A model message, a green test alone, or an approval without a diff cannot create a deliverable."""
    try:
        evidence, patch = result["evidence"], result["patch"]
        files, errors = parse_patch(patch)
        touched = {f.path for f in files}
        attempts = evidence["attempts"]
        before, after = evidence["baseline"], evidence["candidate"]
        checks = ("profile", "suite", "cases")
        sha = hashlib.sha256(patch.encode()).hexdigest()
        return (job["kind"] == "patch" and result["code"] == "verified"
                and job["base_sha"] == evidence["base_sha"] and bool(job["base_sha"])
                and 1 <= len(attempts) <= 2 and len(patch.encode()) <= 64 * 1024
                and not errors and bool(touched) and touched <= set(job["paths"])
                and all(f.operation == "modify" for f in files)
                and sha == evidence["patch_sha256"] == attempts[-1]["patch_sha256"]
                and attempts[-1]["gate"]["ok"] is True and set(attempts[-1]["gate"]["touched_files"]) == touched
                and after == attempts[-1]["candidate"] and before["cases"] >= before["failures"] > 0
                and all(before[k] == after[k] for k in checks) and after["failures"] == 0
                and evidence["review"] == attempts[-1]["review"] and evidence["review"]["decision"] == "approve")
    except (TypeError, AttributeError, IndexError, KeyError, ValueError):
        return False


class Worker:
    def __init__(self, ops, *, stop=None):
        self.ops, self.queue = ops, ops.queue
        self.stop = stop or threading.Event()
        self.instance = ticket()

    def _run(self, job, cancelled, progress):
        ops, tid = self.ops, job["target_id"]
        target, project = ops.target(tid)
        settings = project["engineering"]
        if job["service_id"]:
            with self.queue.transaction(write=False) as (db, _):
                entry = sources.source_row(db, ops.keys[tid], "service:" + job["service_id"])
                if (entry and entry["status"] in ("recovering", "unknown", "error") and job["incident"]
                        and json.loads(entry["state"]).get("opened") == job["incident"]):
                    return {"status": "unavailable", "code": "incident_pending",
                            "summary": "服务正在复查，等待确认当前故障是否已恢复。"}
                if (not entry or entry["status"] != "incident" or not job["incident"]
                        or json.loads(entry["state"]).get("opened") != job["incident"]):
                    return {"status": "stale", "code": "incident_changed", "summary": "故障已恢复或状态变化。"}
        rule = job["rule"]
        ops.check_scope(tid, job["kind"], job["paths"], rule)
        scoped = dict(job, context=ops.context(job))
        # User-supplied issue/PR descriptions never grant additional source or execution access.
        fileless = job["kind"] == "diagnose" and (
            not job["base_sha"] or job["origin"] in ("issue", "pr") or not sources.has_source(target, project))

        def on_usage(items):
            return not cancelled.is_set() and self.queue.record_usage(job, items)

        result = {}
        try:
            if fileless:
                if "github" in project:
                    # A fileless task still must not use private account login for a public repository.
                    with self.queue.transaction(write=False) as (db, _):
                        state = sources.source_state(db, ops.keys[tid], "github")
                    if not state.get("head_sha") or not state.get("repo_id"):
                        raise github.GitHubError("identity_changed")
                    github.verify_head(target, project["github"], job["base_sha"] or state["head_sha"],
                                       expected_visibility=settings["visibility"], expected_repo_id=state["repo_id"])
                target = replace(target, local_path=None)
                settings = dict(settings, context_paths=[], test_paths=[], test_argv=[], patch_paths=[])
                result = engineering.run_job(target, settings, scoped, stop=cancelled, progress=progress,
                                             on_usage=on_usage)
            else:
                with sources.pinned_source(ops, tid, job["base_sha"]) as (source, _):
                    result = engineering.run_job(source, settings, scoped, stop=cancelled, progress=progress,
                                                 daily_check=rule or None, on_usage=on_usage)
        except github.GitHubError as exc:
            return dict(status=_github_status(exc.code), usage=result.get("usage", []),
                        summary="无法核实受信分支、可见性或仓库身份，未接收补丁。", code=exc.code)
        except (ValueError, OSError):
            return dict(status="needs_review", code="source_unverified", usage=result.get("usage", []),
                        summary="提交或本地来源无法核实，已停止。")
        if result["status"] == "ready":
            if not verified(job, result):
                return dict(status="needs_review", code="incomplete_evidence", usage=result.get("usage", []),
                            summary="补丁、复现结果或独立审查证据不完整，未接收。")
            result["evidence"]["rollback"] = "尚未写入项目。可直接丢弃候选补丁。合并后应单独回退获批变更。"
        return result

    def _incident_repair(self, db, now, row, result):
        if row["origin"] != "incident" or result["status"] != "diagnosed":
            return
        tid, sid = row["target_id"], row["service_id"]
        project = self.ops.projects[tid]
        if (project["mode"] != "patch" or "incident" not in project["triggers"]
                or not sources.has_source(self.ops.config.get_target(tid), project)):
            return
        binding = self.ops.keys[tid]
        service = sources.source_state(db, binding, "service:" + sid)
        if (sources.source_row(db, binding, "service:" + sid)["status"] != "incident"
                or not service.get("incident") or row["dedup"] != digest(tid, "incident", service.get("opened"))):
            return
        # A failure cannot authorize a broader scope. The same pinned baseline is tried at most once.
        sha = (sources.source_state(db, binding, "github").get("head_sha") or
               sources.source_state(db, binding, "daily").get("base_sha"))
        paths = ordinary_paths(project["engineering"])
        if not sha or not paths:
            return
        self.ops.check_scope(tid, "patch", paths)
        self.queue.insert(db, now, target_id=tid, origin="repair", event=digest(sha, paths), kind="patch",
            title=row["title"] + " · 尝试复现", context=row["context"] + "\n诊断建议（待验证）\n" + result["summary"],
            accept="仅针对已复现问题提交最小候选修复。禁止任何线上操作。", service_id=sid,
            paths=paths, base_sha=sha, priority=95, parent=row["id"], incident=row["incident"])

    def once(self, tid=None):
        if tid is not None:
            self.ops.target(tid)
        if self.stop.is_set():
            return None
        job = self.queue.claim(tid)
        if not job:
            return None
        role = "worker:" + tid if tid else "worker"
        cancelled, finished = threading.Event(), threading.Event()

        def progress(stage):
            target, project = self.ops.target(job["target_id"])
            if self.stop.is_set() or not self.queue.pulse(job, stage):
                cancelled.set()
                return
            if stage in ("diagnosing", "writing", "revising", "reviewing") and "github" in project:
                with self.queue.transaction(write=False) as (db, _):
                    source = sources.source_state(db, self.ops.keys[target.id], "github")
                if not source.get("repo_id") or not source.get("head_sha"):
                    raise RunnerError("identity_changed", "stale")
                try:
                    github.verify_head(target, project["github"], job["base_sha"] or source["head_sha"],
                                       expected_visibility=project["engineering"]["visibility"],
                                       expected_repo_id=source["repo_id"])
                except github.GitHubError as exc:
                    raise RunnerError(exc.code, _github_status(exc.code)) from None
                if not self.queue.pulse(job):
                    cancelled.set()

        def heartbeat():
            elapsed = 0
            while not finished.wait(0.5):
                if self.stop.is_set():
                    cancelled.set()
                    return
                elapsed += 1
                if elapsed >= 10:
                    elapsed = 0
                    try:
                        progress("")
                        self.queue.beat(role, self.instance, "busy")
                    except Exception:
                        cancelled.set()
                        return

        monitor = threading.Thread(target=heartbeat, daemon=True, name="warden-job-heartbeat")
        monitor.start()
        try:
            self.queue.beat(role, self.instance, "busy")
            try:
                result = self._run(job, cancelled, progress)
            except ConfigChanged:
                raise
            except Exception:
                result = {"status": "unknown", "code": "worker_interrupted",
                          "summary": "执行器未完成核验，未接收补丁，不会自动重试。"}
            if self.stop.is_set() and result["status"] not in ("unknown", "failed"):
                result = {"status": "cancelled", "summary": "执行器已停止，未接收补丁。",
                          "usage": result.get("usage", [])}
            self.ops.target(job["target_id"])
            return self.queue.finish(job, result, on_finish=self._incident_repair)
        finally:
            finished.set()
            monitor.join(5)

    def run(self, tid=None, *, once=False):
        if not self.ops.keys:
            raise ValueError("请先启用至少一个运维项目")
        if tid is not None:
            self.ops.target(tid)
        role = "worker:" + tid if tid else "worker"
        try:
            while not self.stop.is_set():
                self.queue.beat(role, self.instance, "idle")
                job = self.once(tid)
                if once:
                    return job
                if not job:
                    self.stop.wait(3)
        finally:
            if not self.ops.control.fleet.restart_required():
                self.queue.beat(role, self.instance, "stopped")
