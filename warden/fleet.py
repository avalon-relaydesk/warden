"""Read models and explicit local maintenance. No GitHub or ledger dependencies."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime, timezone
import json
import sqlite3
from threading import Event
import time
from typing import Any

from warden.config import TargetRepoConfig, WardenConfig
from warden.identity import audit_key, deny_list_key, registry_key, schedule_key
from warden.maintenance import decide, due, exit_code, validate_result
from warden.observer.snapshot_store import InspectionBusy, LeaseLost, SnapshotStore
from warden.observer.worker import ConfigChanged, ScanCancelled, run_probe


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _failure(target: TargetRepoConfig, code: str, message: str) -> dict[str, Any]:
    return {
        "available": False, "target_id": target.id, "name": target.name, "repo_slug": target.repo_slug,
        "read_only": True, "data_source": "live_local_scan", "error_code": code, "error": message,
    }


def _project(target: TargetRepoConfig, cache: dict, now: datetime) -> dict:
    last = cache.get("frame")
    if not target.enabled:
        status, action = "disabled", "项目已停用，不执行巡检。"
    elif not last:
        status = "unscanned" if cache["binding"] == "empty" else "stale"
        action = ("执行首次巡检，建立项目基线。" if status == "unscanned"
                  else "旧记录与当前身份或规则不匹配，需重新巡检。")
    else:
        status, action = last["status"], last["action"]
    is_due = target.enabled and due(last, now)
    if last and status == "healthy" and is_due:
        action = "上次通过，已到复查时间。"
    return {
        "id": target.id, "name": target.name, "repo_slug": target.repo_slug, "enabled": target.enabled,
        "status": status, "binding": cache.get("binding"), "busy": cache.get("busy", False),
        "due": is_due, "action": action, "last": last, "history": cache.get("history", []),
    }


def _rank(project: dict) -> tuple:
    status = project["status"]
    order = {"blocked": 0, "unavailable": 1, "stale": 2, "unscanned": 2, "healthy": 3, "disabled": 5}
    last = project["last"] or {}
    return (order[status], not project["due"], last.get("next_due_at", ""), project["id"])


class Fleet:
    def __init__(self, config: WardenConfig, store: SnapshotStore, *,
                 clock: Callable[[], datetime] = utc_now, probe: Callable = run_probe):
        self.config = config
        self.store = store
        self.clock = clock
        self.probe = probe
        self._changed = Event()
        self._deny_key = deny_list_key()
        self.schedule = schedule_key(config)
        self.keys = {tid: audit_key(t, config) for tid, t in config.targets.items() if t.enabled}

    def restart_required(self) -> bool:
        try:
            changed = self._deny_key != deny_list_key() or not self.config.unchanged()
        except ValueError:
            changed = True
        if changed:
            self._changed.set()
        return self._changed.is_set()

    def require_current(self) -> None:
        if self.restart_required():
            raise ConfigChanged()

    def summary(self) -> dict[str, Any]:
        now = self.clock()
        rows = self.store.observations(self.keys, now, schedule=self.schedule)
        projects = sorted((_project(t, rows.get(t.id, {}), now) for t in self.config.targets.values()), key=_rank)
        counts = Counter(p["status"] for p in projects)
        counts.update({
            "total": len(projects), "enabled": len(self.keys), "due": sum(p["due"] for p in projects),
            "busy": sum(p["busy"] for p in projects),
        })
        restart = self.restart_required()
        if restart:
            health = "restart_required"
        elif not self.keys:
            health = "no_enabled_targets"
        elif counts["unavailable"]:
            health = "unavailable"
        elif counts["blocked"]:
            health = "blocked"
        elif counts["due"]:
            health = "pending"
        else:
            health = "healthy"
        return {
            "generated_at": now.isoformat(), "source": "local_cache", "restart_required": restart,
            "fleet_health": health, "projects": projects, "maintenance": asdict(self.config.maintenance),
            "counts": {k: counts[k] for k in ("total", "enabled", "healthy", "blocked", "unavailable",
                                               "disabled", "unscanned", "stale", "due", "busy")},
        }

    def detail(self, target_id: str) -> tuple[dict, dict | None]:
        target = self.config.get_target(target_id)
        now = self.clock()
        row = self.store.observations({target_id: self.keys[target_id]}, now, with_audit=True,
                                      schedule=self.schedule)[target_id]
        return _project(target, row, now), row["audit"]

    def _run_probe(self, target: TargetRepoConfig, stop: Event | None) -> dict:
        try:
            audit = self.probe(self.config, target, stop)
            validate_result(audit, target.id)
            json.dumps(audit, allow_nan=False)
            return audit
        except ConfigChanged:
            self._changed.set()
            raise
        except ScanCancelled:
            raise
        except TimeoutError:
            return _failure(target, "probe_timeout", "巡检超时，已停止本轮采集。")
        except (ValueError, TypeError, KeyError):
            return _failure(target, "invalid_result", "采集结果不完整，无法判断门禁状态。")
        except Exception:
            # Do not persist exception strings. They can include content from untrusted files.
            return _failure(target, "probe_error", "本地采集未完成，未获得有效结果。")

    def inspect(self, target_id: str, *, due_only: bool = False, stop: Event | None = None) -> dict | None:
        self.require_current()
        target = self.config.get_target(target_id)
        policy = self.config.maintenance
        claim = self.store.claim(target_id, self.keys[target_id], self.clock, due_only=due_only,
                                 ttl_seconds=policy.timeout_seconds + 30, schedule=self.schedule)
        if not claim:
            return None
        try:
            self.require_current()
            if stop and stop.is_set():
                raise ScanCancelled()
            start = time.monotonic()
            audit = self._run_probe(target, stop)
            self.require_current()
            if stop and stop.is_set():
                raise ScanCancelled()
            now = self.clock()
            audit = {**audit, "audited_at": now.isoformat()}
            frame = decide(audit, claim.previous, now, policy)
            frame["schedule"] = self.schedule
            frame["duration_ms"] = round((time.monotonic() - start) * 1000)
            def assert_current() -> None:
                self.require_current()
                if stop and stop.is_set():
                    raise ScanCancelled()

            frame = self.store.publish(claim, audit, frame, now, event_key=registry_key(target),
                                       retention=policy.retention, clock=self.clock, before_commit=assert_current)
        except BaseException:
            self.store.release(claim)
            raise
        return {**audit, "snapshot_id": frame["snapshot_id"], "maintenance": frame, "exit_code": exit_code(frame)}

    def maintain(
        self, *, due_only: bool = False, target_ids: list[str] | None = None, stop: Event | None = None,
    ) -> dict:
        """Run once, sequentially. A bad repository cannot consume the rest of the batch."""
        self.require_current()
        if target_ids is not None:
            for tid in target_ids:
                self.config.get_target(tid)
        projects = self.summary()["projects"]
        selected = set(target_ids) if target_ids is not None else set(self.config.targets)
        results = []
        executed = 0
        enabled = 0
        for project in projects:
            tid = project["id"]
            if tid not in selected:
                continue
            if stop and stop.is_set():
                raise ScanCancelled()
            record = {"target_id": tid, "exit_code": 0}
            results.append(record)
            if not project["enabled"]:
                record["execution_status"] = "disabled"
                continue
            enabled += 1
            # Read-only fast path for a quiet watch round. Recheck the current time
            # because an earlier project may have run across this one's deadline.
            # Projects eligible to run must still pass the transactional due check.
            if due_only and not project["busy"] and not due(project["last"], self.clock()):
                record["execution_status"] = "not_due"
                continue
            try:
                audit = self.inspect(tid, due_only=due_only, stop=stop)
            except (ScanCancelled, ConfigChanged):
                raise
            except InspectionBusy:
                record.update(execution_status="busy", exit_code=2)
            except LeaseLost:
                record.update(execution_status="expired", exit_code=2)
            except (sqlite3.Error, OSError):
                record.update(execution_status="storage_error", exit_code=2)
            else:
                if audit is None:
                    record.update(execution_status="not_due")
                else:
                    executed += 1
                    frame = audit["maintenance"]
                    record.update(execution_status="completed", status=frame["status"],
                                  exit_code=audit["exit_code"], snapshot_id=audit["snapshot_id"],
                                  change=frame["change"], delta=frame["delta"], action=frame["action"],
                                  next_due_at=frame["next_due_at"], reason=frame["reason"])
                    if not audit["available"]:
                        record["error_code"] = audit["error_code"]
        code = max(r["exit_code"] for r in results) if enabled else 2
        execution = ("no_enabled_targets" if not enabled else "incomplete" if code == 2
                     else "completed" if executed else "no_op")
        summary = self.summary()
        return {
            "execution_status": execution, "executed": executed, "due_only": due_only, "results": results,
            "exit_code": code, "fleet_health": summary["fleet_health"], "counts": summary["counts"],
            "completed_at": summary["generated_at"],
        }
