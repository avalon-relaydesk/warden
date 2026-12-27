"""Pure maintenance decisions. No I/O, permission changes, model calls or repository writes."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from warden.config import MaintenanceProfile


REMEDIES = {
    "dlp_privacy": "先在隔离工作树核对告警文件和原因。移除敏感内容或核实资产清单后复查。",
    "workflow_supply_chain": "检查工作流权限、外部动作版本和不受信任的输入，修正后复查。",
    "license_ast_boundary": "复核独立包的许可证声明和跨包导入，再运行许可检查。",
    "sponsor_catalog": "核对目录条目、到期时间和适用阶段。变更需要人工审阅。",
    "governance_pack": "核对缺少的治理文件，确认仓库适用的必备清单。",
}
ERROR_ACTIONS = {
    "missing_path": "检查工作树是否已挂载，核对配置中的 local_path 后复查。",
    "not_git_repository": "将 local_path 指向 Git 工作树根目录，保存配置并重启。",
    "empty_repository": "该仓库尚无可检查的提交。首次提交后再检查。",
    "git_unavailable": "确认 Warden 进程可以调用本机 Git。",
    "git_timeout": "Git 读取超时。检查本机仓库和磁盘负载，恢复后复查。",
    "probe_timeout": "本轮超过时间上限。核对仓库规模和本机负载，再决定是否提高超时。",
    "unsafe_path": "检查目标路径和目录链接，确认所有检查文件都在仓库边界内。",
    "unstable_repository": "观察期间工作树有变化，等当前写入结束后复查。",
    "invalid_result": "采集证据不完整。检查观察器版本和配置后重试。",
}


def due(frame: dict[str, Any] | None, now: datetime) -> bool:
    if not frame:
        return True
    return (now < datetime.fromisoformat(frame["audited_at"])
            or now >= datetime.fromisoformat(frame["next_due_at"]))


def exit_code(frame: dict[str, Any]) -> int:
    return {"healthy": 0, "blocked": 1}.get(frame["status"], 2)


def validate_result(audit: dict[str, Any], target_id: str) -> None:
    """Reject incomplete or inconsistent scan output before it can become a baseline."""
    if not isinstance(audit, dict) or audit.get("target_id") != target_id or type(audit.get("available")) is not bool:
        raise ValueError("Invalid observation identity")
    if not audit["available"]:
        if not all(isinstance(audit.get(k), str) and audit[k] for k in ("error_code", "error")):
            raise ValueError("Missing error code")
        return
    gates = audit["gate_matrix"]
    git = audit["git"]
    if (not isinstance(git, dict) or git["stable"] is not True or type(git["clean_worktree"]) is not bool
            or not all(isinstance(git.get(k), str) and git[k] for k in ("head_sha", "instance_id"))):
        raise ValueError("Missing or unstable repository identity")
    if not isinstance(gates, list) or len({g["id"] for g in gates}) != len(gates):
        raise ValueError("Duplicate gate")
    required = set()
    for g in gates:
        if (not isinstance(g, dict) or not all(isinstance(g.get(k), str) for k in ("id", "label", "detail"))
                or not g["id"]):
            raise ValueError("Invalid gate evidence")
        if g["status"] not in {"pass", "fail", "skipped", "advisory"}:
            raise ValueError("Unknown gate status")
        if g["status"] in {"pass", "fail"}:
            required.add(g["id"])
            if g["ok"] is not (g["status"] == "pass"):
                raise ValueError("Contradictory gate status")
    summary = audit["summary"]
    passed = sum(g["status"] == "pass" for g in gates)
    if ("dlp_privacy" not in required or audit.get("read_only") is not True
            or type(summary["gates_passed"]) is not int or type(summary["gates_total"]) is not int
            or summary["gates_total"] != len(required) or summary["gates_passed"] != passed
            or summary["pre_genesis_gates_ok"] is not (passed == len(required))):
        raise ValueError("Inconsistent gate coverage")


def decide(
    audit: dict[str, Any], previous: dict[str, Any] | None, now: datetime, profile: MaintenanceProfile,
) -> dict[str, Any]:
    """Compute a new frame from the last attempt and its last valid baseline, not a pass ratio."""
    prior = previous or {}
    valid = audit["available"]
    git = audit["git"] if valid else {}
    reset = bool(valid and prior.get("instance_id") and git["instance_id"] != prior["instance_id"])
    if reset:
        prior = {}
    clock_reset = bool(prior and now < datetime.fromisoformat(prior["audited_at"]))
    before_due = not due(prior, now)
    previous_failures = set(prior.get("failed", []))
    expected = set(prior.get("expected", []))
    lost = set(prior.get("lost", []))
    passed = total = None
    failed = previous_failures
    failures = 0
    streak = 0
    interval = profile.base_hours
    reason = "建立检查基线"
    delta = {"added": [], "persisting": [], "resolved": []}
    if not valid:
        status = change = "unavailable"
        failures = int(prior.get("failure_streak", 0)) + int(not before_due or prior.get("status") != status)
        interval = min(profile.max_hours, profile.min_hours * 2 ** min(failures - 1, 10))
        reason = f"连续 {failures} 轮采集未完成，延后重试" if failures > 1 else "采集未完成，稍后重试"
        action = ERROR_ACTIONS.get(audit.get("error_code"), "核对仓库路径、Git 和文件读取权限后重试。")
        evidence = [{"id": audit.get("error_code"), "label": "无法完成巡检", "detail": audit["error"]}]
    else:
        applicable = {g["id"]: g for g in audit["gate_matrix"] if g["status"] in {"pass", "fail"}}
        passed = audit["summary"]["gates_passed"]
        total = audit["summary"]["gates_total"]
        expanded = bool(expected and set(applicable) - expected)
        lost = expected - set(applicable)
        expected.update(applicable)
        failed = {gid for gid, g in applicable.items() if not g["ok"]} | lost
        delta = {
            "added": sorted(failed - previous_failures),
            "persisting": sorted(failed & previous_failures),
            "resolved": sorted(previous_failures - failed),
        }
        evidence = [
            {"id": gid, "label": applicable[gid]["label"], "detail": applicable[gid]["detail"]}
            if gid in applicable else {"id": gid, "label": "检查范围缩小", "detail": f"之前适用的检查 {gid} 本轮缺失"}
            for gid in delta["added"] + delta["persisting"]
        ]
        if failed:
            status = "blocked"
            change = ("coverage_lost" if lost else "regressed" if delta["added"] and prior.get("last_valid_at")
                      else "new" if delta["added"] else "improving" if delta["resolved"] else "persisting")
            interval = profile.min_hours
            reason = "原有检查缺失，优先复核" if lost else "仍有阻断，优先复查"
            action = ("先核实缺失的工作流或检查配置。恢复覆盖后复查。"
                      if lost else REMEDIES.get(evidence[0]["id"], "检查阻断原因，修正后复查。"))
        else:
            status = "healthy"
            action = "按计划复查。"
            change = "unchanged"
            if reset or clock_reset:
                reason = "工作树已替换，重新建立基线" if reset else "系统时钟回拨，重置周期"
                change = "baseline"
            elif prior.get("status") == "unavailable" and not prior.get("last_valid_at"):
                reason = "采集恢复，首次建立有效基线"
                change = "baseline"
            elif prior.get("status") == "unavailable" or previous_failures:
                reason = "本轮恢复，回到常规周期"
                change = "recovered"
            elif not git["clean_worktree"]:
                uncertain = git.get("worktree_state") == "uncertain"
                reason = "无法确认工作树干净，维持常规周期" if uncertain else "工作树有未提交变更，维持常规周期"
                change = "changed"
                action = ("核对行尾转换和自定义过滤器。确认前不会延长巡检周期。"
                          if uncertain else "本次包含未提交变更。提交或清理后可再次巡检。")
            elif not prior:
                change = "baseline"
                streak = 1
            elif expanded or git["head_sha"] != prior.get("head_sha") or not prior.get("clean"):
                change = "changed"
                streak = int(not before_due)
                reason = "版本、覆盖或工作树状态变化，重计稳定轮次"
            else:
                streak = prior["stable_streak"] + int(not before_due)
                interval = min(profile.max_hours, profile.base_hours * 2 ** min(streak // profile.stable_runs, 10))
                reason = f"同一版本连续 {streak} 轮稳定" if streak else "维持常规周期"
    if not profile.adaptive:
        reason = "按配置使用固定间隔"
        interval = profile.base_hours
    next_due = now + timedelta(hours=interval)
    if before_due and status == prior.get("status"):
        # Repeated manual refreshes cannot defer a due check or manufacture a stability streak.
        next_due = min(next_due, datetime.fromisoformat(prior["next_due_at"]))
    # Carry unresolved issues across probe failures and snapshot pruning. A missing
    # observation says nothing about resolution. Avoid future dates after a clock reset.
    since = {}
    for gid in sorted(failed):
        first = prior.get("first_seen_at", {}).get(gid)
        if not first and gid in previous_failures:
            first = prior.get("last_valid_at")
        since[gid] = first if first and datetime.fromisoformat(first) <= now else now.isoformat()
    return {
        "status": status, "change": change, "audited_at": now.isoformat(),
        "last_valid_at": now.isoformat() if valid else prior.get("last_valid_at"),
        "last_healthy_at": now.isoformat() if status == "healthy" else prior.get("last_healthy_at"),
        "instance_id": git["instance_id"] if valid else prior.get("instance_id"),
        "head_sha": git["head_sha"] if valid else prior.get("head_sha"),
        "branch": git.get("branch") if valid else prior.get("branch"),
        "clean": git["clean_worktree"] if valid else None,
        "gates_passed": passed, "gates_total": total,
        "failed": sorted(failed), "first_seen_at": since, "lost": sorted(lost), "expected": sorted(expected),
        "delta": delta, "evidence": evidence, "action": action,
        "stable_streak": streak, "failure_streak": failures,
        "next_due_at": next_due.isoformat(), "interval_hours": interval, "reason": reason,
        "reset": reset, "manual_early": before_due, "clock_reset": clock_reset,
    }
