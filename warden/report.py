"""A local review brief from one read model, without repository, ledger or network access."""
from __future__ import annotations

from datetime import datetime, timezone

_GATES = {
    "dlp_privacy": "隐私与资产", "workflow_supply_chain": "工作流", "license_ast_boundary": "许可边界",
    "sponsor_catalog": "赞助目录", "governance_pack": "治理文件",
}
_STATUS = {
    "blocked": "阻断", "unavailable": "未完成采集", "stale": "需重建基线",
    "unscanned": "首次巡检", "healthy": "上次通过", "disabled": "停用",
}


def _utc(stamp: str) -> str:
    return datetime.fromisoformat(stamp).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")


def _issue(gid: str, frame: dict) -> str:
    label = _GATES.get(gid, "其他门禁")
    if gid in frame["lost"]:
        label += "（覆盖缺失）"
    since = frame.get("first_seen_at", {}).get(gid)
    return f"{label}，最早记录于 {_utc(since)}" if since else label


def render_report(summary: dict) -> str:
    """Only include registered IDs and controlled status text. Omit paths and raw finding details."""
    c = summary["counts"]
    out = [
        "# Warden 巡检简报", "",
        f"本地快照汇总于 {_utc(summary['generated_at'])} UTC，以下时间均为 UTC。",
        f"共 {c['total']} 个项目，已启用 {c['enabled']} 个。阻断 {c['blocked']} 个，采集未完成 "
        f"{c['unavailable']} 个，待复查 {c['due']} 个，正在巡检 {c['busy']} 个。",
    ]
    if summary["restart_required"]:
        out += ["", "**配置已变更或不可读，以下仅为旧记录。请重启 Warden 后复核。**"]
    if not c["enabled"]:
        out += ["", "没有启用的项目，当前无可用巡检结论。"]
    groups = {label: [] for label in ("优先处理", "到期与待建基线", "按计划复查", "已停用")}
    for p in summary["projects"]:
        f = p["last"]
        state = p["status"]
        if not p["enabled"]:
            groups["已停用"].append(f"- `{p['id']}`")
            continue
        group = ("优先处理" if state in ("blocked", "unavailable") else
                 "到期与待建基线" if p["due"] else "按计划复查")
        lines = groups[group]
        title = f"- `{p['id']}` · {_STATUS[state]}"
        if f:
            if f["gates_total"] is not None:
                title += f" · 适用项 {f['gates_passed']}/{f['gates_total']}"
            title += f" · 采集于 {_utc(f['audited_at'])}"
            title += " · 已到复查时间" if p["due"] else f" · 下次 {_utc(f['next_due_at'])}"
        if p["busy"]:
            title += " · 新一轮进行中"
        lines.append(title)
        if f:
            if f["failed"]:
                label = "上次阻断尚未确认解决" if state == "unavailable" else "待处理"
                lines.append(f"  - {label} · " + "、".join(_issue(gid, f) for gid in f["failed"]))
            if f["delta"]["resolved"]:
                lines.append("  - 本轮解决 · " + "、".join(_GATES.get(g, "其他门禁") for g in f["delta"]["resolved"]))
            if state != "healthy" or not f["clean"]:
                lines.append("  - " + f["reason"] + "。")
        if state != "healthy" or p["due"] or (f and not f["clean"]):
            lines.append("  - " + p["action"])
    for heading, entries in groups.items():
        if entries:
            out += ["", "## " + heading, "", *entries]
    out += ["", "本简报只汇总已有本地记录。首次公开条件及远端 CI 需另行核实。"]
    return "\n".join(out) + "\n"
