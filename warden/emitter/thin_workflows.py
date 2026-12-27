"""Human-reviewable migration drafts. No published workflow or secret handoff is implied."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from warden.config import TargetRepoConfig, guard_output
from warden.onboarding import write_new


def render_thin_observer_manifest(target: TargetRepoConfig, *, warden_repo_slug: str = "OWNER/warden") -> str:
    return (
        "# 仅供评审，尚未接入远端执行服务\n"
        "schema_version: 1\n"
        "preview_only: true\n"
        f'target_id: "{target.id}"\n'
        f'control_plane_repo: "{warden_repo_slug}"\n'
        'authority_channel: "github_issues_and_discussions"\n'
        "zero_auto_merge: true\n"
        "maintainer_triggers:\n"
        f'  fix: "{target.command_prefix} <spec_sha16>"\n'
        f'  draft_rfc: "{target.draft_rfc_command} <spec_sha16>"\n'
        f'  approve_rfc: "{target.rfc_command} <rfc_sha16>"\n'
    )


def render_thin_reusable_caller_workflow(
    target: TargetRepoConfig, *, warden_repo_slug: str = "OWNER/warden", warden_pinned_sha: str = "",
) -> str:
    """Keep the full example commented, even if provided a reference. Never emit active triggers."""
    ref = warden_pinned_sha or "<reviewed-commit-sha>"
    return (
        "# 仅供评审。没有可部署的远端执行器，请勿放入 .github/workflows/。\n"
        "# 启用前需要独立复核维护者身份、冻结规格、三机隔离和最小权限。\n"
        "# permissions:\n"
        "#   contents: read\n"
        "# jobs:\n"
        "#   warden-dispatch:\n"
        f"#     uses: {warden_repo_slug}/.github/workflows/reusable-warden-coder.yml@{ref}\n"
        "#     with:\n"
        f'#       target_id: "{target.id}"\n'
    )


def render_slimming_migration_plan(target: TargetRepoConfig, slimming_audit: dict[str, Any]) -> str:
    lines = [
        f"# {target.name} 托管迁移评估草稿", "",
        f"目标 ID 为 `{target.id}`。Warden 没有修改目标仓库。", "",
        "请保留产品代码、治理文件及现有 CI。接入模板不可执行，尚未验证等价替代服务。", "",
    ]
    if not slimming_audit.get("available"):
        lines.append("尚无有效的本地检查依据。请先执行一次该项目的只读巡检。")
    elif not target.security.embedded_ops_candidates:
        lines.append("未配置需要评估的迁移路径，无法判断是否存在可迁移的脚本。")
    else:
        lines.append(f"观察时间为 {slimming_audit.get('audited_at')}。")
        if slimming_audit.get("overdue"):
            lines.append("该观察已到复查时间，请重新采集后再做决定。")
        candidates = slimming_audit.get("candidates") or []
        if candidates:
            lines.extend(["", "| 候选路径 | 文件数 | 行数 |", "| --- | ---: | ---: |"])
            for item in candidates:
                lines.append(f"| `{item['path']}` | {item['files']} | {item['lines']} |")
        else:
            lines.append("本次在配置的候选路径中未发现内嵌脚本。")
    lines.extend(["", "迁移前由维护者核对触发条件、依赖和测试覆盖，在隔离分支验证回退流程。"])
    return "\n".join(lines) + "\n"


def emit_thin_bundle(
    target: TargetRepoConfig, slimming_audit: dict[str, Any], output_dir: Path, *,
    warden_repo_slug: str = "OWNER/warden", warden_pinned_sha: str = "",
) -> dict[str, Any]:
    roots = [target.local_path] if target.local_path else []
    out = guard_output(output_dir, roots)
    drafts = {
        "warden-target.yml.example": render_thin_observer_manifest(target, warden_repo_slug=warden_repo_slug),
        "warden-ops-bridge.yml.example": render_thin_reusable_caller_workflow(
            target, warden_repo_slug=warden_repo_slug, warden_pinned_sha=warden_pinned_sha,
        ),
        "SLIMMING_MIGRATION_PLAN.md": render_slimming_migration_plan(target, slimming_audit),
    }
    paths = {guard_output(out / name, roots): content for name, content in drafts.items()}
    if any(p.exists() for p in paths):
        raise FileExistsError("Draft already exists. Choose a new output directory.")
    for path, text in paths.items():
        write_new(path, text.encode("utf-8"))
    return {"target_id": target.id, "output_dir": str(out), "files": [str(p) for p in paths], "deployable": False}
