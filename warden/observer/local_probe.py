"""Strictly read-only local repository deep-audit observer for Warden.

Never writes, stages, or mutates any file in the observed target repository.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
from urllib import parse

from warden.config import TargetRepoConfig, _strip_inline_comment, parse_yaml_subset
from warden.engine.dlp import MAX_BYTES, display_value, scan_repository
from warden.engine.genesis import LEGACY_TAG_PATTERNS
from warden.engine.license_boundary import check_license_boundaries
from warden.engine.policy import classify_path
from warden.repo_io import (
    ObservationError, checked_files, checked_path, checked_root, git_attributes, git_bytes,
    git_directory, index_stats, read_file,
)


_SHA40_RE = re.compile(r"@[0-9a-fA-F]{40}$")
_UNTRUSTED_RUN_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review|head_commit)\."
    r"(?:title|body|head\.ref|head\.label|message)\s*\}\}"
)
_FLOW_TOKEN = re.compile(r"""(?:'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[\[\]{},:]|[^\[\]{},:'"]+)""")
_YAML_KEY = re.compile(r"""(?:([a-zA-Z0-9_.-]+)|'([a-zA-Z0-9_.-]+)'|"([a-zA-Z0-9_.-]+)"):(?:\s+|$)""")


def _flow_json(value: str) -> str:
    """Convert one-line flow maps/lists of simple scalars to strict JSON."""
    if value[-1] != {"[": "]", "{": "}"}[value[0]]:
        raise ValueError
    parts = []
    end = 0
    for match in _FLOW_TOKEN.finditer(value):
        if match.start() != end:
            raise ValueError
        end = match.end()
        token = match.group().strip()
        if not token:
            continue
        if token[0] in "&*!":
            raise ValueError
        if token[0] == "'":
            parts.append(json.dumps(token[1:-1].replace("''", "'")))
        elif token[0] in '[]{},:"':
            parts.append(token)
        else:
            parts.append(json.dumps(token))
    if end != len(value):
        raise ValueError
    return "".join(parts)


def _workflow_document(text: str) -> dict[str, Any]:
    """Actions subset: block maps/lists, simple inline collections, | and > scalars.

    Reuse the config parser for indentation, key uniqueness and strict JSON.
    Tags, anchors, aliases, ambiguous values and richer YAML need human review.
    """
    lines = text.splitlines()
    normalized: list[str] = []
    i = 0
    while i < len(lines):
        raw = _strip_inline_comment(lines[i])
        i += 1
        if not raw or (raw == "---" and not normalized):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        body = raw[indent:]
        if body == "-":
            normalized.append(raw)
            continue
        item = body.startswith("- ")
        if item:
            body = body[2:]
        key = _YAML_KEY.match(body)
        if not key and not item:
            raise ValueError
        prefix = " " * indent + ("- " if item else "")
        if key:
            prefix += next(k for k in key.groups() if k) + ": "
            body = body[key.end():]
        if body.startswith(("!", "&", "*", "\t", " ")):
            raise ValueError
        if body.startswith(("|", ">")):
            if body not in {"|", "|-", "|+", ">", ">-", ">+"}:
                raise ValueError
            # For "- run: |" the key is indented two spaces past the dash.
            # Its sibling env/with block must never become part of the script.
            key_indent = indent + (2 if item else 0)
            start = i
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith(" " * (key_indent + 1))):
                i += 1
            body = json.dumps(("\n" if body[0] == "|" else " ").join(lines[start:i]))
        elif body.startswith(("[", "{")):
            body = _flow_json(body)
        elif body.startswith(("'", '"')) and (len(body) == 1 or body[-1] != body[0]):
            raise ValueError
        normalized.append(prefix + body)
    doc = parse_yaml_subset("\n".join(normalized))
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        raise ValueError
    return doc


def _workflow_facts(text: str) -> tuple[list[str], list[str], bool, bool, list[str]]:
    doc = _workflow_document(text)
    events = doc.get("on")
    if isinstance(events, str):
        events = [events]
    if not isinstance(events, (dict, list)) or not events or not all(isinstance(e, str) for e in events):
        raise ValueError
    schedules = events.get("schedule", []) if isinstance(events, dict) else []
    if not isinstance(schedules, list) or any(
        not isinstance(s, dict) or not isinstance(s.get("cron"), str) for s in schedules
    ):
        raise ValueError
    permissions = doc.get("permissions")
    top_perms = permissions == "read-all" or (
        isinstance(permissions, dict) and all(v in ("read", "write", "none") for v in permissions.values())
    )
    refs: list[str] = []
    scripts: list[str] = []
    for job in doc["jobs"].values():
        if not isinstance(job, dict) or ("uses" in job) == ("steps" in job):
            raise ValueError
        steps = job.get("steps", [job])
        if not isinstance(steps, list):
            raise ValueError
        for step in steps:
            if not isinstance(step, dict) or ("uses" in step) == ("run" in step):
                raise ValueError
            value = step.get("uses", step.get("run"))
            if not isinstance(value, str) or not value.strip():
                raise ValueError
            (refs if "uses" in step else scripts).append(value)
    return refs, scripts, "pull_request_target" in events, top_perms, [s["cron"] for s in schedules]


def _git_text(repo: Path, *args: str) -> str:
    return git_bytes(repo, *args).decode("utf-8").rstrip("\r\n")


def audit_workflows_dir(repo_root: Path, *, candidates: frozenset[str] | None = None) -> dict[str, Any]:
    wf_dir = checked_path(repo_root, ".github/workflows")
    if not wf_dir.is_dir():
        return {
            "ok": False,
            "workflow_count": 0,
            "pinned_uses_count": 0,
            "unpinned_uses": [],
            "prt_checkout_violations": [],
            "run_injection_violations": [],
            "missing_top_permissions": [],
            "manual_review": [],
            "windows_firewall_workflows": [],
            "scheduled_workflows": [],
            "workflows": [],
        }

    workflows: list[dict[str, Any]] = []
    pinned_uses_total = 0
    unpinned_uses: list[str] = []
    prt_checkout_violations: list[str] = []
    run_injection_violations: list[str] = []
    missing_top_permissions: list[str] = []
    manual_review: list[str] = []
    windows_firewall_workflows: list[str] = []
    scheduled_workflows: list[dict[str, Any]] = []

    prefix = ".github/workflows/"
    entries = wf_dir.iterdir() if candidates is None else (
        repo_root / name for name in candidates if name.startswith(prefix) and "/" not in name[len(prefix):]
    )
    for entry in sorted(entries):
        if entry.suffix.lower() not in {".yml", ".yaml"}:
            continue
        yml = checked_path(wf_dir, entry.name)
        name = display_value(yml.name)
        content = read_file(yml)
        try:
            uses_refs, scripts, has_prt, has_top_perms, schedules = _workflow_facts(content.decode("utf-8-sig"))
        except (ValueError, RecursionError):
            manual_review.append(name)
            workflows.append({
                "name": name, "manual_review": True, "uses_pinned": 0, "uses_unpinned": 0,
                "pull_request_target": None, "zero_checkout_ok": None, "top_permissions_ok": None,
                "run_interpolation_ok": None, "windows_firewall_verified": None, "crons": [],
            })
            continue
        wf_unpinned: list[str] = []
        wf_pinned = 0
        for ref in uses_refs:
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            if _SHA40_RE.search(ref) and not ref.endswith("@" + "0" * 40):
                wf_pinned += 1
            else:
                wf_unpinned.append(f"{name}: unpinned action")

        pinned_uses_total += wf_pinned
        unpinned_uses.extend(wf_unpinned)

        has_checkout = any(ref.casefold().startswith("actions/checkout@") for ref in uses_refs)
        prt_violation = has_prt and has_checkout
        if prt_violation:
            prt_checkout_violations.append(name)

        wf_inj = any(_UNTRUSTED_RUN_EXPR_RE.search(script) for script in scripts)
        if wf_inj:
            run_injection_violations.append(name)

        if not has_top_perms:
            missing_top_permissions.append(name)

        is_win_release = "windows" in yml.name.lower() and "release" in yml.name.lower()
        text = "\n".join(scripts)
        has_win_fw = (
            "Set-NetFirewallProfile" in text
            and "DefaultOutboundAction" in text
            and "Block" in text
            and "Runner.Worker.exe" in text
        )
        if is_win_release:
            windows_firewall_workflows.append(
                f"{name}:{'PASS' if has_win_fw else 'MISSING_DEFAULT_DENY_FIREWALL'}"
            )

        crons = [c if re.fullmatch(r"[0-9*/,\- ]{1,96}", c) else "[已隐藏]" for c in schedules]
        if crons:
            scheduled_workflows.append({"workflow": name, "crons": crons})

        workflows.append({
            "name": name,
            "manual_review": False,
            "uses_pinned": wf_pinned,
            "uses_unpinned": len(wf_unpinned),
            "pull_request_target": has_prt,
            "zero_checkout_ok": not prt_violation,
            "top_permissions_ok": has_top_perms,
            "run_interpolation_ok": not wf_inj,
            "windows_firewall_verified": has_win_fw if is_win_release else None,
            "crons": crons,
        })

    win_fw_ok = all(item.endswith(":PASS") for item in windows_firewall_workflows)
    ok = (
        len(workflows) > 0
        and not unpinned_uses
        and not prt_checkout_violations
        and not run_injection_violations
        and not missing_top_permissions
        and not manual_review
        and win_fw_ok
    )
    return {
        "ok": ok,
        "workflow_count": len(workflows),
        "pinned_uses_count": pinned_uses_total,
        "unpinned_uses": unpinned_uses,
        "prt_checkout_violations": prt_checkout_violations,
        "run_injection_violations": run_injection_violations,
        "missing_top_permissions": missing_top_permissions,
        "manual_review": manual_review,
        "windows_firewall_workflows": windows_firewall_workflows,
        "scheduled_workflows": scheduled_workflows,
        "workflows": workflows,
    }


def audit_sponsor_catalog(
    repo_root: Path, target: TargetRepoConfig, *,
    candidates: frozenset[str] | None = None, now: datetime | None = None,
) -> dict[str, Any]:
    sp = target.sponsors
    if not sp.catalog_path:
        return {"enabled": False, "ok": True, "providers": [], "violations": []}
    cat_path = checked_path(repo_root, sp.catalog_path)
    if (candidates is not None and sp.catalog_path not in candidates) or not cat_path.is_file():
        return {
            "enabled": True,
            "ok": False,
            "catalog_path": sp.catalog_path,
            "providers": [],
            "violations": [f"Catalog file not found: {sp.catalog_path}"],
        }

    try:
        data = json.loads(read_file(cat_path).decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {
            "enabled": True,
            "ok": False,
            "catalog_path": sp.catalog_path,
            "providers": [],
            "violations": ["Malformed catalog JSON"],
        }

    providers = data.get("providers") if isinstance(data, dict) else None
    if not isinstance(providers, list):
        return {
            "enabled": True,
            "ok": False,
            "catalog_path": sp.catalog_path,
            "providers": [],
            "violations": ["Catalog missing 'providers' array"],
        }

    violations: list[str] = []
    stage = sp.stage
    if data.get("stage", stage) != stage:
        violations.append("Catalog stage does not match the configured stage")
    is_stage0 = stage == "stage_0_official_direct_only"
    summaries: list[dict[str, Any]] = []
    observed_at = now or datetime.now(timezone.utc)

    for item in providers:
        if not isinstance(item, dict):
            violations.append("Non-object provider entry")
            continue
        pid = display_value(str(item.get("id") or "unknown"))
        tier = display_value(str(item.get("tier") or ""))
        sponsored = bool(item.get("sponsored", False))
        affiliate_url = item.get("affiliate_url")
        direct_url = str(item.get("direct_url") or "")
        priv_mode = display_value(str(item.get("recommended_privacy_mode") or ""))
        expires_at = item.get("expires_at")

        if tier not in {"class_a", "class_b"}:
            violations.append(f"{pid}: invalid tier {tier!r} (only class_a/class_b permitted)")
        if is_stage0:
            if tier != "class_a":
                violations.append(f"{pid}: Stage 0 permits Class A official direct only (got {tier})")
            if sponsored:
                violations.append(f"{pid}: Stage 0 forbids sponsored=true")
            if affiliate_url is not None:
                violations.append(f"{pid}: Stage 0 forbids affiliate_url")
        else:
            if sponsored or affiliate_url or tier == "class_b":
                try:
                    expiry = datetime.fromisoformat(expires_at) if isinstance(expires_at, str) else None
                    if expiry is None or expiry.utcoffset() is None:
                        raise ValueError
                    remaining = expiry.astimezone(timezone.utc) - observed_at
                except (ValueError, OverflowError):
                    violations.append(f"{pid}: expires_at requires a valid timestamp with timezone")
                else:
                    if remaining <= timedelta(0):
                        violations.append(f"{pid}: sponsored/Class B entry has expired")
                    elif remaining > timedelta(days=sp.max_sponsor_ttl_days):
                        violations.append(f"{pid}: remaining validity exceeds {sp.max_sponsor_ttl_days} days")
            if affiliate_url and not direct_url:
                violations.append(f"{pid}: Affiliate entry missing equal-prominence direct_url")

        if priv_mode == "mask" or priv_mode not in {"none", "redact", "block"}:
            violations.append(f"{pid}: forbidden recommended_privacy_mode {priv_mode!r} (never default to mask)")

        try:
            parsed_direct = parse.urlsplit(direct_url)
            valid_direct = parsed_direct.scheme == "https" and parsed_direct.hostname and "@" not in parsed_direct.netloc
        except ValueError:
            valid_direct = False
        if not valid_direct:
            violations.append(f"{pid}: direct_url must be valid HTTPS")

        summaries.append({
            "id": pid,
            "name": display_value(str(item.get("name") or pid)),
            "tier": tier,
            "sponsored": sponsored,
            "affiliate_url": "[已隐藏]" if affiliate_url else None,
            "direct_url": display_value("https://" + parsed_direct.hostname) if valid_direct else None,
            "api_format": display_value(str(item.get("api_format") or "")),
            "recommended_privacy_mode": priv_mode,
            "expires_at": display_value(str(expires_at)) if expires_at else None,
        })

    return {
        "enabled": True,
        "ok": not violations,
        "catalog_path": sp.catalog_path,
        "catalog_version": display_value(str(data.get("catalog_version") or "")),
        "stage": stage,
        "expiry_check": (None if is_stage0 else
                         f"从巡检时刻算起，剩余有效期不得超过 {sp.max_sponsor_ttl_days} 天。未核验签发时的总期限。"),
        "provider_count": len(summaries),
        "providers": summaries,
        "revocation_public_key_configured": len(sp.revocation_public_key_hex) == 64,
        "revocation_domain_prefix": sp.revocation_domain_prefix.strip(),
        "violations": violations,
    }


def audit_path_layers(
    repo_root: Path, target: TargetRepoConfig, *, tracked: list[str] | None = None,
) -> dict[str, Any]:
    files = tracked if tracked is not None else [
        os.fsdecode(p) for p in git_bytes(repo_root, "ls-files", "-z").split(b"\0") if p
    ]
    counts = {
        "layer_c_constitutional": 0,
        "layer_c_core": 0,
        "layer_a": 0,
        "layer_b": 0,
    }
    samples: dict[str, list[str]] = {k: [] for k in counts}
    for rel in files:
        layer = classify_path(rel, target.policy)
        counts[layer] = counts.get(layer, 0) + 1
        if len(samples[layer]) < 8:
            samples[layer].append(display_value(rel))

    total = max(1, len(files))
    protected_pct = round(((counts["layer_c_constitutional"] + counts["layer_c_core"]) / total) * 100.0, 1)
    return {
        "total_tracked_files": len(files),
        "counts": counts,
        "protected_layer_c_pct": protected_pct,
        "layer_a_pct": round((counts["layer_a"] / total) * 100.0, 1),
        "samples": samples,
    }


def analyze_embedded_ops(
    repo_root: Path, target: TargetRepoConfig, *, candidates: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Identify AI Ops scripts/workflows currently embedded inside target repo that Warden can decouple."""
    items: list[dict[str, Any]] = []
    total_files = 0
    total_lines = 0
    for cand in target.security.embedded_ops_candidates:
        p = checked_path(repo_root, cand)
        if not p.exists():
            continue
        if p.is_file():
            if candidates is not None and cand not in candidates:
                continue
            lines = len(read_file(p).splitlines())
            total_files += 1
            total_lines += lines
            items.append({
                "path": cand,
                "kind": "workflow" if cand.startswith(".github/workflows/") else "script",
                "files": 1,
                "lines": lines,
                "recommendation": "抽离重逻辑至 Warden 控制面；目标公开仓仅保留极薄触发声明或直接外部只读托管",
            })
        elif p.is_dir():
            sources = checked_files(repo_root, p) if candidates is None else (
                checked_path(repo_root, rel) for rel in candidates if rel.startswith(cand + "/")
            )
            sub_files = [
                f for f in sorted(sources)
                if "__pycache__" not in f.parts and not f.suffix == ".pyc"
            ]
            if not sub_files:
                continue
            lines = sum(len(read_file(f).splitlines()) for f in sub_files)
            total_files += len(sub_files)
            total_lines += lines
            items.append({
                "path": cand,
                "kind": "directory",
                "files": len(sub_files),
                "lines": lines,
                "members": [display_value(f.relative_to(repo_root).as_posix()) for f in sub_files],
                "recommendation": "请人工确认外部替代方案及覆盖范围，再决定是否迁移。",
            })
    return {
        "has_embedded_ops": total_files > 0,
        "embedded_file_count": total_files,
        "embedded_total_lines": total_lines,
        "candidates": items,
        "read_only_notice": "只读分析结论：Warden 未对目标仓库执行任何删除或改写操作。",
    }


_ERRORS = {
    "disabled": "此项目已停用。",
    "missing_path": "本地目录缺失或未配置。",
    "not_git_repository": "配置目录不是 Git 工作树根目录。",
    "empty_repository": "尚无可读取的 HEAD 提交。",
    "git_unavailable": "未找到可用的 Git 程序。",
    "git_timeout": "Git 只读查询超时。",
    "git_error": "Git 元数据不可读取。",
    "unsafe_path": "发现越界路径、链接或特殊文件，已停止读取。",
    "unstable_repository": "巡检过程中仓库有变动，请稍后复查。",
    "file_too_large": "必要的检查文件超出读取上限。",
    "io_error": "无法完整读取本地文件。",
    "invalid_data": "仓库或检查配置包含不可解析的数据。",
}


def _instance_id(root: Path) -> str:
    entries = [root.stat(), git_directory(root).stat()]
    return hashlib.sha256(
        repr([(item.st_dev, item.st_ino) for item in entries]).encode("ascii")
    ).hexdigest()


def _snapshot(root: Path, pool: ThreadPoolExecutor) -> tuple[str, str, str, bytes, dict[str, tuple[int, ...]]]:
    """Detect a changed HEAD, index, file list or file metadata across the scan."""
    instance_id = _instance_id(root)
    refs = pool.submit(_git_text, root, "rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD")
    index = pool.submit(git_bytes, root, "ls-files", "--stage", "-z")
    names = pool.submit(git_bytes, root, "ls-files", "-coz", "--exclude-standard")
    top, head, branch = refs.result().rsplit("\n", 2)
    if Path(top) != root:
        raise ObservationError("not_git_repository")
    files: dict[str, tuple[int, ...]] = {}
    for item in names.result().split(b"\0"):
        if item:
            name = os.fsdecode(item)
            path = checked_path(root, name)
            try:
                info = path.lstat()
            except FileNotFoundError:
                files[name] = ()
            else:
                files[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode)
    return instance_id, head, branch, index.result(), files


def _entries(records: bytes, *, index: bool) -> dict[str, tuple[bytes, bytes]]:
    out = {}
    for rec in records.split(b"\0"):
        if rec:
            header, path = rec.split(b"\t", 1)
            mode, second, third = header.split()
            # Conflicted index entries must never compare equal to HEAD.
            blob = (second if third == b"0" else b"") if index else third
            out[os.fsdecode(path)] = (mode, blob)
    return out


def _dirty_paths(
    root: Path, committed: dict[str, tuple[bytes, bytes]], staged: dict[str, tuple[bytes, bytes]],
    files: dict[str, tuple[int, ...]], working_blobs: dict[str, bytes], normalized: dict[str, bytes],
) -> tuple[set[str], set[str]]:
    """Conservatively compare Git object IDs without executing clean filters."""
    dirty = {p for p in staged.keys() | committed.keys() if staged.get(p) != committed.get(p)}
    uncertain: set[str] = set()
    changed: set[str] = set()
    for name in files.keys() | staged.keys():
        info = files.get(name)
        mode, oid = staged.get(name, (None, None))
        if not info or not oid:
            dirty.add(name)
        elif os.name != "nt" and bool(info[-1] & stat.S_IXUSR) != (mode == b"100755"):
            dirty.add(name)
        elif name not in working_blobs:
            uncertain.add(name)
        elif working_blobs[name] != oid:
            changed.add(name)
    # A matching timestamp alone never implies equality. Confirm all bytes
    # other than the CR in CRLF, plus the index's cached size and exact mtime.
    changed -= dirty
    attrs = git_attributes(root, changed) if changed else {}
    cached = index_stats(root) if changed.intersection(normalized) else {}
    for name in changed:
        attr = attrs.get(name, {})
        if attr.get("filter") not in {b"unspecified", b"unset"}:
            uncertain.add(name)
        elif normalized.get(name) != staged[name][1] or attr.get("text") == b"unset":
            dirty.add(name)
        elif cached.get(name) != files[name][2:4]:
            uncertain.add(name)
    return dirty, uncertain - dirty


def run_local_target_audit(
    target: TargetRepoConfig,
    *,
    warden_root: Path | None = None,
    warning_days: int = 45,
    critical_days: int = 55,
) -> dict[str, Any]:
    """Report bounded errors without disclosing file content or Git diagnostics."""
    now = datetime.now(timezone.utc)
    try:
        if not target.enabled:
            raise ObservationError("disabled")
        if not target.local_path:
            raise ObservationError("missing_path")
        root = checked_root(target.local_path)
        if not root.is_dir():
            raise ObservationError("missing_path")
        with ThreadPoolExecutor(max_workers=3) as pool:
            return _audit(target, root, warden_root, now, warning_days, critical_days, pool)
    except ObservationError as exc:
        code = exc.code
    except OSError:
        code = "io_error"
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        code = "invalid_data"
    return {
        "target_id": target.id,
        "name": target.name,
        "repo_slug": target.repo_slug,
        "audited_at": now.isoformat(),
        "data_source": "live_local_scan",
        "available": False,
        "read_only": True,
        "error_code": code,
        "error": _ERRORS.get(code, _ERRORS["invalid_data"]),
    }


def _audit(
    target: TargetRepoConfig, root: Path, warden_root: Path | None, now: datetime,
    warning_days: int, critical_days: int, pool: ThreadPoolExecutor,
) -> dict[str, Any]:
    before = _snapshot(root, pool)
    instance_id, head_sha, branch, index, files = before
    head_time = pool.submit(_git_text, root, "log", "-1", "--format=%cI", "--no-show-signature")
    count = pool.submit(_git_text, root, "rev-list", "--all", "--count")
    tag_names = pool.submit(_git_text, root, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags/")
    tree = pool.submit(git_bytes, root, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
    staged = _entries(index, index=True)
    working_blobs: dict[str, bytes] = {}
    normalized: dict[str, bytes] = {}

    def blob_id(content: bytes) -> bytes:
        # Git's native blob identifier is used only to compare file contents.
        digest = hashlib.new("sha256" if len(head_sha) == 64 else "sha1", usedforsecurity=False)
        digest.update(f"blob {len(content)}\0".encode("ascii"))
        digest.update(content)
        return digest.hexdigest().encode("ascii")

    def observe_file(name: str, content: bytes) -> None:
        working_blobs[name] = blob_id(content)
        if len(content) <= MAX_BYTES and b"\r\n" in content and name in staged and working_blobs[name] != staged[name][1]:
            normalized[name] = blob_id(content.replace(b"\r\n", b"\n"))

    names = b"".join(os.fsencode(path) + b"\0" for path in files)
    dlp_result = scan_repository(root, security=target.security, observe_file=observe_file, candidate_names=names)
    # Use a single snapshot for all target evidence. Untracked, nonignored
    # files remain visible in the dirty-tree preview. Ignored local artifacts
    # cannot fill gaps in the reported project or turn a missing gate green.
    candidates = frozenset(p for p, info in files.items() if info and stat.S_ISREG(info[-1]))
    committed = _entries(tree.result(), index=False)
    dirty, uncertain = _dirty_paths(root, committed, staged, files, working_blobs, normalized)
    head_iso = head_time.result()
    commit_count = int(count.result())
    tags = tag_names.result().splitlines()
    legacy_tags = [t for t in tags if any(p.search(t) for p in LEGACY_TAG_PATTERNS)]
    dt = datetime.fromisoformat(head_iso)
    days_since_last_commit = max(0, (now - dt.astimezone(timezone.utc)).days)
    git_status = {
        "instance_id": instance_id,
        "stable": True,
        "local_path": str(root),
        "branch": display_value(branch),
        "head_sha": head_sha,
        "head_short": head_sha[:8],
        "head_subject": None,
        "head_committed_at": head_iso,
        "days_since_last_commit": days_since_last_commit,
        "cron_inactivity_risk": (
            "critical" if days_since_last_commit >= critical_days
            else "warning" if days_since_last_commit >= warning_days
            else "healthy"
        ),
        "clean_worktree": not dirty and not uncertain,
        "worktree_state": "dirty" if dirty else "uncertain" if uncertain else "clean",
        "dirty_count": len(dirty),
        "uncertain_count": len(uncertain),
        "total_commits_all_refs": commit_count,
        "total_tags": len(tags),
        "legacy_tags_detected": len(legacy_tags),
        "clean_genesis_ready_now": (commit_count == 1 and len(legacy_tags) == 0),
        "clean_genesis_note": f"本地共 {commit_count} 次提交，{len(legacy_tags)} 个历史标签。仅供首次公开评估。",
    }

    # 3. License boundary AST scan
    license_result = check_license_boundaries(root, target.security.license_boundary, candidates=candidates)

    # 4. Workflows supply-chain & redline audit
    workflow_result = audit_workflows_dir(root, candidates=candidates)

    # 5. Sponsor catalog 7 iron laws audit
    sponsor_result = audit_sponsor_catalog(root, target, candidates=candidates, now=now)

    # 6. 3-Layer Default-Deny path distribution
    layer_stats = audit_path_layers(root, target, tracked=list(staged))

    # 7. Governance required files & external/local FAQ index
    req_files = target.governance.get("required_files", [])
    if not isinstance(req_files, list) or any(not isinstance(f, str) for f in req_files):
        raise ObservationError("invalid_data")
    missing_files = [f for f in req_files if not checked_path(root, f).is_file() or f not in candidates]
    faq_count = 0
    faq_host = "missing"
    faq_candidates: list[tuple[str, Path]] = []
    if warden_root is not None:
        faq_candidates.append(("warden_external", checked_root(warden_root)))
    faq_candidates.append(("target_repo", root))
    for host_kind, host_root in faq_candidates:
        if host_kind == "target_repo" and target.triage.faq_index_path not in candidates:
            continue
        faq_path = checked_path(host_root, target.triage.faq_index_path)
        if faq_path.is_file():
            try:
                faq_raw = json.loads(read_file(faq_path).decode("utf-8-sig"))
                entries = faq_raw.get("entries", faq_raw) if isinstance(faq_raw, dict) else faq_raw
                if isinstance(entries, list):
                    faq_count = len(entries)
                    faq_host = host_kind
                    break
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    governance_result = {
        "ok": not missing_files,
        "required_total": len(req_files),
        "present_count": len(req_files) - len(missing_files),
        "missing_files": missing_files,
        "faq_entries_count": faq_count,
        "faq_hosted_by": faq_host,
    }

    # 8. Embedded Ops slimming analysis
    slimming_result = analyze_embedded_ops(root, target, candidates=candidates)
    if before != _snapshot(root, pool):
        raise ObservationError("unstable_repository")

    # Composite readiness checks (purely deterministic from real local probes)
    gate_matrix = [
        {
            "id": "dlp_privacy",
            "label": "隐私与 DLP 公开扫描",
            "ok": dlp_result["ok"],
            "detail": f"{dlp_result['checked_candidates']} 候选文件 / {dlp_result['brand_assets_verified']} 品牌资产 / {dlp_result['issue_count']} 告警",
        },
        {
            "id": "workflow_supply_chain",
            "label": "Actions 供应链与零检出红线",
            "ok": workflow_result["ok"],
            "detail": (
                f"{workflow_result['workflow_count']} 个工作流 / {workflow_result['pinned_uses_count']} 处 40 位 SHA 锁定"
                f" / {len(workflow_result['unpinned_uses'])} 处未锁定"
                + (f" / {len(workflow_result['manual_review'])} 个格式无法判定，需人工复核"
                   if workflow_result["manual_review"] else "")
            ),
        },
        {
            "id": "license_ast_boundary",
            "label": "Stage 0 Apache-2.0 AST 许可边界",
            "ok": license_result["ok"],
            "detail": f"{len(license_result['checked_packages'])} 个拆包 / {license_result['checked_files']} 个 Python 文件 / {len(license_result['violations'])} 项越界",
        },
        {
            "id": "sponsor_catalog",
            "label": "赞助目录七大防反噬铁律",
            "ok": sponsor_result["ok"],
            "detail": f"阶段 {sponsor_result.get('stage', 'n/a')} / {sponsor_result.get('provider_count', 0)} 个提供方 / {len(sponsor_result['violations'])} 项违规",
        },
        {
            "id": "governance_pack",
            "label": "治理与法务契约完备度",
            "ok": governance_result["ok"],
            "detail": f"{governance_result['present_count']}/{governance_result['required_total']} 必备文件就绪 · FAQ {faq_count} 条",
        },
        {
            "id": "clean_genesis_export",
            "label": "Clean Genesis 单提交导出",
            "ok": git_status["clean_genesis_ready_now"],
            "detail": git_status["clean_genesis_note"],
        },
    ]
    applicable = {
        "dlp_privacy": True,
        "workflow_supply_chain": (
            target.governance.get("workflows", "required") != "auto"
            or workflow_result["workflow_count"] > 0
        ),
        "license_ast_boundary": license_result["enabled"],
        "sponsor_catalog": sponsor_result["enabled"],
        "governance_pack": bool(req_files),
    }
    for gate in gate_matrix:
        if gate["id"] == "clean_genesis_export":
            gate["status"] = "advisory"
        elif not applicable[gate["id"]]:
            gate["status"] = "skipped"
            gate["ok"] = None
            gate["detail"] = (
                "自动识别模式下未发现工作流。" if gate["id"] == "workflow_supply_chain"
                else "此项目未配置此项检查。"
            )
        else:
            gate["status"] = "pass" if gate["ok"] else "fail"
    passed_gates = sum(g["status"] == "pass" for g in gate_matrix)
    total_gates = sum(g["status"] in {"pass", "fail"} for g in gate_matrix)

    return {
        "target_id": target.id,
        "name": target.name,
        "repo_slug": target.repo_slug,
        "audited_at": now.isoformat(),
        "data_source": "live_local_scan",
        "available": True,
        "read_only": True,
        "summary": {
            "gates_passed": passed_gates,
            "gates_total": total_gates,
            "pre_genesis_gates_ok": total_gates > 0 and passed_gates == total_gates,
        },
        "gate_matrix": gate_matrix,
        "git": git_status,
        "dlp": dlp_result,
        "license_boundary": license_result,
        "workflows": workflow_result,
        "sponsors": sponsor_result,
        "path_layers": layer_stats,
        "governance": governance_result,
        "slimming": slimming_result,
    }
