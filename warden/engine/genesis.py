"""Clean Public Genesis 5-Check Automated Acceptance Gate for Warden."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Iterable

from warden.config import SecurityProfile
from warden.engine.dlp import parse_deny_hashes, scan_repository


LEGACY_TAG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^v3\.[0-5]\."),
    re.compile(r"^v3\.6\.0-rc[12]$"),
    re.compile(r"^archive/"),
)
_LOG_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._@-]{1,63}|[\u4e00-\u9fff]{2,12}")


def _run_git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        stderr=subprocess.STDOUT,
    ).decode("utf-8", errors="replace")


def collect_forbidden_markers(cli_markers: Iterable[str] = (), *, env_var: str | None = None) -> tuple[str, ...]:
    raw_env = os.environ.get("GENESIS_FORBIDDEN_MARKERS", "") if env_var is None else env_var
    merged: list[str] = []
    for part in raw_env.split(","):
        val = part.strip()
        if val and val not in merged:
            merged.append(val)
    for item in cli_markers:
        val = str(item).strip()
        if val and val not in merged:
            merged.append(val)
    return tuple(merged)


def _matches_blind_hashes(text: str, salt: bytes, hashes: frozenset[str]) -> bool:
    if not salt or not hashes or not text:
        return False
    folded = text.casefold()
    seen: set[str] = set()
    for m in _LOG_TOKEN_RE.finditer(folded):
        tok = m.group(0)
        candidates = [tok]
        if "@" in tok:
            local_part, _, domain_part = tok.partition("@")
            if local_part:
                candidates.append(local_part)
            if domain_part:
                candidates.append(domain_part)
                candidates.extend(lbl for lbl in domain_part.split(".") if len(lbl) >= 2)
        if any(sep in tok for sep in ("@", ".", "-", "_")):
            candidates.extend(p for p in re.split(r"[@._-]+", tok) if len(p) >= 2)
        for cand in candidates:
            if cand not in seen:
                seen.add(cand)
                if hashlib.sha256(salt + cand.encode("utf-8")).hexdigest() in hashes:
                    return True
    return False


def verify_clean_genesis(
    repo_root: Path,
    *,
    security: SecurityProfile | None = None,
    forbidden_markers: Iterable[str] | None = None,
    deny_hashes_spec: str | None = None,
    require_gitleaks: bool = False,
) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    markers = (
        collect_forbidden_markers()
        if forbidden_markers is None
        else collect_forbidden_markers(forbidden_markers, env_var="")
    )
    blind_salt, blind_hashes = parse_deny_hashes(deny_hashes_spec)
    checks: dict[str, dict[str, Any]] = {}

    try:
        rev_count = int(_run_git(root, "rev-list", "--all", "--count").strip())
        head_sha = _run_git(root, "rev-parse", "HEAD").strip() if rev_count > 0 else ""
        checks["1_single_orphan_commit"] = {
            "ok": rev_count == 1,
            "commit_count": rev_count,
            "head_sha": head_sha,
        }
    except Exception as exc:
        head_sha = ""
        checks["1_single_orphan_commit"] = {"ok": False, "error": str(exc)}

    try:
        tags = [t.strip() for t in _run_git(root, "tag", "-l").splitlines() if t.strip()]
        bad_tags: list[str] = []
        for tag in tags:
            if any(pat.search(tag) for pat in LEGACY_TAG_PATTERNS):
                bad_tags.append(f"legacy-tag:{tag}")
                continue
            if head_sha:
                target = _run_git(root, "rev-list", "-n", "1", tag).strip()
                if target != head_sha:
                    bad_tags.append(f"tag-points-outside-genesis:{tag}->{target[:12]}")
        checks["2_clean_tags"] = {"ok": not bad_tags, "tags_count": len(tags), "bad_tags": bad_tags[:20]}
    except Exception as exc:
        checks["2_clean_tags"] = {"ok": False, "error": str(exc)}

    try:
        log_text = _run_git(root, "log", "--all", "--format=%H %an <%ae> | %cn <%ce> | %s")
        folded = log_text.casefold()
        matched_count = sum(1 for m in markers if m.casefold() in folded)
        blind_hit = _matches_blind_hashes(log_text, blind_salt, blind_hashes)
        checks["3_clean_git_identity"] = {
            "ok": (matched_count == 0) and (not blind_hit),
            "checked_marker_count": len(markers),
            "checked_blind_hash_count": len(blind_hashes),
            "matched_marker_count": matched_count,
            "blind_hash_hit": blind_hit,
        }
    except Exception as exc:
        checks["3_clean_git_identity"] = {"ok": False, "error": str(exc)}

    try:
        dlp_res = scan_repository(root, security=security, deny_hashes=(blind_salt, blind_hashes))
        checks["4_publication_check"] = {
            "ok": dlp_res["ok"],
            "checked_candidates": dlp_res["checked_candidates"],
            "brand_assets_verified": dlp_res["brand_assets_verified"],
            "issue_count": dlp_res["issue_count"],
        }
    except Exception as exc:
        checks["4_publication_check"] = {"ok": False, "error": str(exc)}

    gitleaks_bin = shutil.which("gitleaks")
    if gitleaks_bin:
        proc = subprocess.run(
            [gitleaks_bin, "detect", "--source", str(root), "--no-banner"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        checks["5_gitleaks_scan"] = {
            "ok": proc.returncode == 0,
            "tool": gitleaks_bin,
            "returncode": proc.returncode,
        }
    else:
        checks["5_gitleaks_scan"] = {
            "ok": not require_gitleaks,
            "tool": None,
            "status": "skipped-not-installed" if not require_gitleaks else "missing-required-binary",
        }

    return {
        "ok": all(item.get("ok") is True for item in checks.values()),
        "repo_root": str(root),
        "checks": checks,
    }
