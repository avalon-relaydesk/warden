"""Multi-repo structured 7-section RFC draft generator & anti-TOCTOU validator (Tier 2B)."""
from __future__ import annotations

import hashlib
import re
from typing import Iterable

from warden.config import PolicyProfile
from warden.engine.policy import classify_path, normalize_rel_path
from warden.engine.sanitize import estimate_tokens, sanitize_markdown, truncate_tokens


REQUIRED_RFC_SECTIONS: tuple[str, ...] = (
    "1. Problem Statement & Motivation",
    "2. Non-Goals & Scope Boundaries",
    "3. Proposed Architecture & Interface Contract",
    "4. Exact Target File Allowlist",
    "5. Security, Privacy & Threat Model Impact",
    "6. Verification & Rollback Plan",
    "7. Cost, Licensing & Maintenance Impact",
)

MAX_RFC_INPUT_TOKENS = 40_000
MAX_RFC_OUTPUT_TOKENS = 4_000


def render_rfc_draft(
    *,
    profile: PolicyProfile,
    issue_ref: str,
    title: str,
    problem: str,
    non_goals: str,
    architecture: str,
    target_files: Iterable[str],
    security_impact: str,
    verification_plan: str,
    maintenance_impact: str,
    rfc_command: str = "/approve-rfc",
) -> tuple[str, str, list[str]]:
    clean_files: list[str] = []
    constitutional_denies: list[str] = []
    for raw in target_files:
        norm = normalize_rel_path(raw)
        if not norm:
            continue
        if classify_path(norm, profile) == "layer_c_constitutional":
            constitutional_denies.append(norm)
            continue
        if norm not in clean_files:
            clean_files.append(norm)

    safe_title = sanitize_markdown(title or "Untitled RFC").replace("\n", " ").strip()[:120]
    sections = [
        f"# RFC ({sanitize_markdown(issue_ref).strip()}): {safe_title}",
        "",
        f"## {REQUIRED_RFC_SECTIONS[0]}",
        sanitize_markdown(problem),
        "",
        f"## {REQUIRED_RFC_SECTIONS[1]}",
        sanitize_markdown(non_goals),
        "",
        f"## {REQUIRED_RFC_SECTIONS[2]}",
        sanitize_markdown(architecture),
        "",
        f"## {REQUIRED_RFC_SECTIONS[3]}",
        *([f"- `{p}`" for p in clean_files] if clean_files else ["- *(none — human-only implementation required)*"]),
        "",
        f"## {REQUIRED_RFC_SECTIONS[4]}",
        sanitize_markdown(security_impact),
        "",
        f"## {REQUIRED_RFC_SECTIONS[5]}",
        sanitize_markdown(verification_plan),
        "",
        f"## {REQUIRED_RFC_SECTIONS[6]}",
        sanitize_markdown(maintenance_impact),
    ]
    canonical = truncate_tokens("\n".join(sections), max_tokens=MAX_RFC_OUTPUT_TOKENS).strip() + "\n"
    rfc_sha16 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    full_md = (
        f"<!-- warden-rfc-sha16: {rfc_sha16} -->\n"
        f"{canonical}\n"
        f"---\n"
        f"Maintainer approval trigger: `{rfc_command} {rfc_sha16}` "
        f"(locks exact RFC body & target allowlist; Layer C ★ files remain permanently human-only).\n"
    )
    return full_md, rfc_sha16, sorted(set(constitutional_denies))


def verify_rfc_comment(
    comment_body: str,
    expected_sha16: str,
    *,
    profile: PolicyProfile,
) -> tuple[bool, list[str], list[str]]:
    if not comment_body:
        return False, [], ["empty-rfc-comment"]
    cleaned = comment_body.replace("\r\n", "\n")
    m = re.search(
        r"<!--\s*(?:warden|avalon)-rfc-sha16:\s*([0-9a-f]{16})\s*-->\n([\s\S]*?)\n---\nMaintainer approval trigger:",
        cleaned,
    )
    if not m:
        return False, [], ["rfc-structure-marker-missing"]
    canonical = m.group(2).strip() + "\n"
    actual_sha16 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    if actual_sha16 != expected_sha16.strip().lower():
        return False, [], [f"rfc-sha16-mismatch:{actual_sha16}!={expected_sha16}"]

    errors: list[str] = []
    for heading in REQUIRED_RFC_SECTIONS:
        if f"## {heading}" not in canonical:
            errors.append(f"missing-rfc-section:{heading}")

    sec4 = re.search(r"## 4\. Exact Target File Allowlist\n([\s\S]*?)(?:\n## 5\.|\Z)", canonical)
    allowlist: list[str] = []
    if sec4:
        for line in sec4.group(1).splitlines():
            fm = re.match(r"^\s*-\s*`([^`]+)`\s*$", line)
            if fm:
                rel = normalize_rel_path(fm.group(1))
                if classify_path(rel, profile) == "layer_c_constitutional":
                    errors.append(f"constitutional-layer-c-forbidden:{rel}")
                else:
                    allowlist.append(rel)

    if estimate_tokens(canonical) > MAX_RFC_OUTPUT_TOKENS + 64:
        errors.append("rfc-output-token-limit-exceeded")

    return not errors, allowlist, errors
