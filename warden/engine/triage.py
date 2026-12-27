"""Multi-repo Tier 0 deterministic triage, BM25 duplicate finder, sponsor-conflict bypass & 6-slot spec card."""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
from typing import Any, Iterable

from warden.engine.patch_check import valid_relative_path
from warden.engine.sanitize import sanitize_markdown, wrap_untrusted
from warden.repo_io import checked_path, checked_root


DEFAULT_ALLOWED_TRIAGE_LABELS: frozenset[str] = frozenset({
    "triage:new",
    "triage:need-info",
    "triage:duplicate",
    "triage:answered",
    "triage:stale",
    "size:small-candidate",
    "size:rfc-required",
    "lang:zh",
    "lang:en",
    "i18n:ai-draft",
})

SPONSOR_CONFLICT_RE = re.compile(
    r"\b(?:sponsor(?:ed|s)?|affiliate|referral|compute\s+partner|revocation|provider[_\s-]?catalog|"
    r"billing|overcharg(?:e|ed|ing)|scam|ban(?:ned)?|outage|downgrade|throttl(?:e|ed|ing))\b|"
    r"(?:赞助商|返佣|中转|聚合商|吊销|投诉|扣费|宕机|降智|跑路)",
    re.IGNORECASE,
)

_TOKEN_SPLIT_RE = re.compile(r"[a-z0-9_]{2,}|[\u4e00-\u9fff]")


def validate_triage_labels(
    labels: Iterable[str],
    *,
    allowed_labels: frozenset[str] | None = None,
) -> list[str]:
    """Fail-closed label allowlist enforcement (physically blocks maintainer 🔐 labels)."""
    allow = allowed_labels if allowed_labels else DEFAULT_ALLOWED_TRIAGE_LABELS
    clean: list[str] = []
    for raw in labels:
        label = str(raw).strip()
        if label not in allow:
            raise PermissionError(f"Warden triage bot is forbidden from writing label {label!r}")
        clean.append(label)
    return clean


def tokenize(text: str) -> list[str]:
    return _TOKEN_SPLIT_RE.findall((text or "").casefold())


def is_sponsor_conflict_post(
    title: str,
    body: str,
    labels: Iterable[str] = (),
    *,
    extra_sponsor_terms: Iterable[str] = (),
) -> bool:
    combined = f"{title or ''}\n{body or ''}\n{' '.join(str(x) for x in labels)}"
    if SPONSOR_CONFLICT_RE.search(combined) is not None:
        return True
    folded = combined.casefold()
    return any(term.casefold() in folded for term in extra_sponsor_terms if term and len(term) >= 3)


def select_triage_credential_slot(
    *,
    title: str,
    body: str,
    labels: Iterable[str] = (),
    has_sponsor_pool: bool = True,
    extra_sponsor_terms: Iterable[str] = (),
) -> str:
    if is_sponsor_conflict_post(title, body, labels, extra_sponsor_terms=extra_sponsor_terms):
        return "FALLBACK_OWNER_KEY"
    return "SPONSOR_POOL_TRIAGE_KEY" if has_sponsor_pool else "FALLBACK_OWNER_KEY"


def match_static_faq(query: str, faq_entries: list[dict[str, Any]], *, min_score: float = 0.25) -> dict[str, Any] | None:
    q_tokens = set(tokenize(query))
    if not q_tokens or not faq_entries:
        return None
    best: dict[str, Any] | None = None
    best_score = 0.0
    for entry in faq_entries:
        kw_parts: list[str] = []
        for field in ("keywords", "tags", "questions_en", "questions_zh"):
            val = entry.get(field)
            if isinstance(val, list):
                kw_parts.extend(str(x) for x in val)
            elif isinstance(val, str):
                kw_parts.append(val)
        for field in ("title", "title_en", "title_zh", "id"):
            if isinstance(entry.get(field), str):
                kw_parts.append(entry[field])
        e_tokens = set(tokenize(" ".join(kw_parts)))
        if not e_tokens:
            continue
        overlap = len(q_tokens & e_tokens)
        score = overlap / max(1, min(len(q_tokens), 8))
        if score > best_score:
            best_score = score
            best = entry
    return best if best_score >= min_score else None


def bm25_search_index(
    query: str,
    index_items: list[dict[str, Any]],
    *,
    top_k: int = 2,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[tuple[float, dict[str, Any]]]:
    q_terms = tokenize(query)
    if not q_terms or not index_items:
        return []
    docs_tokens = [
        tokenize(f"{item.get('title', '')} {' '.join(item.get('keywords', []))} {item.get('summary', '')}")
        for item in index_items
    ]
    n_docs = len(docs_tokens)
    avgdl = sum(len(d) for d in docs_tokens) / max(1, n_docs)
    df: dict[str, int] = {}
    for toks in docs_tokens:
        for term in set(toks):
            df[term] = df.get(term, 0) + 1

    scored: list[tuple[float, dict[str, Any]]] = []
    for item, toks in zip(index_items, docs_tokens):
        if not toks:
            continue
        tf: dict[str, int] = {}
        for t in toks:
            tf[t] = tf.get(t, 0) + 1
        dl = len(toks)
        score = 0.0
        for qt in q_terms:
            if qt not in tf:
                continue
            idf = math.log(1.0 + (n_docs - df.get(qt, 0) + 0.5) / (df.get(qt, 0) + 0.5))
            freq = tf[qt]
            denom = freq + k1 * (1.0 - b + b * (dl / max(1.0, avgdl)))
            score += idf * ((freq * (k1 + 1.0)) / max(1e-9, denom))
        if score > 0.0:
            scored.append((round(score, 4), item))
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[:top_k]


def select_fair_microbatch(pending_items: list[dict[str, Any]], *, max_users: int = 5) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen_users: set[str] = set()
    ordered = sorted(pending_items, key=lambda x: str(x.get("created_at", "")))
    for item in ordered:
        author = str(item.get("author_id") or item.get("author") or "")
        if not author or author in seen_users:
            continue
        seen_users.add(author)
        selected.append(item)
        if len(selected) >= max_users:
            break
    return selected


def _clamp_slot(text: str, max_chars: int) -> str:
    clean = re.sub(r"\s+", " ", sanitize_markdown(text or "")).strip()
    if len(clean) > max_chars:
        clean = clean[: max_chars - 1].rstrip() + "…"
    return clean


def render_frozen_spec_card(
    *,
    issue_ref: str,
    symptom_summary: str,
    repro_steps: str,
    suspected_files: Iterable[str],
    expected_behavior: str,
    risk_flags: Iterable[str] = (),
    repo_root: Path | None = None,
    command_prefix: str = "/warden-fix",
    draft_rfc_command: str = "/draft-rfc",
) -> tuple[str, str]:
    verified_files: list[str] = []
    for raw_f in suspected_files:
        rel = str(raw_f).replace("\\", "/").strip()
        if not valid_relative_path(rel) or "`" in rel or len(rel) > 240:
            continue
        if repo_root is not None and not checked_path(checked_root(repo_root), rel).is_file():
            continue
        if rel not in verified_files:
            verified_files.append(rel)
        if len(verified_files) >= 5:
            break

    clean_flags = sorted({re.sub(r"[^a-z0-9:_-]", "", str(f).casefold()) for f in risk_flags if str(f).strip()})[:8]
    slots = {
        "issue_ref": _clamp_slot(issue_ref, 64),
        "symptom_summary": _clamp_slot(symptom_summary, 200),
        "repro_steps": _clamp_slot(repro_steps, 400),
        "suspected_files": verified_files,
        "expected_behavior": _clamp_slot(expected_behavior, 200),
        "risk_flags": clean_flags,
    }
    canonical_body = (
        f"issue_ref: {slots['issue_ref']}\n"
        f"symptom_summary: {slots['symptom_summary']}\n"
        f"repro_steps: {slots['repro_steps']}\n"
        f"suspected_files: {', '.join(slots['suspected_files']) if slots['suspected_files'] else 'none'}\n"
        f"expected_behavior: {slots['expected_behavior']}\n"
        f"risk_flags: {', '.join(slots['risk_flags']) if slots['risk_flags'] else 'none'}\n"
    )
    spec_sha16 = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()[:16]
    rendered = (
        "### Frozen Spec Card (Untrusted Data Summary)\n"
        f"<!-- warden-spec-sha16: {spec_sha16} -->\n"
        "```text\n"
        f"{canonical_body}"
        "```\n"
        f"Maintainer trigger: `{command_prefix} {spec_sha16}` "
        f"(or `{draft_rfc_command} {spec_sha16}` for Layer C / architectural changes)\n"
    )
    return rendered, spec_sha16


def extract_and_verify_spec_sha16(card_comment: str, expected_sha16: str) -> bool:
    m = re.search(r"```text\r?\n(.*?)\r?\n```", card_comment or "", flags=re.S)
    if not m:
        return False
    canonical = m.group(1).replace("\r\n", "\n")
    if not canonical.endswith("\n"):
        canonical += "\n"
    actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return actual == expected_sha16.strip().lower()


def demote_spec_for_coder(card_comment: str, *, nonce: str | None = None) -> tuple[str, str]:
    cleaned = sanitize_markdown(card_comment or "")
    return wrap_untrusted("untrusted_spec", cleaned, nonce=nonce)


def plan_triage_microbatch(
    pending_items: list[dict[str, Any]],
    *,
    faq_entries: list[dict[str, Any]] = (),
    index_items: list[dict[str, Any]] = (),
    max_users: int = 5,
    min_account_age_days: int = 14,
    has_sponsor_pool: bool = True,
) -> dict[str, Any]:
    batch = select_fair_microbatch(pending_items, max_users=max_users)
    decisions: list[dict[str, Any]] = []
    for item in batch:
        title = str(item.get("title") or "")
        body = str(item.get("body") or "")
        age = int(item.get("account_age_days", 0))
        has_pr = bool(item.get("has_merged_pr", False))
        query = f"{title}\n{body}"
        faq_hit = match_static_faq(query, list(faq_entries))
        dups = bm25_search_index(query, list(index_items), top_k=2)
        conflict = is_sponsor_conflict_post(title, body, item.get("labels", []))
        cred_slot = select_triage_credential_slot(
            title=title,
            body=body,
            labels=item.get("labels", []),
            has_sponsor_pool=has_sponsor_pool,
        )
        if age < min_account_age_days and not has_pr:
            route = "tier0-new-account-faq"
        elif faq_hit is not None:
            route = "tier0-static-faq"
        else:
            route = "tier1-llm"
        decisions.append({
            "number": item.get("number"),
            "author_id": item.get("author_id"),
            "route": route,
            "sponsor_conflict_bypass": conflict,
            "credential_slot": cred_slot,
            "faq_id": faq_hit.get("id") if isinstance(faq_hit, dict) else None,
            "bm25_top": [d[1].get("number") for d in dups],
        })
    return {"batch_size": len(decisions), "decisions": decisions}
