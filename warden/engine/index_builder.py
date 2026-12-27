"""Build an AST-sanitized `issues-index.json` for zero-Search-API BM25 duplicate detection."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Iterable

from warden.engine.sanitize import sanitize_markdown, sanitize_title_for_digest, truncate_tokens


_KW_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,31}|[\u4e00-\u9fff]{2,8}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "have", "not", "are", "was",
    "when", "what", "how", "can", "use", "using", "error", "issue", "bug", "feature",
})


def extract_keywords(text: str, *, limit: int = 12) -> list[str]:
    counts: dict[str, int] = {}
    for m in _KW_RE.finditer((text or "").casefold()):
        tok = m.group(0)
        if tok in _STOPWORDS:
            continue
        counts[tok] = counts.get(tok, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [tok for tok, _ in ranked[:limit]]


def build_sanitized_index(
    raw_issues: Iterable[dict[str, Any]],
    *,
    allowed_repo_slug: str | None = None,
    max_summary_tokens: int = 120,
    max_items: int = 500,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for raw in raw_issues:
        if len(entries) >= max_items:
            break
        if not isinstance(raw, dict):
            continue
        clean_title = sanitize_title_for_digest(
            sanitize_markdown(str(raw.get("title") or ""), allowed_repo_slug=allowed_repo_slug),
            max_chars=120,
        )
        clean_body = truncate_tokens(
            sanitize_markdown(str(raw.get("body") or ""), allowed_repo_slug=allowed_repo_slug),
            max_tokens=max_summary_tokens,
        )
        summary = re.sub(r"\s+", " ", clean_body).strip()[:400]
        if not clean_title and not summary:
            continue
        state = str(raw.get("state") or "open").lower()
        labels = [
            re.sub(r"[^a-zA-Z0-9:_-]", "", str(lb))
            for lb in (raw.get("labels") or [])
            if str(lb).strip()
        ][:10]
        entries.append({
            "number": raw.get("number"),
            "state": "closed" if state == "closed" else "open",
            "title": clean_title,
            "summary": summary,
            "keywords": extract_keywords(f"{clean_title} {summary}"),
            "labels": labels,
        })
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sanitized": True,
        "count": len(entries),
        "items": entries,
    }
