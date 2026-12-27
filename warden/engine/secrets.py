"""Shared credential and sensitive-path detection patterns for Warden."""
from __future__ import annotations

import re
from typing import Iterator, NamedTuple


class SecretMatch(NamedTuple):
    name: str
    match: re.Match[str]


_RAW_SECRET_PATTERNS: dict[str, tuple[str, int]] = {
    "private_key": (
        r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"
        r"(?:[\s\S]*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----|[\s\S]*)"
        r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}",
        0,
    ),
    "github_token": (r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b", 0),
    "aws_access_key": (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", 0),
    "google_api_key": (r"\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,})\b", 0),
    "tailscale_key": (r"\btskey-(?:auth|api|client|ephemeral)-[A-Za-z0-9_-]{12,}\b", 0),
    "stripe_key": (r"\b(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b", 0),
    "paddle_key": (r"\bpdl_(?:(?:live|sdbx|test)_[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{20,})\b", 0),
    "creem_key": (r"\bcreem_(?:(?:live|test)_[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{16,})\b", 0),
    "openrouter_key": (r"\bsk-or-v1-[A-Za-z0-9]{20,}\b", 0),
    "groq_key": (r"\bgsk_[A-Za-z0-9]{20,}\b", 0),
    "perplexity_key": (r"\bpplx-[A-Za-z0-9]{20,}\b", 0),
    "anthropic_key": (r"\bsk-ant-[A-Za-z0-9_-]{16,}\b", 0),
    "openai_key": (r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}\b", 0),
    "slack_token": (r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b", 0),
    "huggingface_token": (r"\bhf_[A-Za-z0-9]{20,}\b", 0),
    "jwt": (r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", 0),
    "bearer_token": (r"\bBearer\s+[A-Za-z0-9_.-]{8,}", re.IGNORECASE),
    "api_key_header": (r"\bx-(?:api|goog-api)-key\s*:\s*[A-Za-z0-9_.-]{8,}", re.IGNORECASE),
    "credential_assignment": (
        r'\b(?:app_secret|access_token|refresh_token|api_key|client_secret|private_key)["\'\s]*[:=]\s*["\']?[^\s"\']{6,}["\']?',
        re.IGNORECASE,
    ),
    "user_home_path": (
        r'"[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}[^"\r\n]+"'
        r"|'[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}[^'\r\n]+'"
        r"|[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}(?:[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)+(?=[/\\])[^\s\"'<>|]*|[A-Za-z0-9._-]+(?:[/\\][^\s\"'<>|]*)*)"
        r"|/(?:home|Users)/(?:[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)+(?=/)[^\s\"'<>|]*|[A-Za-z0-9._-]+(?:/[^\s\"'<>|]*)*)"
        r"|/(?:root|media)/[^\s\"'<>|]+",
        0,
    ),
    "tailscale_ipv6_ula": (r"\bfd7a:115c:a1e0:[0-9a-f:]+\b", re.IGNORECASE),
}

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, flags) for name, (pattern, flags) in _RAW_SECRET_PATTERNS.items()
}


def _inline_flags(pattern: str, flags: int) -> str:
    return f"(?i:{pattern})" if (flags & re.IGNORECASE) else f"(?:{pattern})"


COMBINED_SECRET_RE: re.Pattern[str] = re.compile(
    "|".join(_inline_flags(pat, flags) for pat, flags in _RAW_SECRET_PATTERNS.values())
)


def iter_secret_matches(text: str) -> Iterator[SecretMatch]:
    if not isinstance(text, str) or not text:
        return
    hits: list[SecretMatch] = []
    for name, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            hits.append(SecretMatch(name, match))
    hits.sort(key=lambda item: (item.match.start(), -(item.match.end() - item.match.start())))
    yield from hits


def redact_secrets(text: str, replacement: str = "[REDACTED]") -> str:
    if not isinstance(text, str) or not text:
        return "" if text is None else text
    return COMBINED_SECRET_RE.sub(replacement, text)
