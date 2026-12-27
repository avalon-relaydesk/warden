"""Stable, non-secret identifiers. Reading cached state must not open a target repository."""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import os
from typing import Any

from warden.config import TargetRepoConfig, WardenConfig
from warden.engine.dlp import parse_deny_hashes, SHA256_RE


def _digest(data: Any) -> str:
    def serializable(value: Any) -> list[str]:
        if isinstance(value, (set, frozenset)):
            return sorted(value)
        raise TypeError(type(value).__name__)

    raw = json.dumps(data, default=serializable, allow_nan=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def registry_key(target: TargetRepoConfig) -> str:
    """Names and HEAD may change. Reusing a human-readable ID never reuses another path's history."""
    return _digest([
        "warden/repository/v1", target.id,
        os.path.normcase(str(target.local_path)) if target.local_path else None,
        target.repo_slug.casefold(), target.default_branch,
    ])


def deny_list_key() -> str:
    """Bind a private rule to its effective values. Never persist the list or its salt."""
    spec = os.environ.get("PUBLICATION_DENY_HASHES", "").strip()
    if not spec:
        return "none"
    salt, hashes = parse_deny_hashes(spec)
    if not salt or not hashes or not all(
        SHA256_RE.fullmatch(item.strip().lower()) for item in spec.partition(";")[2].split(",")
    ):
        raise ValueError("Invalid PUBLICATION_DENY_HASHES format. Use salt;hash1,hash2")
    return _digest(["warden/deny/v1", salt.hex(), sorted(hashes)])


def schedule_key(config: WardenConfig) -> str:
    m = config.maintenance
    return _digest(["warden/cadence/v1", m.adaptive, m.min_hours, m.base_hours, m.max_hours, m.stable_runs])


def audit_key(target: TargetRepoConfig, config: WardenConfig) -> str:
    """Isolate incompatible observation rules, even when repository identity is unchanged."""
    return _digest([
        "warden/audit/v3", registry_key(target), asdict(target.policy), asdict(target.security),
        asdict(target.triage), asdict(target.sponsors), target.governance,
        config.cron_inactivity_warning_days, config.cron_inactivity_critical_days,
        deny_list_key(),
    ])
