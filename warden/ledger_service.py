"""Local budget drills. No provider, payment or repository operations."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import sqlite3
from typing import Any

from warden.config import TargetRepoConfig, WardenConfig
from warden.engine.ledger import (
    VALID_MODES, LedgerClient, empty_ledger, load_pricing, utc_month_key,
    utc_sub_bucket_key, validate_cost_usd,
)
from warden.identity import registry_key
from warden.observer.snapshot_store import SnapshotStore


REGISTRY_CAP_USD = 45.0
_RESTRICTION = {"ACTIVE": 0, "TRIAGE_ONLY": 1, "PAUSED": 2}
_ACTIONS = {
    "simulate_tier1": "演练 Tier 1 分诊",
    "simulate_tier2a": "演练 Tier 2A 补丁",
    "fill_current_6h_bucket": "演练当前 6 小时子桶限额",
    "simulate_public_dlp": "演练单用户 DLP 冷却",
    "set_mode": "调整本地演练模式",
    "reset_month": "重置本月演练金额与计数",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _alias(key: str, kind: str, value: str) -> str:
    """Keep caller-supplied identifiers out of events and serialized counters."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{kind} must be a non-empty string")
    return hashlib.sha256(f"{key}\0{kind}\0{value}".encode()).hexdigest()


@dataclass(frozen=True)
class _Modes:
    policy: str
    legacy: str | None
    manual: str | None

    def resolve(self, manual: str | None) -> str:
        modes = [m for m in (self.policy, self.legacy, manual) if m is not None]
        if not modes or any(m not in VALID_MODES for m in modes):
            return "PAUSED"
        return max(modes, key=_RESTRICTION.__getitem__)


class LedgerService:
    """Serialize read, decision, simulation and event within one SQLite transaction."""

    def __init__(self, config: WardenConfig, store: SnapshotStore) -> None:
        self.config = config
        self.store = store
        with store._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS simulation_modes (
                    target_key TEXT PRIMARY KEY,
                    mode TEXT NOT NULL CHECK(mode IN ('ACTIVE', 'TRIAGE_ONLY', 'PAUSED')),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS simulation_ledgers (
                    month TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    t1_json TEXT NOT NULL,
                    t2_json TEXT NOT NULL,
                    total_microusd INTEGER NOT NULL CHECK(total_microusd >= 0),
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (month, target_key)
                );
            """)

    def _pricing(self, target: TargetRepoConfig) -> dict[str, Any]:
        if not target.enabled or self.config.targets.get(target.id) != target:
            raise ValueError("Ledger target must be enabled and match the current registry")
        return load_pricing(self.config.pricing_file, budget_override=target.budget)

    @staticmethod
    def _load(
        conn: sqlite3.Connection, target: TargetRepoConfig, key: str,
        pricing: dict[str, Any], now: datetime,
    ) -> tuple[LedgerClient, _Modes]:
        # Historical rows have only a short ID. Never import their totals or treat
        # ACTIVE as permission. Preserve restrictive settings across UTC rollover.
        legacy = conn.execute(
            """SELECT ai_ops_mode FROM target_ledgers WHERE target_id = ?
               ORDER BY updated_at DESC, month DESC LIMIT 1""", (target.id,),
        ).fetchone()
        manual = conn.execute("SELECT mode FROM simulation_modes WHERE target_key = ?", (key,)).fetchone()
        modes = _Modes(target.ai_ops_mode, legacy[0] if legacy else None, manual[0] if manual else None)
        month = utc_month_key(now)
        row = conn.execute(
            "SELECT t1_json, t2_json FROM simulation_ledgers WHERE month = ? AND target_key = ?",
            (month, key),
        ).fetchone()
        if row:
            t1, t2 = json.loads(row[0]), json.loads(row[1])
        else:
            t1 = empty_ledger("t1", month, target_id=target.id)
            t2 = empty_ledger("t2", month, target_id=target.id)
            # A DLP hit on the last day of a month still lasts a full 24 hours.
            yesterday = utc_month_key(now - timedelta(days=1))
            if yesterday != month:
                previous = conn.execute(
                    "SELECT t1_json FROM simulation_ledgers WHERE month = ? AND target_key = ?",
                    (yesterday, key),
                ).fetchone()
                if previous:
                    t1["user_dlp_cooldown_until"] = {
                        uid: end for uid, end in json.loads(previous[0])["user_dlp_cooldown_until"].items()
                        if datetime.fromisoformat(end) > now
                    }
        other = conn.execute(
            """SELECT COALESCE(SUM(total_microusd), 0) FROM simulation_ledgers
               WHERE month = ? AND target_key <> ?""", (month, key),
        ).fetchone()[0]
        return LedgerClient(
            target_id=target.id, pricing=pricing, t1_state=t1, t2_state=t2,
            ai_ops_mode=modes.resolve(modes.manual),
            registry_other_usd=other / 1_000_000, registry_cap_usd=REGISTRY_CAP_USD,
        ), modes

    @staticmethod
    def _snapshot(client: LedgerClient, modes: _Modes, now: datetime) -> dict[str, Any]:
        return client.status_snapshot(now) | {
            "simulation_only": True,
            "source": "local_simulation",
            "policy_mode": modes.policy,
            "legacy_mode": modes.legacy,
            "manual_mode": modes.manual,
            "registry_monthly_usd": round(client.registry_other_usd + client.combined_monthly_usd(), 6),
            "registry_monthly_cap_usd": REGISTRY_CAP_USD,
        }

    def status(self, target: TargetRepoConfig) -> dict[str, Any]:
        pricing = self._pricing(target)
        with self.store._connect() as conn:
            conn.execute("BEGIN")
            now = _utc_now()
            client, modes = self._load(conn, target, registry_key(target), pricing, now)
            return self._snapshot(client, modes, now)

    def action(
        self, target: TargetRepoConfig, *, action: str, user_id: str = "demo-user-1",
        thread_id: str = "issue-101", cost_usd: float = 0.005, mode: str | None = None,
    ) -> dict[str, Any]:
        if action not in _ACTIONS:
            raise ValueError("Unsupported ledger action")
        cost = validate_cost_usd(cost_usd)
        pricing = self._pricing(target)
        key = registry_key(target)
        user = _alias(key, "user_id", user_id)
        thread = _alias(key, "thread_id", thread_id)
        with self.store._connect() as conn:
            # Reserve the writer slot BEFORE reading the shared month total.
            conn.execute("BEGIN IMMEDIATE")
            now = _utc_now()
            client, modes = self._load(conn, target, key, pricing, now)
            outcome: dict[str, Any] = {"action": action, "simulation_only": True}
            if action == "set_mode":
                requested = str(mode or "").strip().upper()
                if requested not in VALID_MODES:
                    raise ValueError(f"Expected mode in {sorted(VALID_MODES)}")
                if modes.resolve(requested) != requested:
                    raise ValueError("Cannot relax the registry or legacy mode from a simulation")
                conn.execute(
                    """INSERT INTO simulation_modes (target_key, mode, updated_at) VALUES (?, ?, ?)
                       ON CONFLICT(target_key) DO UPDATE SET mode=excluded.mode, updated_at=excluded.updated_at""",
                    (key, requested, now.isoformat()),
                )
                client.ai_ops_mode = requested
                modes = replace(modes, manual=requested)
                outcome["new_mode"] = requested
            else:
                if action == "reset_month":
                    month = utc_month_key(now)
                    client.t1 = empty_ledger("t1", month, target_id=target.id)
                    client.t2 = empty_ledger("t2", month, target_id=target.id)
                    outcome["reset_month"] = month
                else:
                    outcome.update(_simulate(client, action, now, user, thread, cost))
                conn.execute(
                    """INSERT INTO simulation_ledgers
                           (month, target_key, t1_json, t2_json, total_microusd, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(month, target_key) DO UPDATE SET
                           t1_json=excluded.t1_json, t2_json=excluded.t2_json,
                           total_microusd=excluded.total_microusd, updated_at=excluded.updated_at""",
                    (utc_month_key(now), key, json.dumps(client.t1, allow_nan=False),
                     json.dumps(client.t2, allow_nan=False), round(client.combined_monthly_usd() * 1_000_000),
                     now.isoformat()),
                )
            snapshot = self._snapshot(client, modes, now)
            conn.execute(
                """INSERT INTO audit_events (target_id, event_type, summary, detail_json, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (key, "ledger_simulation", _ACTIONS[action], json.dumps(outcome, allow_nan=False), now.isoformat()),
            )
            conn.execute(
                """DELETE FROM audit_events WHERE id IN (
                       SELECT id FROM audit_events WHERE target_id = ? AND event_type = 'ledger_simulation'
                       ORDER BY id DESC LIMIT -1 OFFSET ?)""",
                (key, self.config.maintenance.retention),
            )
            return {"outcome": outcome, "ledger": snapshot}


def _simulate(
    client: LedgerClient, action: str, now: datetime, user: str, thread: str, cost: float,
) -> dict[str, Any]:
    def tier1(uid: str, tid: str, amount: float, *, spend: bool = False) -> dict[str, Any]:
        decision = client.can_run_tier1(
            user_id=uid, thread_id=tid, estimated_usd=amount, account_age_days=120, now=now,
        )
        if spend and decision.allowed:
            client.record_tier1_spend(user_id=uid, thread_id=tid, cost_usd=amount, now=now)
        return decision.to_dict()

    def tier2(amount: float, *, spend: bool = False) -> dict[str, Any]:
        decision = client.can_run_tier2(kind="tier2a", estimated_usd=amount, is_maintainer=True, now=now)
        if spend and decision.allowed:
            client.record_tier2_spend(kind="tier2a", cost_usd=amount, now=now)
        return decision.to_dict()

    if action == "simulate_tier1":
        return {"decision": tier1(user, thread, cost, spend=True), "tier2a_probe": tier2(0.8)}
    if action == "simulate_tier2a":
        return {"decision": tier2(cost, spend=True)}
    if action == "simulate_public_dlp":
        return {
            "effective_mode_after_dlp": client.record_public_dlp_hit(user_id=user, now=now),
            "offending_user_decision": tier1(user, "probe", 0.004),
            "innocent_user_decision": tier1("independent", "probe", 0.004),
        }

    # Fill with individual admitted calls. Never book the full bucket on top of
    # existing charges or override a daily, hourly or cross-project limit.
    limits = client.pricing["tiers"]["tier1"]
    bucket = utc_sub_bucket_key(now, sub_bucket_hours=limits["sub_bucket_hours"])
    remaining = round(limits["sub_bucket_cap_usd"] - client.t1["sub_bucket_usd"].get(bucket, 0), 6)
    for _ in range(int(limits["max_hourly_calls"])):
        if remaining <= 0:
            break
        amount = validate_cost_usd(min(remaining, limits["single_call_cap_usd"]))
        label = f"burst-{client.t1['updates']}"
        if not tier1(label, label, amount, spend=True)["allowed"]:
            break
        remaining = round(remaining - amount, 6)
    return {
        "bucket_filled": remaining <= 0,
        "tier1_next_decision": tier1("independent", "probe", 0.005),
        "tier2a_immunity_check": tier2(0.8),
    }
