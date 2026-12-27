"""Multi-repo dual-ledger budget, 4x6h UTC sub-bucket, 6-dim rate limit & degradation engine.

Enforces converged red/green invariants:
1. Two single-writer ledgers (`t1` for Tier 1 triage, `t2` for Tier 2A/2B coder+RFC) per target repo.
2. Tier 1 daily cap ($0.40/day) partitioned into 4 x 6h UTC sub-buckets ($0.10/bucket).
3. ZERO cross-tier freeze: exhausting Tier 1's 6h/day cap ONLY degrades Tier 1 to Tier 0 static FAQ.
4. ZERO public-DLP global kill-switch: a public DLP hit applies 24h per-user cooldown ONLY.
5. Level 3 PAUSED trips ONLY on monthly >= cap, hourly spike > $3, or internal sandbox violation.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import json
import math
from pathlib import Path
from typing import Any

from warden.config import BudgetProfile


DEFAULT_PRICING_PATH = Path(__file__).resolve().parent / "model_pricing.json"
VALID_MODES = frozenset({"ACTIVE", "TRIAGE_ONLY", "PAUSED"})
VALID_LEDGERS = frozenset({"t1", "t2"})


def validate_cost_usd(value: float) -> float:
    """Ledger amounts have six decimal places. Never round a charge down to zero."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("cost_usd must be a number")
    try:
        amount = float(value)
    except OverflowError as exc:
        raise ValueError("cost_usd is out of range") from exc
    if not math.isfinite(amount) or amount <= 0:
        raise ValueError("cost_usd must be finite and positive")
    rounded = round(amount, 6)
    if not rounded or abs(rounded - amount) > 1e-12:
        raise ValueError("cost_usd must have at most six decimal places")
    return rounded


def _exceeds(spent: float, amount: float, cap: float) -> bool:
    # Compare at ledger precision, including the final microdollar at a cap.
    return round(float(spent) + amount, 6) > float(cap)


def load_pricing(
    pricing_path: Path | None = None,
    *,
    budget_override: BudgetProfile | None = None,
) -> dict[str, Any]:
    path = pricing_path or DEFAULT_PRICING_PATH
    pricing = copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))
    if budget_override is not None:
        pricing["monthly_budget_cap_usd"] = budget_override.monthly_budget_cap_usd
        pricing["provider_prepaid_ceiling_usd"] = budget_override.provider_prepaid_ceiling_usd
        deg = pricing.setdefault("degradation", {})
        deg["level1_throttle_monthly_usd"] = budget_override.level1_throttle_usd
        deg["level2_triage_only_monthly_usd"] = budget_override.level2_triage_only_usd
        deg["level3_paused_monthly_usd"] = budget_override.level3_paused_usd
        deg["hourly_spike_pause_usd"] = budget_override.hourly_spike_pause_usd
        tiers = pricing.setdefault("tiers", {})
        t1 = tiers.setdefault("tier1", {})
        t1["monthly_cap_usd"] = budget_override.tier1_monthly_cap_usd
        t1["daily_cap_usd"] = budget_override.tier1_daily_cap_usd
        t1["sub_bucket_hours"] = budget_override.tier1_sub_bucket_hours
        t1["sub_bucket_cap_usd"] = budget_override.tier1_sub_bucket_cap_usd
        tiers.setdefault("tier2a", {})["monthly_cap_usd"] = budget_override.tier2a_monthly_cap_usd
        tiers.setdefault("tier2b", {})["monthly_cap_usd"] = budget_override.tier2b_monthly_cap_usd
    return pricing


def check_pricing_staleness(
    pricing: dict[str, Any],
    *,
    today: date | None = None,
) -> tuple[bool, int]:
    verified_raw = str(pricing.get("verified_at") or "").strip()
    threshold = int(pricing.get("stale_warning_days", 30))
    now_date = today or datetime.now(timezone.utc).date()
    try:
        verified_date = date.fromisoformat(verified_raw)
    except ValueError:
        return True, 9999
    age_days = max(0, (now_date - verified_date).days)
    return age_days > threshold, age_days


def utc_sub_bucket_key(ts: datetime, *, sub_bucket_hours: int = 6) -> str:
    utc_ts = ts.astimezone(timezone.utc)
    hours = max(1, int(sub_bucket_hours))
    bucket_idx = utc_ts.hour // hours
    return f"{utc_ts.strftime('%Y-%m-%d')}-B{bucket_idx}"


def utc_day_key(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%d")


def utc_hour_key(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H")


def utc_month_key(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m")


def estimate_model_cost_usd(
    pricing: dict[str, Any],
    model: str,
    input_tokens: int,
    output_tokens: int,
    *,
    offpeak: bool = False,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
) -> float:
    forbidden = {str(m).casefold() for m in pricing.get("forbidden_models", [])}
    if model.casefold() in forbidden:
        raise ValueError(f"Model {model!r} is hard-forbidden by model_pricing.json")
    models = pricing.get("models", {})
    if model not in models:
        raise ValueError(f"Unknown model {model!r} not registered in model_pricing.json")
    spec = models[model]
    in_rate = float(spec.get("offpeak_input_per_mtok_usd" if offpeak else "input_per_mtok_usd", spec["input_per_mtok_usd"]))
    out_rate = float(spec.get("offpeak_output_per_mtok_usd" if offpeak else "output_per_mtok_usd", spec["output_per_mtok_usd"]))
    threshold = int(spec.get("tiered_threshold_tokens", 0) or 0)
    if threshold > 0 and input_tokens > threshold:
        mult = float(spec.get("tiered_multiplier", 1.0))
        in_rate *= mult
        out_rate *= mult
    write_mult = float(spec.get("cache_write_multiplier", 1.0))
    read_mult = float(spec.get("cache_read_multiplier", 1.0))
    normal_in = max(0, input_tokens - cache_write_tokens - cache_read_tokens)
    cost = (
        (normal_in * in_rate)
        + (cache_write_tokens * in_rate * write_mult)
        + (cache_read_tokens * in_rate * read_mult)
        + (max(0, output_tokens) * out_rate)
    ) / 1_000_000.0
    return round(cost, 6)


def empty_ledger(ledger_kind: str, month: str, *, target_id: str = "default") -> dict[str, Any]:
    if ledger_kind not in VALID_LEDGERS:
        raise ValueError(f"ledger_kind must be one of {sorted(VALID_LEDGERS)}")
    return {
        "schema_version": 1,
        "target_id": target_id,
        "ledger": ledger_kind,
        "month": month,
        "monthly_usd": 0.0,
        "tier2a_monthly_usd": 0.0,
        "tier2b_monthly_usd": 0.0,
        "daily_usd": {},
        "tier2a_daily_usd": {},
        "tier2b_daily_usd": {},
        "sub_bucket_usd": {},
        "hourly_usd": {},
        "hourly_calls": {},
        "user_daily_calls": {},
        "user_monthly_calls": {},
        "user_dlp_cooldown_until": {},
        "thread_turns": {},
        "thread_last_ts": {},
        "sandbox_violations": 0,
        "public_dlp_blocks": 0,
        "updates": 0,
    }


@dataclass
class GateDecision:
    allowed: bool
    reason: str
    effective_mode: str
    degraded_to_tier0: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "effective_mode": self.effective_mode,
            "degraded_to_tier0": self.degraded_to_tier0,
            "warnings": self.warnings,
        }


class LedgerClient:
    def __init__(
        self,
        *,
        target_id: str = "default",
        pricing: dict[str, Any] | None = None,
        t1_state: dict[str, Any] | None = None,
        t2_state: dict[str, Any] | None = None,
        ai_ops_mode: str = "ACTIVE",
        registry_other_usd: float = 0.0,
        registry_cap_usd: float | None = None,
    ) -> None:
        self.target_id = target_id
        self.pricing = pricing or load_pricing()
        now_month = utc_month_key(datetime.now(timezone.utc))
        self.t1 = t1_state if t1_state is not None else empty_ledger("t1", now_month, target_id=target_id)
        self.t2 = t2_state if t2_state is not None else empty_ledger("t2", now_month, target_id=target_id)
        self.ai_ops_mode = ai_ops_mode if ai_ops_mode in VALID_MODES else "PAUSED"
        self.registry_other_usd = registry_other_usd
        self.registry_cap_usd = registry_cap_usd

    def combined_monthly_usd(self) -> float:
        return round(float(self.t1.get("monthly_usd", 0.0)) + float(self.t2.get("monthly_usd", 0.0)), 6)

    def combined_hourly_usd(self, ts: datetime) -> float:
        hk = utc_hour_key(ts)
        return round(
            float(self.t1.get("hourly_usd", {}).get(hk, 0.0))
            + float(self.t2.get("hourly_usd", {}).get(hk, 0.0)),
            6,
        )

    def _monthly_limit(self) -> float:
        return min(
            float(self.pricing["monthly_budget_cap_usd"]),
            float(self.pricing["degradation"]["level3_paused_monthly_usd"]),
        )

    def _budget_block(self, cost: float, now: datetime) -> str | None:
        monthly = self.combined_monthly_usd()
        if _exceeds(monthly, cost, self._monthly_limit()):
            return "global-monthly-cap-exhausted"
        if self.registry_cap_usd is not None and _exceeds(
            self.registry_other_usd + monthly, cost, self.registry_cap_usd
        ):
            return "registry-monthly-cap-exhausted"
        if _exceeds(self.combined_hourly_usd(now), cost, self.pricing["degradation"]["hourly_spike_pause_usd"]):
            return "hourly-spike-cap-exceeded"
        return None

    def _cooling_down(self, user_id: str, now: datetime) -> bool:
        until = self.t1.get("user_dlp_cooldown_until", {}).get(str(user_id))
        if not until:
            return False
        end = datetime.fromisoformat(until)
        return now < (end if end.tzinfo else end.replace(tzinfo=timezone.utc))

    def compute_effective_mode(self, now: datetime | None = None) -> tuple[str, list[str]]:
        ts = now or datetime.now(timezone.utc)
        warnings: list[str] = []
        if self.ai_ops_mode == "PAUSED":
            return "PAUSED", ["manual-or-persisted-paused"]

        deg = self.pricing["degradation"]
        monthly = self.combined_monthly_usd()
        hourly = self.combined_hourly_usd(ts)

        if int(self.t2.get("sandbox_violations", 0)) > 0:
            return "PAUSED", ["level3-internal-sandbox-violation"]
        if monthly >= self._monthly_limit():
            return "PAUSED", [f"level3-monthly-cap-reached:${monthly:.2f}"]
        if hourly > float(deg["hourly_spike_pause_usd"]):
            return "PAUSED", [f"level3-hourly-spike:${hourly:.2f}"]

        if self.ai_ops_mode == "TRIAGE_ONLY" or monthly >= float(deg["level2_triage_only_monthly_usd"]):
            return "TRIAGE_ONLY", [f"level2-triage-only:${monthly:.2f}"]

        if monthly >= float(deg["level1_throttle_monthly_usd"]):
            warnings.append(f"level1-throttle-offpeak-recommended:${monthly:.2f}")

        stale, age_days = check_pricing_staleness(self.pricing, today=ts.date())
        if stale:
            warnings.append(f"model-pricing-stale:{age_days}d")

        return "ACTIVE", warnings

    def can_run_tier1(
        self,
        *,
        user_id: str,
        thread_id: str,
        estimated_usd: float,
        account_age_days: int = 365,
        is_maintainer: bool = False,
        has_merged_pr: bool = False,
        now: datetime | None = None,
    ) -> GateDecision:
        estimated_usd = validate_cost_usd(estimated_usd)
        ts = now or datetime.now(timezone.utc)
        mode, warnings = self.compute_effective_mode(ts)
        if mode == "PAUSED":
            return GateDecision(False, "ai-ops-paused", mode, degraded_to_tier0=True, warnings=warnings)

        t1_cfg = self.pricing["tiers"]["tier1"]

        if not is_maintainer and not has_merged_pr and account_age_days < int(t1_cfg["min_account_age_days"]):
            return GateDecision(False, "new-account-static-faq-only", mode, degraded_to_tier0=True, warnings=warnings)

        if not is_maintainer and self._cooling_down(user_id, ts):
            return GateDecision(False, "user-dlp-24h-cooldown", mode, degraded_to_tier0=True, warnings=warnings)

        if estimated_usd > float(t1_cfg["single_call_cap_usd"]):
            return GateDecision(False, "tier1-single-call-cap-exceeded", mode, degraded_to_tier0=True, warnings=warnings)

        if _exceeds(self.t1.get("monthly_usd", 0.0), estimated_usd, t1_cfg["monthly_cap_usd"]):
            return GateDecision(False, "tier1-monthly-cap-exhausted", mode, degraded_to_tier0=True, warnings=warnings)
        if blocked := self._budget_block(estimated_usd, ts):
            return GateDecision(False, blocked, mode, degraded_to_tier0=True, warnings=warnings)

        dk = utc_day_key(ts)
        bk = utc_sub_bucket_key(ts, sub_bucket_hours=int(t1_cfg.get("sub_bucket_hours", 6)))
        if _exceeds(self.t1.get("sub_bucket_usd", {}).get(bk, 0.0), estimated_usd, t1_cfg["sub_bucket_cap_usd"]):
            return GateDecision(False, f"tier1-6h-sub-bucket-exhausted:{bk}", mode, degraded_to_tier0=True, warnings=warnings)
        if _exceeds(self.t1.get("daily_usd", {}).get(dk, 0.0), estimated_usd, t1_cfg["daily_cap_usd"]):
            return GateDecision(False, f"tier1-daily-cap-exhausted:{dk}", mode, degraded_to_tier0=True, warnings=warnings)

        hk = utc_hour_key(ts)
        hourly_cap = int(t1_cfg["level2_max_hourly_calls"] if mode == "TRIAGE_ONLY" else t1_cfg["max_hourly_calls"])
        if int(self.t1.get("hourly_calls", {}).get(hk, 0)) >= hourly_cap:
            return GateDecision(False, f"tier1-hourly-call-cap:{hourly_cap}", mode, degraded_to_tier0=True, warnings=warnings)

        if not is_maintainer:
            udk = f"{user_id}:{dk}"
            if int(self.t1.get("user_daily_calls", {}).get(udk, 0)) >= int(t1_cfg["max_user_daily_calls"]):
                return GateDecision(False, "tier1-user-daily-cap", mode, degraded_to_tier0=True, warnings=warnings)
            if int(self.t1.get("user_monthly_calls", {}).get(str(user_id), 0)) >= int(t1_cfg["max_user_monthly_calls"]):
                return GateDecision(False, "tier1-user-monthly-cap", mode, degraded_to_tier0=True, warnings=warnings)

        tid = str(thread_id)
        if int(self.t1.get("thread_turns", {}).get(tid, 0)) >= int(t1_cfg["max_thread_turns"]):
            return GateDecision(False, "tier1-thread-turn-cap", mode, degraded_to_tier0=True, warnings=warnings)
        last_iso = self.t1.get("thread_last_ts", {}).get(tid)
        if last_iso:
            try:
                last_dt = datetime.fromisoformat(last_iso)
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                if (ts - last_dt) < timedelta(minutes=int(t1_cfg["thread_cooldown_minutes"])):
                    return GateDecision(False, "tier1-thread-cooldown", mode, degraded_to_tier0=True, warnings=warnings)
            except ValueError:
                pass

        return GateDecision(True, "ok", mode, degraded_to_tier0=False, warnings=warnings)

    def can_run_tier2(
        self,
        *,
        kind: str,
        estimated_usd: float,
        is_maintainer: bool,
        now: datetime | None = None,
    ) -> GateDecision:
        estimated_usd = validate_cost_usd(estimated_usd)
        ts = now or datetime.now(timezone.utc)
        mode, warnings = self.compute_effective_mode(ts)
        if not is_maintainer:
            return GateDecision(False, "tier2-maintainer-only", mode, warnings=warnings)
        if mode != "ACTIVE":
            return GateDecision(False, f"tier2-blocked-by-mode:{mode}", mode, warnings=warnings)
        if kind not in {"tier2a", "tier2b"}:
            return GateDecision(False, f"invalid-tier2-kind:{kind}", mode, warnings=warnings)

        cfg = self.pricing["tiers"][kind]
        dk = utc_day_key(ts)
        monthly_key = f"{kind}_monthly_usd"
        daily_key = f"{kind}_daily_usd"
        single_cap = float(cfg["single_pr_with_self_heal_cap_usd"] if kind == "tier2a" else cfg["single_rfc_cap_usd"])

        if estimated_usd > single_cap:
            return GateDecision(False, f"{kind}-single-task-cap-exceeded", mode, warnings=warnings)
        if _exceeds(self.t2.get(monthly_key, 0.0), estimated_usd, cfg["monthly_cap_usd"]):
            return GateDecision(False, f"{kind}-monthly-cap-exhausted", mode, warnings=warnings)
        if _exceeds(self.t2.get(daily_key, {}).get(dk, 0.0), estimated_usd, cfg["daily_cap_usd"]):
            return GateDecision(False, f"{kind}-daily-cap-exhausted:{dk}", mode, warnings=warnings)
        if blocked := self._budget_block(estimated_usd, ts):
            return GateDecision(False, blocked, mode, warnings=warnings)

        return GateDecision(True, "ok", mode, warnings=warnings)

    def record_tier1_spend(
        self,
        *,
        user_id: str,
        thread_id: str,
        cost_usd: float,
        now: datetime | None = None,
    ) -> None:
        ts = now or datetime.now(timezone.utc)
        dk = utc_day_key(ts)
        bk = utc_sub_bucket_key(ts, sub_bucket_hours=int(self.pricing["tiers"]["tier1"].get("sub_bucket_hours", 6)))
        hk = utc_hour_key(ts)
        udk = f"{user_id}:{dk}"
        tid = str(thread_id)
        cost = validate_cost_usd(cost_usd)

        self.t1["monthly_usd"] = round(float(self.t1.get("monthly_usd", 0.0)) + cost, 6)
        self.t1.setdefault("daily_usd", {})[dk] = round(float(self.t1["daily_usd"].get(dk, 0.0)) + cost, 6)
        self.t1.setdefault("sub_bucket_usd", {})[bk] = round(float(self.t1["sub_bucket_usd"].get(bk, 0.0)) + cost, 6)
        self.t1.setdefault("hourly_usd", {})[hk] = round(float(self.t1["hourly_usd"].get(hk, 0.0)) + cost, 6)
        self.t1.setdefault("hourly_calls", {})[hk] = int(self.t1["hourly_calls"].get(hk, 0)) + 1
        self.t1.setdefault("user_daily_calls", {})[udk] = int(self.t1["user_daily_calls"].get(udk, 0)) + 1
        self.t1.setdefault("user_monthly_calls", {})[str(user_id)] = int(self.t1["user_monthly_calls"].get(str(user_id), 0)) + 1
        self.t1.setdefault("thread_turns", {})[tid] = int(self.t1["thread_turns"].get(tid, 0)) + 1
        self.t1.setdefault("thread_last_ts", {})[tid] = ts.astimezone(timezone.utc).isoformat()
        self.t1["updates"] = int(self.t1.get("updates", 0)) + 1

    def record_tier2_spend(
        self,
        *,
        kind: str,
        cost_usd: float,
        now: datetime | None = None,
    ) -> None:
        if kind not in {"tier2a", "tier2b"}:
            raise ValueError("kind must be 'tier2a' or 'tier2b'")
        ts = now or datetime.now(timezone.utc)
        dk = utc_day_key(ts)
        hk = utc_hour_key(ts)
        cost = validate_cost_usd(cost_usd)
        monthly_key = f"{kind}_monthly_usd"
        daily_key = f"{kind}_daily_usd"

        self.t2["monthly_usd"] = round(float(self.t2.get("monthly_usd", 0.0)) + cost, 6)
        self.t2[monthly_key] = round(float(self.t2.get(monthly_key, 0.0)) + cost, 6)
        self.t2.setdefault("daily_usd", {})[dk] = round(float(self.t2["daily_usd"].get(dk, 0.0)) + cost, 6)
        self.t2.setdefault(daily_key, {})[dk] = round(float(self.t2[daily_key].get(dk, 0.0)) + cost, 6)
        self.t2.setdefault("hourly_usd", {})[hk] = round(float(self.t2["hourly_usd"].get(hk, 0.0)) + cost, 6)
        self.t2["updates"] = int(self.t2.get("updates", 0)) + 1

    def record_public_dlp_hit(self, *, user_id: str, now: datetime | None = None) -> str:
        ts = now or datetime.now(timezone.utc)
        until = (ts + timedelta(hours=24)).astimezone(timezone.utc).isoformat()
        self.t1.setdefault("user_dlp_cooldown_until", {})[str(user_id)] = until
        self.t1["public_dlp_blocks"] = int(self.t1.get("public_dlp_blocks", 0)) + 1
        mode, _ = self.compute_effective_mode(ts)
        return mode

    def record_internal_sandbox_violation(self, now: datetime | None = None) -> str:
        ts = now or datetime.now(timezone.utc)
        self.t2["sandbox_violations"] = int(self.t2.get("sandbox_violations", 0)) + 1
        self.ai_ops_mode = "PAUSED"
        mode, _ = self.compute_effective_mode(ts)
        return mode

    def status_snapshot(self, now: datetime | None = None) -> dict[str, Any]:
        ts = now or datetime.now(timezone.utc)
        eff_mode, warnings = self.compute_effective_mode(ts)
        stale, age_days = check_pricing_staleness(self.pricing, today=ts.date())
        dk = utc_day_key(ts)
        t1_cfg = self.pricing["tiers"]["tier1"]
        sub_hours = int(t1_cfg.get("sub_bucket_hours", 6))
        sub_cap = float(t1_cfg["sub_bucket_cap_usd"])
        current_bk = utc_sub_bucket_key(ts, sub_bucket_hours=sub_hours)

        buckets = []
        for idx in range(24 // sub_hours):
            bk = f"{dk}-B{idx}"
            spent = round(float(self.t1.get("sub_bucket_usd", {}).get(bk, 0.0)), 6)
            buckets.append({
                "key": bk,
                "window_utc": f"{idx * sub_hours:02d}:00-{(idx + 1) * sub_hours:02d}:00 UTC",
                "spent_usd": spent,
                "cap_usd": sub_cap,
                "utilization_pct": round(min(100.0, (spent / sub_cap) * 100.0), 1) if sub_cap > 0 else 0.0,
                "active": bk == current_bk,
                "exhausted": spent >= sub_cap,
            })

        return {
            "target_id": self.target_id,
            "month": self.t1.get("month") or utc_month_key(ts),
            "configured_mode": self.ai_ops_mode,
            "effective_mode": eff_mode,
            "monthly_budget_cap_usd": float(self.pricing["monthly_budget_cap_usd"]),
            "provider_prepaid_ceiling_usd": float(self.pricing["provider_prepaid_ceiling_usd"]),
            "combined_monthly_usd": self.combined_monthly_usd(),
            "tier1_monthly_usd": round(float(self.t1.get("monthly_usd", 0.0)), 6),
            "tier1_monthly_cap_usd": float(t1_cfg["monthly_cap_usd"]),
            "tier1_daily_usd": round(float(self.t1.get("daily_usd", {}).get(dk, 0.0)), 6),
            "tier1_daily_cap_usd": float(t1_cfg["daily_cap_usd"]),
            "tier2_monthly_usd": round(float(self.t2.get("monthly_usd", 0.0)), 6),
            "tier2a_monthly_usd": round(float(self.t2.get("tier2a_monthly_usd", 0.0)), 6),
            "tier2a_monthly_cap_usd": float(self.pricing["tiers"]["tier2a"]["monthly_cap_usd"]),
            "tier2b_monthly_usd": round(float(self.t2.get("tier2b_monthly_usd", 0.0)), 6),
            "tier2b_monthly_cap_usd": float(self.pricing["tiers"]["tier2b"]["monthly_cap_usd"]),
            "current_6h_bucket": current_bk,
            "sub_buckets": buckets,
            "public_dlp_blocks": int(self.t1.get("public_dlp_blocks", 0)),
            "active_dlp_cooldowns": sum(
                self._cooling_down(uid, ts) for uid in self.t1.get("user_dlp_cooldown_until", {})
            ),
            "sandbox_violations": int(self.t2.get("sandbox_violations", 0)),
            "pricing_verified_at": self.pricing.get("verified_at"),
            "pricing_stale": stale,
            "pricing_age_days": age_days,
            "forbidden_models": list(self.pricing.get("forbidden_models", [])),
            "warnings": warnings,
        }
