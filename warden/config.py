"""Zero-dependency YAML-subset & JSON loader + fail-closed schema validation for Warden.

Supports clean human-editable `warden.config.yaml` files without requiring PyYAML so
all Warden security gates and control-plane commands run reliably in isolated `python -I`.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
import hashlib
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
from typing import Any

from warden.repo_io import checked_root


VALID_MODES = frozenset({"ACTIVE", "TRIAGE_ONLY", "PAUSED"})
_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate key: {key!r}")
        result[key] = value
    return result


def _strict_json(text: str) -> Any:
    def invalid(value: str) -> None:
        raise ValueError(f"Invalid numeric constant {value}")
    return json.loads(text, object_pairs_hook=_unique_object, parse_constant=invalid)


def _strip_inline_comment(raw: str) -> str:
    """Strip unquoted `# ...` inline comments safely."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val in {"null", "Null", "NULL", "~"}:
        return None
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return _strict_json(val)
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if (val.startswith("[") and val.endswith("]")) or (val.startswith("{") and val.endswith("}")):
        return _strict_json(val)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", val):
        return int(val)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+", val):
        return float(val)
    return val


def _split_key_value(line: str) -> tuple[str, str]:
    """Split a YAML mapping line `key: value` respecting quoted keys."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(line) or line[idx + 1].isspace():
                key = _parse_scalar(line[:idx])
                return str(key), line[idx + 1 :].strip()
    raise ValueError(f"Invalid YAML mapping line: {line!r}")


def parse_yaml_subset(text: str) -> Any:
    """Parse indented YAML mappings, sequences, scalars, and comments (zero external deps)."""
    stripped_doc = text.lstrip()
    if stripped_doc.startswith("{") or stripped_doc.startswith("["):
        return _strict_json(text)

    tokens: list[tuple[int, str]] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError("Tabs are not allowed for YAML indentation")
        cleaned = _strip_inline_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned[indent:]))

    if not tokens:
        return {}

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        indent, content = tokens[idx]
        if indent < min_indent:
            return {}, idx
        if content == "-" or content.startswith("- "):
            return _parse_list(idx, indent)
        return _parse_dict(idx, indent)

    def _parse_list(idx: int, base_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        n = len(tokens)
        while idx < n:
            indent, content = tokens[idx]
            if indent < base_indent:
                break
            if indent != base_indent or not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            idx += 1
            if not rest:
                if idx < n and tokens[idx][0] > base_indent:
                    child, idx = _parse_block(idx, tokens[idx][0])
                    items.append(child)
                else:
                    items.append(None)
                continue
            # Inline mapping item `- key: value` possibly followed by nested keys
            try:
                k, v_raw = _split_key_value(rest)
                is_map_item = True
            except ValueError:
                k, v_raw = "", ""
                is_map_item = False
            if is_map_item and not (rest.startswith('"') or rest.startswith("'")):
                item_indent = base_indent + 2
                entry: dict[str, Any] = {}
                if v_raw:
                    entry[k] = _parse_scalar(v_raw)
                elif idx < n and tokens[idx][0] > item_indent:
                    entry[k], idx = _parse_block(idx, tokens[idx][0])
                else:
                    entry[k] = None
                if idx < n and tokens[idx][0] == item_indent and not tokens[idx][1].startswith("- "):
                    more, idx = _parse_dict(idx, item_indent)
                    if k in more:
                        raise ValueError(f"Duplicate key: {k!r}")
                    entry.update(more)
                items.append(entry)
            else:
                items.append(_parse_scalar(rest))
        return items, idx

    def _parse_dict(idx: int, base_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        n = len(tokens)
        while idx < n:
            indent, content = tokens[idx]
            if indent < base_indent:
                break
            if indent != base_indent:
                raise ValueError(f"Unexpected indentation {indent} (expected {base_indent}) at: {content!r}")
            if content == "-" or content.startswith("- "):
                break
            key, val_raw = _split_key_value(content)
            if key in mapping:
                raise ValueError(f"Duplicate key: {key!r}")
            idx += 1
            if val_raw:
                mapping[key] = _parse_scalar(val_raw)
            else:
                if idx < n and tokens[idx][0] > base_indent:
                    child, idx = _parse_block(idx, tokens[idx][0])
                    mapping[key] = child
                elif idx < n and tokens[idx][0] == base_indent and (
                    tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")
                ):
                    child, idx = _parse_list(idx, base_indent)
                    mapping[key] = child
                else:
                    mapping[key] = None
        return mapping, idx

    parsed, next_idx = _parse_block(0, tokens[0][0])
    if next_idx != len(tokens):
        raise ValueError(f"Trailing unparsed YAML near: {tokens[next_idx][1]!r}")
    return parsed


@dataclass(frozen=True)
class MaintenanceProfile:
    adaptive: bool = True
    min_hours: int = 1
    base_hours: int = 6
    max_hours: int = 24
    stable_runs: int = 3
    retention: int = 120
    timeout_seconds: int = 180
    poll_seconds: int = 60


@dataclass(frozen=True)
class PolicyProfile:
    layer_c_constitutional: tuple[str, ...] = ()
    layer_c_core: tuple[str, ...] = ()
    layer_a: tuple[str, ...] = ()
    max_source_files: int = 5
    max_source_net_lines: int = 200
    max_test_changed_lines: int = 300
    repeated_touch_days: int = 14
    repeated_touch_threshold: int = 2
    js_tauri_bridge_allowlist: tuple[str, ...] = ()


@dataclass(frozen=True)
class BudgetProfile:
    monthly_budget_cap_usd: float = 45.0
    provider_prepaid_ceiling_usd: float = 48.0
    tier1_monthly_cap_usd: float = 8.0
    tier1_daily_cap_usd: float = 0.4
    tier1_sub_bucket_hours: int = 6
    tier1_sub_bucket_cap_usd: float = 0.1
    tier2a_monthly_cap_usd: float = 27.0
    tier2b_monthly_cap_usd: float = 10.0
    level1_throttle_usd: float = 30.0
    level2_triage_only_usd: float = 40.0
    level3_paused_usd: float = 45.0
    hourly_spike_pause_usd: float = 3.0


@dataclass(frozen=True)
class BrandWhitelistRule:
    directory: str
    ext: str
    max_bytes: int
    proprietary: bool = False


@dataclass(frozen=True)
class ProjectIconRule(BrandWhitelistRule):
    """Independent PNG authorization. Keep the existing audit identity for other formats."""
    filename: str = ""
    pinned_sha256: str = ""
    license_id: str = ""


@dataclass(frozen=True)
class LicenseBoundaryProfile:
    enabled: bool = False
    packages_dir: str = "packages"
    required_packages: tuple[str, ...] = ()
    forbidden_agpl_roots: tuple[str, ...] = ()


@dataclass(frozen=True)
class SecurityProfile:
    brand_manifest_path: str | None = None
    brand_whitelist_dirs: dict[str, BrandWhitelistRule] = field(default_factory=dict)
    license_boundary: LicenseBoundaryProfile = field(default_factory=LicenseBoundaryProfile)
    embedded_ops_candidates: tuple[str, ...] = ()


@dataclass(frozen=True)
class TriageProfile:
    faq_index_path: str = "docs/faq-index.json"
    min_account_age_days: int = 14
    max_users_per_batch: int = 5
    allowed_labels: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class SponsorProfile:
    catalog_path: str | None = None
    stage: str = "stage_0_official_direct_only"
    revocation_domain_prefix: str = "warden-provider-revocations-v1\n"
    revocation_public_key_hex: str = ""
    revocation_url: str = ""
    max_sponsor_ttl_days: int = 90
    max_revocation_ttl_days: int = 30
    max_single_partner_share: float = 0.6


@dataclass(frozen=True)
class TargetRepoConfig:
    id: str
    name: str
    description: str
    repo_slug: str
    local_path: Path | None
    default_branch: str
    enabled: bool
    ai_ops_mode: str
    pr_intake_freeze: bool
    command_prefix: str
    rfc_command: str
    draft_rfc_command: str
    governance: dict[str, Any]
    budget: BudgetProfile
    policy: PolicyProfile
    triage: TriageProfile
    security: SecurityProfile
    sponsors: SponsorProfile
    maturity: dict[str, Any]

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "repo_slug": self.repo_slug,
            "local_path": str(self.local_path) if self.local_path else None,
            # Existence is known only at observation time. Listing cached projects does no probing.
            "local_exists": None,
            "default_branch": self.default_branch,
            "enabled": self.enabled,
            "ai_ops_mode": self.ai_ops_mode,
            "pr_intake_freeze": self.pr_intake_freeze,
            "command_prefix": self.command_prefix,
            "rfc_command": self.rfc_command,
            "draft_rfc_command": self.draft_rfc_command,
            "budget": {
                "monthly_budget_cap_usd": self.budget.monthly_budget_cap_usd,
                "provider_prepaid_ceiling_usd": self.budget.provider_prepaid_ceiling_usd,
                "tier1_daily_cap_usd": self.budget.tier1_daily_cap_usd,
                "tier1_sub_bucket_hours": self.budget.tier1_sub_bucket_hours,
                "tier1_sub_bucket_cap_usd": self.budget.tier1_sub_bucket_cap_usd,
            },
            "governance": self.governance,
            "sponsors_stage": self.sponsors.stage,
            "maturity_end_state": self.maturity.get("end_state_license"),
        }


@dataclass(frozen=True)
class WardenConfig:
    config_path: Path
    root_dir: Path
    name: str
    state_dir: Path
    pricing_file: Path
    bind_host: str
    bind_port: int
    cron_inactivity_warning_days: int
    cron_inactivity_critical_days: int
    targets: dict[str, TargetRepoConfig]
    maintenance: MaintenanceProfile = field(default_factory=MaintenanceProfile)
    config_digest: str = ""
    operations: dict[str, Any] = field(default_factory=dict)

    def get_target(self, target_id: str) -> TargetRepoConfig:
        if target_id not in self.targets:
            available = ", ".join(sorted(self.targets)) or "(none)"
            raise KeyError(f"Unknown target {target_id!r}. Registered targets: {available}")
        target = self.targets[target_id]
        if not target.enabled:
            raise ValueError(f"Target {target_id!r} is disabled")
        return target

    def unchanged(self) -> bool:
        if not self.config_digest:
            return True
        try:
            return hashlib.sha256(self.config_path.read_bytes()).hexdigest() == self.config_digest
        except OSError:
            return False

    def output_path(self, path: Path) -> Path:
        """Check every registered project, including disabled ones, before creating output."""
        return guard_output(path, [t.local_path for t in self.targets.values() if t.local_path])


def guard_output(path: Path, roots: list[Path]) -> Path:
    path = checked_root(Path(path))
    resolved = path.resolve()
    for root in roots:
        if resolved.is_relative_to(root) or resolved.is_relative_to(root.resolve()):
            raise ValueError("Warden output must be outside all registered target repositories")
    if resolved.is_file() and resolved.stat().st_nlink > 1:
        raise ValueError("Refusing linked output path")
    return resolved


def _boolean(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be true or false (without quotes)")
    return value


def _integer(value: Any, name: str, *, low: int = 1, high: int = 1_000_000) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in {low}..{high}")
    return value


def _fraction(value: Any, name: str) -> float:
    if type(value) not in {int, float} or not 0 <= value <= 1:
        raise ValueError(f"{name} must be a number in 0..1")
    return float(value)


def _mapping(raw: dict[str, Any], name: str) -> dict[str, Any]:
    value = raw.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a mapping")
    return value


def _check_keys(mapping: dict[str, Any], context: str, schema: type | set[str]) -> None:
    allowed = schema if isinstance(schema, set) else {f.name for f in fields(schema)}
    unknown = mapping.keys() - allowed
    if unknown:
        raise ValueError(f"Unknown {context} keys: {sorted(unknown)}")


def _strings(mapping: dict[str, Any], context: str, *keys: str) -> None:
    for key in keys:
        if key in mapping and (not isinstance(mapping[key], str) or not mapping[key].strip()):
            raise ValueError(f"{context}.{key} must be a nonempty string")


def _lists(mapping: dict[str, Any], context: str, *keys: str) -> None:
    for key in keys:
        if key in mapping and not isinstance(mapping[key], list):
            raise ValueError(f"{context}.{key} must be a list")


def _relative_path(value: str) -> None:
    if (not isinstance(value, str) or not value.strip() or PureWindowsPath(value).anchor
            or ":" in value or "\\" in value or {"", ".", ".."} & set(value.split("/"))
            or any(ord(c) < 32 for c in value)):
        raise ValueError("Expected a safe relative repository path with forward slashes")


def _load_maintenance(raw: dict[str, Any]) -> MaintenanceProfile:
    defaults = MaintenanceProfile()
    limits = {
        "min_hours": (1, 24), "base_hours": (1, 24), "max_hours": (1, 24),
        "stable_runs": (2, 100), "retention": (12, 1000),
        "timeout_seconds": (10, 1800), "poll_seconds": (5, 3600),
    }
    unknown = set(raw) - set(asdict(defaults))
    if unknown:
        raise ValueError(f"Unknown control_plane.maintenance keys: {sorted(unknown)}")
    profile = MaintenanceProfile(
        adaptive=_boolean(raw.get("adaptive", True), "adaptive"),
        **{name: _integer(raw.get(name, getattr(defaults, name)), name, low=lo, high=hi)
           for name, (lo, hi) in limits.items()},
    )
    if not profile.min_hours <= profile.base_hours <= profile.max_hours:
        raise ValueError("Expected maintenance min_hours <= base_hours <= max_hours")
    return profile


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ValueError(f"Expected list of strings, got {type(raw).__name__}")
    return tuple(x.strip() for x in raw)


def validate_target_id(value: Any) -> str:
    if not isinstance(value, str) or not _TARGET_ID_RE.fullmatch(value.strip()):
        raise ValueError("Invalid target ID. Use --id with 2 to 64 lowercase letters, digits, _ or -")
    return value.strip()


def validate_slug(value: Any, tid: str) -> str:
    if not isinstance(value, str) or (value and (
            not _SLUG_RE.fullmatch(value) or value.split("/")[1] in {".", ".."})):
        raise ValueError(f"Target {tid}: repo_slug must be owner/repo or empty for local-only")
    return value


def load_warden_config(config_path: Path | str | None = None) -> WardenConfig:
    """Load and validate `warden.config.yaml` (or JSON) with fail-closed checks."""
    if config_path is None:
        cfg_path = (Path.cwd() / "warden.config.yaml").resolve()
    else:
        cfg_path = Path(config_path).resolve()

    if not cfg_path.is_file():
        raise FileNotFoundError(f"Warden config not found: {cfg_path}")

    source = cfg_path.read_bytes()
    raw = parse_yaml_subset(source.decode("utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError("Warden config root must be a mapping")
    if type(raw.get("schema_version")) is not int or raw["schema_version"] != 1:
        raise ValueError(f"Unsupported schema_version: {raw.get('schema_version')!r} (expected 1)")

    _check_keys(raw, "registry", {"schema_version", "control_plane", "targets"})
    root_dir = cfg_path.parent
    cp = _mapping(raw, "control_plane")

    _check_keys(cp, "control_plane", {
        "state_dir", "pricing_file", "name", "bind_host", "bind_port", "maintenance", "operations",
        "cron_inactivity_warning_days", "cron_inactivity_critical_days",
    })
    _strings(cp, "control_plane", "state_dir", "pricing_file", "name", "bind_host")
    state_dir = root_dir / cp.get("state_dir", ".warden-state")
    pricing_file = ((root_dir / str(cp["pricing_file"])).resolve() if "pricing_file" in cp
                    else Path(__file__).resolve().parent / "engine" / "model_pricing.json")
    bind_host = str(cp.get("bind_host") or "127.0.0.1").strip()
    if bind_host != "127.0.0.1":
        raise ValueError("Warden must bind to 127.0.0.1")
    bind_port = _integer(cp.get("bind_port", 8787), "bind_port", low=0, high=65535)
    warning_days = _integer(cp.get("cron_inactivity_warning_days", 45), "cron_inactivity_warning_days")
    critical_days = _integer(cp.get("cron_inactivity_critical_days", 55), "cron_inactivity_critical_days")
    if warning_days >= critical_days:
        raise ValueError("cron_inactivity_warning_days must be less than cron_inactivity_critical_days")
    maintenance = _load_maintenance(_mapping(cp, "maintenance"))

    raw_targets = raw.get("targets") or []
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ValueError("Warden config must declare at least one target in `targets`")

    targets: dict[str, TargetRepoConfig] = {}
    for item in raw_targets:
        if not isinstance(item, dict):
            raise ValueError("Each target entry must be a mapping")
        tid = validate_target_id(item.get("id"))
        _check_keys(item, f"target {tid}", TargetRepoConfig)
        _strings(item, tid, "name", "default_branch", "ai_ops_mode")
        if tid in targets:
            raise ValueError(f"Duplicate target id: {tid!r}")

        ai_ops_mode = item.get("ai_ops_mode", "ACTIVE").strip().upper()
        if ai_ops_mode not in VALID_MODES:
            raise ValueError(f"Target {tid}: invalid ai_ops_mode {ai_ops_mode!r}")

        enabled = _boolean(item.get("enabled", True), f"{tid}.enabled")
        local_raw = item.get("local_path")
        if local_raw is not None and (not isinstance(local_raw, str) or not local_raw.strip()):
            raise ValueError(f"Target {tid}: local_path must be a nonempty path")
        if local_raw and local_raw.startswith(("\\\\", "//")):
            raise ValueError("Only local worktrees are supported")
        # Keep link components intact for the observer to reject on a per-target basis.
        local_path = Path(os.path.abspath(root_dir / local_raw)) if local_raw else None
        if local_path and enabled:
            if any(t.enabled and t.local_path == local_path for t in targets.values()):
                raise ValueError(f"Target {tid}: duplicate enabled local_path")
        slug = validate_slug(item.get("repo_slug", ""), tid)

        b_raw = _mapping(item, "budget")
        for key, value in b_raw.items():
            if key not in asdict(BudgetProfile()) or type(value) not in {float, int}:
                raise ValueError(f"Target {tid}: invalid budget field {key!r} (expected a number)")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"Target {tid}: {key} must be finite and positive")
        budget = BudgetProfile(
            monthly_budget_cap_usd=float(b_raw.get("monthly_budget_cap_usd", 45.0)),
            provider_prepaid_ceiling_usd=float(b_raw.get("provider_prepaid_ceiling_usd", 48.0)),
            tier1_monthly_cap_usd=float(b_raw.get("tier1_monthly_cap_usd", 8.0)),
            tier1_daily_cap_usd=float(b_raw.get("tier1_daily_cap_usd", 0.4)),
            tier1_sub_bucket_hours=_integer(b_raw.get("tier1_sub_bucket_hours", 6), "tier1_sub_bucket_hours", low=6, high=6),
            tier1_sub_bucket_cap_usd=float(b_raw.get("tier1_sub_bucket_cap_usd", 0.1)),
            tier2a_monthly_cap_usd=float(b_raw.get("tier2a_monthly_cap_usd", 27.0)),
            tier2b_monthly_cap_usd=float(b_raw.get("tier2b_monthly_cap_usd", 10.0)),
            level1_throttle_usd=float(b_raw.get("level1_throttle_usd", 30.0)),
            level2_triage_only_usd=float(b_raw.get("level2_triage_only_usd", 40.0)),
            level3_paused_usd=float(b_raw.get("level3_paused_usd", 45.0)),
            hourly_spike_pause_usd=float(b_raw.get("hourly_spike_pause_usd", 3.0)),
        )
        if (budget.monthly_budget_cap_usd > 45.0 or budget.provider_prepaid_ceiling_usd > 48.0
                or budget.tier1_daily_cap_usd > 0.4 or budget.tier1_sub_bucket_cap_usd > 0.1):
            raise ValueError(f"Target {tid}: charter limits are $45/month, $48 prepaid, Tier 1 $0.40/day and $0.10/6h")
        if not (budget.level1_throttle_usd <= budget.level2_triage_only_usd <= budget.level3_paused_usd <= 45):
            raise ValueError(f"Target {tid}: invalid budget degradation thresholds")

        p_raw = _mapping(item, "policy")
        _check_keys(p_raw, f"{tid}.policy", PolicyProfile)
        _lists(p_raw, "policy", "layer_a", "layer_c_core", "layer_c_constitutional", "js_tauri_bridge_allowlist")
        policy = PolicyProfile(
            layer_c_constitutional=_as_str_tuple(p_raw.get("layer_c_constitutional")),
            layer_c_core=_as_str_tuple(p_raw.get("layer_c_core")),
            layer_a=_as_str_tuple(p_raw.get("layer_a")),
            max_source_files=_integer(p_raw.get("max_source_files", 5), "max_source_files"),
            max_source_net_lines=_integer(p_raw.get("max_source_net_lines", 200), "max_source_net_lines"),
            max_test_changed_lines=_integer(p_raw.get("max_test_changed_lines", 300), "max_test_changed_lines"),
            repeated_touch_days=_integer(p_raw.get("repeated_touch_days", 14), "repeated_touch_days"),
            repeated_touch_threshold=_integer(p_raw.get("repeated_touch_threshold", 2), "repeated_touch_threshold"),
            js_tauri_bridge_allowlist=_as_str_tuple(p_raw.get("js_tauri_bridge_allowlist")),
        )

        t_raw = _mapping(item, "triage")
        _check_keys(t_raw, f"{tid}.triage", TriageProfile)
        _strings(t_raw, "triage", "faq_index_path")
        _lists(t_raw, "triage", "allowed_labels")
        triage = TriageProfile(
            faq_index_path=str(t_raw.get("faq_index_path") or "docs/faq-index.json"),
            min_account_age_days=_integer(t_raw.get("min_account_age_days", 14), "min_account_age_days"),
            max_users_per_batch=_integer(t_raw.get("max_users_per_batch", 5), "max_users_per_batch"),
            allowed_labels=frozenset(_as_str_tuple(t_raw.get("allowed_labels"))),
        )

        s_raw = _mapping(item, "security")
        _check_keys(s_raw, f"{tid}.security", SecurityProfile)
        _strings(s_raw, "security", "brand_manifest_path")
        _lists(s_raw, "security", "embedded_ops_candidates")
        wl_dirs: dict[str, BrandWhitelistRule] = {}
        raw_wl = _mapping(s_raw, "brand_whitelist_dirs")
        for dir_key, rule in raw_wl.items():
            if not isinstance(rule, dict):
                raise ValueError("Brand whitelist entry must be a mapping")
            icon_fields = {"filename", "pinned_sha256", "license_id"}
            _check_keys(rule, "brand whitelist", {"ext", "max_bytes", "proprietary"} | icon_fields)
            _strings(rule, "brand whitelist", "ext", *icon_fields)
            directory = dir_key.strip().rstrip("/")
            if directory in wl_dirs:
                raise ValueError("Duplicate brand directory")
            _relative_path(directory)
            ext = str(rule.get("ext") or "").lower()
            if ext == ".png":
                if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*\.png", rule.get("filename", ""))
                        or not re.fullmatch(r"[a-f0-9]{64}", rule.get("pinned_sha256", ""))
                        or not re.fullmatch(r"LicenseRef-[A-Za-z0-9.-]+", rule.get("license_id", ""))
                        or rule.get("proprietary") is not True):
                    raise ValueError("PNG project icons require a filename, SHA-256, license and proprietary flag")
            elif icon_fields.intersection(rule):
                raise ValueError("Project icon pins apply only to .png rules")
            base_rule = BrandWhitelistRule(
                directory=directory, ext=ext,
                max_bytes=_integer(rule.get("max_bytes", 512000), "max_bytes", high=100_000_000),
                proprietary=_boolean(rule.get("proprietary", False), "proprietary"),
            )
            wl_dirs[directory] = (ProjectIconRule(**asdict(base_rule), **{key: rule[key] for key in icon_fields})
                                  if ext == ".png" else base_rule)
        lb_raw = _mapping(s_raw, "license_boundary")
        _check_keys(lb_raw, f"{tid}.license_boundary", LicenseBoundaryProfile)
        _strings(lb_raw, "license_boundary", "packages_dir")
        _lists(lb_raw, "license_boundary", "required_packages", "forbidden_agpl_roots")
        lic_boundary = LicenseBoundaryProfile(
            enabled=_boolean(lb_raw.get("enabled", False), "license_boundary.enabled"),
            packages_dir=str(lb_raw.get("packages_dir") or "packages"),
            required_packages=_as_str_tuple(lb_raw.get("required_packages")),
            forbidden_agpl_roots=_as_str_tuple(lb_raw.get("forbidden_agpl_roots")),
        )
        security = SecurityProfile(
            brand_manifest_path=str(s_raw["brand_manifest_path"]) if s_raw.get("brand_manifest_path") else None,
            brand_whitelist_dirs=wl_dirs,
            license_boundary=lic_boundary,
            embedded_ops_candidates=_as_str_tuple(s_raw.get("embedded_ops_candidates")),
        )

        sp_raw = _mapping(item, "sponsors")
        _check_keys(sp_raw, f"{tid}.sponsors", SponsorProfile)
        _strings(sp_raw, "sponsors", "catalog_path", "stage", "revocation_domain_prefix")
        for key in ("revocation_public_key_hex", "revocation_url"):
            if key in sp_raw and not isinstance(sp_raw[key], str):
                raise ValueError(f"sponsors.{key} must be a string")
        sponsors = SponsorProfile(
            catalog_path=str(sp_raw["catalog_path"]) if sp_raw.get("catalog_path") else None,
            stage=str(sp_raw.get("stage") or "stage_0_official_direct_only"),
            revocation_domain_prefix=str(sp_raw.get("revocation_domain_prefix") or "warden-provider-revocations-v1\n"),
            revocation_public_key_hex=str(sp_raw.get("revocation_public_key_hex") or "").strip(),
            revocation_url=str(sp_raw.get("revocation_url") or "").strip(),
            max_sponsor_ttl_days=_integer(sp_raw.get("max_sponsor_ttl_days", 90), "max_sponsor_ttl_days", high=90),
            max_revocation_ttl_days=_integer(sp_raw.get("max_revocation_ttl_days", 30), "max_revocation_ttl_days", high=30),
            max_single_partner_share=_fraction(sp_raw.get("max_single_partner_share", 0.6), "max_single_partner_share"),
        )

        governance = _mapping(item, "governance")
        _check_keys(governance, f"{tid}.governance", {
            "workflows", "required_files", "required_checks", "maintainer_weekly_hours",
            "review_windows_per_week", "weekly_feature_pr_cap", "active_rfc_cap",
            "claim_lock_hours", "freeze_valve_days",
        })
        _lists(governance, "governance", "required_files", "required_checks")
        for key in ("required_files", "required_checks"):
            if key in governance:
                values = _as_str_tuple(governance[key])
                if len(set(values)) != len(values):
                    raise ValueError(f"Duplicate entry in governance.{key}")
                governance[key] = list(values)
        if governance.get("workflows", "required") not in ("required", "auto"):
            raise ValueError(f"Target {tid}: workflows must be required or auto")
        for rel in (
            *_as_str_tuple(governance.get("required_files")), *security.embedded_ops_candidates,
            triage.faq_index_path, lic_boundary.packages_dir, *lic_boundary.required_packages,
            security.brand_manifest_path, sponsors.catalog_path,
        ):
            if rel is not None:
                _relative_path(rel)
        for field_name in ("command_prefix", "rfc_command", "draft_rfc_command"):
            if field_name in item and not re.fullmatch(r"/[a-zA-Z][a-zA-Z0-9_-]{0,63}", str(item[field_name])):
                raise ValueError(f"Target {tid}: invalid {field_name}")
        targets[tid] = TargetRepoConfig(
            id=tid,
            name=str(item.get("name") or tid),
            description=str(item.get("description") or ""),
            repo_slug=slug,
            local_path=local_path,
            default_branch=str(item.get("default_branch") or "main"),
            enabled=enabled,
            ai_ops_mode=ai_ops_mode,
            pr_intake_freeze=_boolean(item.get("pr_intake_freeze", False), "pr_intake_freeze"),
            command_prefix=str(item.get("command_prefix") or "/warden-fix"),
            rfc_command=str(item.get("rfc_command") or "/approve-rfc"),
            draft_rfc_command=str(item.get("draft_rfc_command") or "/draft-rfc"),
            governance=governance,
            budget=budget,
            policy=policy,
            triage=triage,
            security=security,
            sponsors=sponsors,
            maturity=_mapping(item, "maturity"),
        )

    roots = [t.local_path for t in targets.values() if t.local_path]
    state_dir = guard_output(state_dir, roots)
    guard_output(state_dir / "warden.db", roots)
    operations = {}
    if "operations" in cp:
        from warden.ops.registry import validate_operations
        operations = validate_operations(_mapping(cp, "operations"), targets)
    return WardenConfig(
        config_path=cfg_path,
        root_dir=root_dir,
        name=str(cp.get("name") or "Warden"),
        state_dir=state_dir,
        pricing_file=pricing_file,
        bind_host=bind_host,
        bind_port=bind_port,
        cron_inactivity_warning_days=warning_days,
        cron_inactivity_critical_days=critical_days,
        targets=targets,
        maintenance=maintenance,
        config_digest=hashlib.sha256(source).hexdigest(),
        operations=operations,
    )
