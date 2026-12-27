"""Warden unified Control Plane orchestration service shared by CLI, HTTP API, and tests."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
import sqlite3
from typing import Any

from warden.config import WardenConfig, load_warden_config
from warden.fleet import Fleet
from warden.identity import registry_key
from warden.ledger_service import LedgerService
from warden.watch import ForegroundWatch
from warden.emitter.thin_workflows import (
    emit_thin_bundle,
    render_slimming_migration_plan,
    render_thin_observer_manifest,
    render_thin_reusable_caller_workflow,
)
from warden.engine.policy import (
    audit_unified_diff,
    check_paths_policy,
    classify_path,
    scan_js_security,
    scan_python_ast,
)
from warden.engine.revocation import (
    RevocationError,
    build_and_sign_revocation,
    crypto_backend_name,
    generate_ed25519_keypair,
    verify_revocation_payload,
)
from warden.engine.sanitize import estimate_tokens, sanitize_markdown
from warden.engine.triage import is_sponsor_conflict_post, render_frozen_spec_card, select_triage_credential_slot
from warden.observer import github_observer
from warden.observer.snapshot_store import SnapshotStore


class WardenControlPlane:
    def __init__(self, config: WardenConfig) -> None:
        self.config = config
        config.output_path(config.state_dir / "warden.db")
        self.store = SnapshotStore(config.state_dir)
        self.fleet = Fleet(config, self.store)
        self.watch = ForegroundWatch(self.fleet)
        self.ledgers = LedgerService(config, self.store)

    @cached_property
    def ops(self):
        from warden.ops.runtime import Operations
        return Operations(self)

    @classmethod
    def from_config_path(cls, config_path: Path | str | None = None) -> "WardenControlPlane":
        return cls(load_warden_config(config_path))

    def get_fleet(self) -> dict:
        from warden.observer.worker import ConfigChanged
        view = self.fleet.summary() | {"watch": self.watch.status()}
        if self.config.operations.get("enabled") and not view.get("restart_required"):
            try:
                # Never mix worktree gate results with unreviewed operations tickets.
                data = self.ops.queue.dashboard(limit=1)
                scheduler = data["processes"].get("scheduler", {})
                live = scheduler.get("alive") and scheduler.get("state") != "degraded"
                view["review"] = {
                    "pending": sum(data["counts"].get(k, 0) for k in
                                   ("pending_approval", "needs_review", "unknown", "failed")),
                    "ready": data["counts"].get("ready", 0),
                    "scheduled": sorted(tid for tid, name in self.ops.pump.catalog
                                        if live and name == "gate"),
                }
            except (ConfigChanged, sqlite3.Error, OSError, ValueError, KeyError):
                view["review"] = None
        return view

    def _optional_ledger(self, target_id: str) -> tuple[dict | None, str | None]:
        """An unavailable simulation must not hide a saved inspection or prevent other tools loading."""
        try:
            return self.ledger_status(target_id), None
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, sqlite3.Error):
            return None, "预算演练不可用。请检查本机费率文件和演练账本。巡检结果不受影响。"

    def list_targets(self) -> list[dict[str, Any]]:
        rows = {row["id"]: row for row in self.fleet.summary()["projects"]}
        results = []
        for target in self.config.targets.values():
            row = rows[target.id]
            frame = row["last"] or {}
            summary = target.to_summary_dict()
            summary.update(
                latest_audit_at=frame.get("audited_at"), status=row["status"], due=row["due"],
                latest_summary=({k: frame[k] for k in ("gates_passed", "gates_total")} if frame else None),
                effective_mode=None, combined_monthly_usd=None, simulation_only=True,
            )
            if target.enabled:
                ledger, summary["ledger_error"] = self._optional_ledger(target.id)
                if ledger:
                    summary["effective_mode"] = ledger["effective_mode"]
                    summary["combined_monthly_usd"] = ledger["combined_monthly_usd"]
            results.append(summary)
        return results

    def run_audit(self, target_id: str) -> dict[str, Any]:
        result = self.fleet.inspect(target_id)
        assert result is not None  # an explicit inspection never skips a not-yet-due target
        return result

    def get_target_overview(self, target_id: str) -> dict[str, Any]:
        """Cache reads are side-effect free, including the first view of a new target."""
        target = self.config.get_target(target_id)
        project, audit = self.fleet.detail(target_id)
        local_audit = (dict(audit, data_source="cached_local_scan", snapshot_id=project["last"]["snapshot_id"])
                       if audit else {"target_id": target_id, "available": False, "data_source": "not_scanned"})
        ledger, ledger_error = self._optional_ledger(target_id)
        return {
            "control_plane": {
                "name": self.config.name, "ed25519_backend": crypto_backend_name(),
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "restart_required": self.fleet.restart_required(),
            },
            "target": target.to_summary_dict(), "project": project, "local_audit": local_audit,
            "github_telemetry": github_observer.offline_telemetry(target),
            "ledger": ledger, "ledger_error": ledger_error, "snapshot_history": project["history"],
            "events": self.store.list_events(registry_key(target), limit=20),
        }

    def read_github(self, target_id: str) -> dict:
        self.fleet.require_current()
        target = self.config.get_target(target_id)
        telemetry = github_observer.collect_github_telemetry(target)
        self.fleet.require_current()
        return telemetry

    def simulate_policy(
        self,
        target_id: str,
        *,
        paths: list[str] | None = None,
        diff_text: str = "",
        python_source: str = "",
        python_path: str = "tests/test_sample.py",
        js_source: str = "",
        js_path: str = "web/command-palette.js",
        explicit_allow: list[str] | None = None,
        rfc_approved: bool = False,
    ) -> dict[str, Any]:
        target = self.config.get_target(target_id)
        allow = explicit_allow or []
        path_results = []
        if paths:
            for p in paths:
                norm = str(p).strip()
                if not norm:
                    continue
                layer = classify_path(norm, target.policy)
                errs = check_paths_policy([norm], target.policy, explicit_allow=allow, rfc_approved=rfc_approved)
                path_results.append({
                    "path": norm,
                    "layer": layer,
                    "allowed": not errs,
                    "violations": errs,
                })

        diff_result = None
        if diff_text.strip():
            diff_result = audit_unified_diff(
                diff_text,
                target.policy,
                explicit_allow=allow,
                rfc_approved=rfc_approved,
            ).to_dict()

        ast_violations = scan_python_ast(python_source, python_path) if python_source.strip() else []
        js_violations = (
            scan_js_security(js_source, js_path, tauri_bridge_allowlist=target.policy.js_tauri_bridge_allowlist)
            if js_source.strip()
            else []
        )

        return {
            "target_id": target.id,
            "simulation_only": True,
            "rfc_approved": rfc_approved,
            "explicit_allow": allow,
            "path_results": path_results,
            "diff_result": diff_result,
            "python_ast": {"path": python_path, "ok": not ast_violations, "violations": ast_violations},
            "js_security": {"path": js_path, "ok": not js_violations, "violations": js_violations},
        }

    def sanitize_preview(
        self,
        target_id: str,
        *,
        title: str = "",
        raw_markdown: str = "",
        issue_ref: str = "#demo",
        suspected_files: list[str] | None = None,
    ) -> dict[str, Any]:
        target = self.config.get_target(target_id)
        cleaned = sanitize_markdown(raw_markdown, allowed_repo_slug=target.repo_slug)
        conflict = is_sponsor_conflict_post(title, raw_markdown)
        cred_slot = select_triage_credential_slot(title=title, body=raw_markdown, has_sponsor_pool=True)
        card, sha16 = render_frozen_spec_card(
            issue_ref=issue_ref,
            symptom_summary=sanitize_markdown(title, allowed_repo_slug=target.repo_slug) or cleaned[:160] or "未提供症状摘要",
            repro_steps=cleaned[:380] or "无复现步骤",
            suspected_files=suspected_files or [],
            expected_behavior="按冻结规格在受限白名单内产出可验证最小补丁",
            risk_flags=["sponsor-conflict-bypass"] if conflict else [],
            repo_root=None,
            command_prefix=target.command_prefix,
            draft_rfc_command=target.draft_rfc_command,
        )
        return {
            "target_id": target.id,
            "raw_tokens_estimate": estimate_tokens(raw_markdown),
            "sanitized_tokens_estimate": estimate_tokens(cleaned),
            "sanitized_markdown": cleaned,
            "sponsor_conflict_detected": conflict,
            "credential_slot": cred_slot,
            "spec_sha16": sha16,
            "frozen_spec_card": card,
        }

    def ledger_status(self, target_id: str) -> dict:
        return self.ledgers.status(self.config.get_target(target_id))

    def run_ledger_action(self, target_id: str, **kwargs: Any) -> dict:
        self.fleet.require_current()
        return self.ledgers.action(self.config.get_target(target_id), **kwargs)

    def run_revocation_selfcheck(
        self,
        target_id: str,
        *,
        revoked_ids: list[str] | None = None,
        seq: int = 2,
        ttl_days: int | None = None,
    ) -> dict[str, Any]:
        """Run an ephemeral offline Ed25519 sign + verify + anti-tamper + anti-rollback self-check."""
        target = self.config.get_target(target_id)
        domain = target.sponsors.revocation_domain_prefix.encode("utf-8")
        limit = target.sponsors.max_revocation_ttl_days
        ttl_days = limit if ttl_days is None else ttl_days
        if type(ttl_days) is not int or not 1 <= ttl_days <= limit:
            raise RevocationError(f"ttl_days must be within 1..{limit}")
        priv, pub = generate_ed25519_keypair()
        pub_hex = pub.hex()
        entries = [{"id": rid, "reason": "self-check drill"} for rid in (revoked_ids or ["demo-compromised-relay"])]
        raw_json, sig, payload = build_and_sign_revocation(
            private_key_32b=priv,
            seq=seq,
            revoked=entries,
            ttl_days=ttl_days,
            domain_prefix=domain,
        )
        verified = verify_revocation_payload(
            raw_json,
            sig,
            public_key_hex=pub_hex,
            domain_prefix=domain,
            cached_seq=max(0, seq - 1),
            max_ttl_days=limit,
        )

        # Verify that the same entry cannot be activated twice.
        rollback_blocked = False
        rollback_error = ""
        try:
            verify_revocation_payload(
                raw_json,
                sig,
                public_key_hex=pub_hex,
                domain_prefix=domain,
                cached_seq=seq,
                max_ttl_days=limit,
            )
        except RevocationError as exc:
            rollback_blocked = True
            rollback_error = str(exc)

        # Verify tamper guard rejects 1-byte mutation
        tamper_blocked = False
        tamper_error = ""
        try:
            verify_revocation_payload(
                raw_json,
                sig[:-1] + bytes([sig[-1] ^ 0xFF]),
                public_key_hex=pub_hex,
                domain_prefix=domain,
                cached_seq=0,
                max_ttl_days=limit,
            )
        except RevocationError as exc:
            tamper_blocked = True
            tamper_error = str(exc)

        return {
            "notice": "临时离线 Ed25519 密钥对自检演练（绝不读取或存储生产吊销私钥）",
            "backend": crypto_backend_name(),
            "domain_prefix": target.sponsors.revocation_domain_prefix.strip(),
            "ephemeral_public_key_hex": pub_hex,
            "signature_hex_prefix": sig.hex()[:32] + "...",
            "payload": payload,
            "verify_valid": verified,
            "rollback_guard": {"blocked": rollback_blocked, "message": rollback_error},
            "tamper_guard": {"blocked": tamper_blocked, "message": tamper_error},
        }

    def _slimming(self, target_id: str) -> dict:
        project, audit = self.fleet.detail(target_id)
        if not audit or not audit.get("available"):
            return {"available": False, "candidates": []}
        return {**audit["slimming"], "available": True, "audited_at": audit["audited_at"],
                "overdue": project["due"]}

    def get_thin_preview(self, target_id: str) -> dict[str, Any]:
        target = self.config.get_target(target_id)
        slimming = self._slimming(target_id)
        return {
            "target_id": target.id, "deployable": False,
            "warden_target_yml": render_thin_observer_manifest(target),
            "warden_ops_bridge_yml": render_thin_reusable_caller_workflow(target),
            "slimming_plan_md": render_slimming_migration_plan(target, slimming),
            "slimming": slimming,
        }

    def emit_thin(self, target_id: str, output_dir: Path) -> dict[str, Any]:
        self.fleet.require_current()
        target = self.config.get_target(target_id)
        output_dir = self.config.output_path(output_dir)
        return emit_thin_bundle(target, self._slimming(target_id), output_dir)
