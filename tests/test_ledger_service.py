"""Offline tests using synthetic registrations, disposable SQLite and a fixed UTC clock."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from warden.config import load_warden_config
from warden.engine.ledger import LedgerClient, empty_ledger
from warden.identity import registry_key
from warden.ledger_service import LedgerService
from warden.observer.snapshot_store import SnapshotStore


class LedgerServiceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "fixture.json"
        path.write_text(json.dumps({
            "schema_version": 1,
            "targets": [
                {"id": "one", "local_path": "missing-1", "ai_ops_mode": "ACTIVE"},
                {"id": "two", "local_path": "missing-2", "ai_ops_mode": "ACTIVE"},
                {"id": "off", "enabled": False},
            ],
        }), encoding="utf-8")
        self.config = load_warden_config(path)
        self.store = SnapshotStore(self.config.state_dir)
        self.service = LedgerService(self.config, self.store)
        self.one, self.two = (self.config.get_target(name) for name in ("one", "two"))
        self.clock = self.enterContext(patch("warden.ledger_service._utc_now"))
        self.clock.return_value = datetime(2026, 12, 1, 9, tzinfo=timezone.utc)

    def changed(self, **changes):
        target = replace(self.one, **changes)
        config = replace(self.config, targets=self.config.targets | {"one": target})
        return LedgerService(config, self.store), target

    def test_manual_pause_survives_reset_restart_and_month_change(self):
        self.service.action(self.one, action="simulate_tier1")
        self.service.action(self.one, action="set_mode", mode="PAUSED")
        result = self.service.action(self.one, action="reset_month")["ledger"]
        self.assertEqual(result["combined_monthly_usd"], 0)
        self.assertEqual(result["effective_mode"], "PAUSED")
        self.clock.return_value += timedelta(days=31)
        fresh = LedgerService(self.config, SnapshotStore(self.config.state_dir))
        self.assertEqual(fresh.status(self.one)["month"], "2027-01")
        self.assertEqual(fresh.status(self.one)["manual_mode"], "PAUSED")
        self.assertFalse(fresh.action(self.one, action="fill_current_6h_bucket")["outcome"]["bucket_filled"])
        self.assertFalse(fresh.action(self.one, action="simulate_tier2a")["outcome"]["decision"]["allowed"])
        self.assertEqual(fresh.status(self.one)["combined_monthly_usd"], 0)
        self.assertEqual(fresh.status(self.two)["effective_mode"], "ACTIVE")
        fresh.action(self.one, action="set_mode", mode="ACTIVE")
        self.assertEqual(fresh.status(self.one)["effective_mode"], "ACTIVE")

    def test_legacy_pause_is_only_a_restriction_and_legacy_rows_are_unchanged(self):
        month = "2026-10"
        old = empty_ledger("t1", month, target_id="one")
        old["monthly_usd"] = 1.54
        self.store.save_ledgers("one", ai_ops_mode="PAUSED", t1_state=old,
                                t2_state=empty_ledger("t2", month, target_id="one"))
        before = self.store.load_ledgers("one", month=month)
        current = self.service.status(self.one)
        self.assertEqual(current["legacy_mode"], "PAUSED")
        self.assertEqual(current["combined_monthly_usd"], 0)
        self.assertEqual(current["registry_monthly_usd"], 0)
        with self.assertRaises(ValueError):
            self.service.action(self.one, action="set_mode", mode="ACTIVE")
        self.assertEqual(self.service.action(self.one, action="reset_month")["ledger"]["effective_mode"], "PAUSED")
        self.assertEqual(self.store.load_ledgers("one", month=month), before)
        with self.store._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM target_ledgers").fetchone()[0], 1)

    def test_registry_mode_cannot_be_relaxed_or_bypassed_with_old_profile(self):
        self.service.action(self.one, action="set_mode", mode="ACTIVE")
        for policy in ("PAUSED", "TRIAGE_ONLY"):
            restricted, target = self.changed(ai_ops_mode=policy)
            self.assertEqual(restricted.status(target)["effective_mode"], policy)
            with self.assertRaises(ValueError):
                restricted.action(target, action="set_mode", mode="ACTIVE")
            with self.assertRaises(ValueError):
                restricted.action(self.one, action="simulate_tier1")
            decision = restricted.action(target, action="simulate_tier2a")["outcome"]["decision"]
            self.assertFalse(decision["allowed"])
        with self.assertRaises(ValueError):
            self.service.action(self.config.targets["off"], action="set_mode", mode="ACTIVE")

    def test_invalid_costs_and_actions_do_not_commit_events_or_spend(self):
        client = LedgerClient()
        for value in (0, -0.2, float("nan"), float("inf"), -float("inf"), True, None, "0.05", 1e-9):
            with self.subTest(cost=value):
                with self.assertRaises(ValueError):
                    self.service.action(self.one, action="simulate_tier2a", cost_usd=value)
                with self.assertRaises(ValueError):
                    client.record_tier1_spend(user_id="u", thread_id="t", cost_usd=value)
                with self.assertRaises(ValueError):
                    client.can_run_tier2(kind="tier2a", estimated_usd=value, is_maintainer=True)
        with self.assertRaises(ValueError):
            self.service.action(self.one, action="not-an-action")
        self.assertEqual(self.store.list_events(registry_key(self.one)), [])
        self.assertEqual(self.service.status(self.one)["combined_monthly_usd"], 0)

    def test_fill_honors_remaining_bucket_and_other_limits(self):
        first = self.service.action(self.one, action="simulate_tier1")
        self.assertTrue(first["ledger"]["simulation_only"])
        self.assertTrue(first["outcome"]["tier2a_probe"]["allowed"])
        for _ in range(2):
            result = self.service.action(self.one, action="fill_current_6h_bucket")
            self.assertTrue(result["outcome"]["bucket_filled"])
            self.assertEqual(result["ledger"]["tier1_daily_usd"], 0.1)
            self.assertFalse(result["outcome"]["tier1_next_decision"]["allowed"])
            self.assertTrue(result["outcome"]["tier2a_immunity_check"]["allowed"])
        self.service.action(self.one, action="reset_month")
        limited, target = self.changed(budget=replace(self.one.budget, tier1_daily_cap_usd=0.01))
        result = limited.action(target, action="fill_current_6h_bucket")
        self.assertFalse(result["outcome"]["bucket_filled"])
        self.assertLessEqual(result["ledger"]["tier1_daily_usd"], 0.01)
        self.assertTrue(result["outcome"]["tier2a_immunity_check"]["allowed"])

    def test_exact_monthly_limit_and_hourly_spike_prevention(self):
        restricted, target = self.changed(budget=replace(
            self.one.budget, monthly_budget_cap_usd=0.30, hourly_spike_pause_usd=0.20,
        ))
        restricted.action(target, action="simulate_tier2a", cost_usd=0.10)
        denied = restricted.action(target, action="simulate_tier2a", cost_usd=0.20)
        self.assertEqual(denied["outcome"]["decision"]["reason"], "hourly-spike-cap-exceeded")
        self.assertEqual(denied["ledger"]["combined_monthly_usd"], 0.10)
        self.clock.return_value += timedelta(hours=1)
        exact = restricted.action(target, action="simulate_tier2a", cost_usd=0.20)
        self.assertTrue(exact["outcome"]["decision"]["allowed"])
        self.assertEqual(exact["ledger"]["combined_monthly_usd"], 0.30)
        self.assertEqual(exact["ledger"]["effective_mode"], "PAUSED")
        self.assertEqual(restricted.status(self.two)["effective_mode"], "ACTIVE")

    def test_simulation_retention_never_trims_other_event_types(self):
        config = replace(self.config, maintenance=replace(self.config.maintenance, retention=12))
        service = LedgerService(config, self.store)
        key = registry_key(self.one)
        self.store.append_event(key, "local_audit", "fixture")
        for _ in range(14):
            service.action(self.one, action="simulate_tier2a", cost_usd=0.01)
        events = self.store.list_events(key, limit=20)
        self.assertEqual(len(events), 13)
        self.assertEqual(events[-1]["event_type"], "local_audit")
        self.assertEqual(service.status(self.one)["combined_monthly_usd"], 0.14)

    def test_month_end_dlp_is_scoped_24_hours_and_not_in_plaintext(self):
        self.clock.return_value = datetime(2026, 12, 31, 23, tzinfo=timezone.utc)
        labels = {"user_id": "private-test-alias", "thread_id": "private-test-topic"}
        result = self.service.action(self.one, action="simulate_public_dlp", **labels)
        self.assertFalse(result["outcome"]["offending_user_decision"]["allowed"])
        self.assertTrue(result["outcome"]["innocent_user_decision"]["allowed"])
        self.clock.return_value += timedelta(hours=2)
        result = self.service.action(self.one, action="simulate_tier1", **labels)
        self.assertEqual(result["outcome"]["decision"]["reason"], "user-dlp-24h-cooldown")
        self.assertEqual(result["ledger"]["active_dlp_cooldowns"], 1)
        self.assertEqual(self.service.status(self.two)["active_dlp_cooldowns"], 0)
        self.clock.return_value += timedelta(hours=22)
        result = self.service.action(self.one, action="simulate_tier1", **labels)
        self.assertTrue(result["outcome"]["decision"]["allowed"])
        self.assertEqual(result["ledger"]["active_dlp_cooldowns"], 0)
        with self.store._connect() as conn:
            dump = "\n".join(conn.iterdump())
        for value in labels.values():
            self.assertNotIn(value, dump)

    def test_same_id_new_repository_has_separate_modes_ledgers_and_events(self):
        self.service.action(self.one, action="simulate_tier2a", cost_usd=0.3)
        self.service.action(self.one, action="set_mode", mode="PAUSED")
        for field in ({"local_path": self.config.root_dir / "moved"}, {"repo_slug": "org/repo"},
                      {"default_branch": "other"}):
            changed, target = self.changed(**field)
            self.assertEqual(changed.status(target)["effective_mode"], "ACTIVE")
            self.assertEqual(changed.status(target)["combined_monthly_usd"], 0)
            self.assertEqual(self.store.list_events(registry_key(target)), [])
        self.assertEqual(len(self.store.list_events(registry_key(self.one))), 2)
        self.assertEqual(self.store.list_events(self.one.id), [])

    def test_event_failure_rolls_back_spend_and_mode(self):
        with self.store._connect() as conn:
            conn.execute("""CREATE TRIGGER fail_event BEFORE INSERT ON audit_events
                            BEGIN SELECT RAISE(ABORT, 'simulated event error'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.service.action(self.one, action="simulate_tier2a", cost_usd=0.3)
        with self.assertRaises(sqlite3.IntegrityError):
            self.service.action(self.one, action="set_mode", mode="PAUSED")
        self.assertEqual(self.service.status(self.one)["combined_monthly_usd"], 0)
        self.assertEqual(self.service.status(self.one)["effective_mode"], "ACTIVE")

    def test_concurrent_writers_share_one_daily_cap(self):
        clients = [LedgerService(self.config, SnapshotStore(self.config.state_dir)) for _ in range(10)]
        barrier = threading.Barrier(len(clients), timeout=10)

        def spend(client):
            barrier.wait()
            result = client.action(self.one, action="simulate_tier2a", cost_usd=0.50)
            return result["outcome"]["decision"]["allowed"]

        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            self.assertEqual(sum(pool.map(spend, clients)), 5)
        self.assertEqual(self.service.status(self.one)["tier2a_monthly_usd"], 2.5)
        self.assertEqual(len(self.store.list_events(registry_key(self.one))), len(clients))

    def test_registry_hard_cap_race_does_not_pause_any_other_project(self):
        for _ in range(8):
            for target in (self.one, self.two):
                for amount in (2.0, 0.50):
                    self.service.action(target, action="simulate_tier2a", cost_usd=amount)
            self.clock.return_value += timedelta(days=1)
        for target in (self.one, self.two):
            self.service.action(target, action="simulate_tier2a", cost_usd=2.0)
        self.clock.return_value += timedelta(days=1)
        self.assertEqual(self.service.status(self.one)["registry_monthly_usd"], 44.0)
        barrier = threading.Barrier(2, timeout=10)

        def spend(target):
            barrier.wait()
            result = self.service.action(target, action="simulate_tier2a", cost_usd=1.0)
            return result["outcome"]["decision"]["reason"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(list(pool.map(spend, (self.one, self.two))), ["ok", "registry-monthly-cap-exhausted"])
        for target in (self.one, self.two):
            result = self.service.action(target, action="fill_current_6h_bucket")
            self.assertEqual(result["ledger"]["registry_monthly_usd"], 45.0)
            self.assertFalse(result["outcome"]["bucket_filled"])
            self.assertEqual(result["ledger"]["effective_mode"], "ACTIVE")
