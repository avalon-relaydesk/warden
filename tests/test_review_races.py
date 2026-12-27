"""Offline regressions for concurrent maintenance and changes to scheduling settings."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

from warden.config import load_warden_config
from warden.fleet import Fleet
from warden.identity import registry_key
from warden.observer.snapshot_store import InspectionBusy, LeaseLost, SnapshotStore
from warden.observer.worker import ConfigChanged, ScanCancelled
from warden.watch import ForegroundWatch


def observation(*_, workflow=True):
    gates = [
        {"id": name, "label": name, "status": status, "ok": True if status == "pass" else None,
         "detail": status}
        for name, status in (
            ("dlp_privacy", "pass"), ("workflow_supply_chain", "pass" if workflow else "skipped"),
            ("license_ast_boundary", "skipped"), ("sponsor_catalog", "skipped"),
            ("governance_pack", "skipped"), ("clean_genesis_export", "advisory"),
        )
    ]
    count = sum(g["status"] == "pass" for g in gates)
    return {
        "target_id": "alpha", "available": True, "read_only": True, "gate_matrix": gates,
        "git": {"instance_id": "1" * 64, "head_sha": "a" * 40, "branch": "main",
                "clean_worktree": True, "stable": True},
        "summary": {"gates_passed": count, "gates_total": count, "pre_genesis_gates_ok": True},
    }


@contextmanager
def trace_writers(store, on_begin):
    """Synchronize just before SQLite tries to acquire the writer lock."""
    connect = store._connect

    @contextmanager
    def observed_connection():
        with connect() as conn:
            conn.set_trace_callback(lambda sql: on_begin() if sql == "BEGIN IMMEDIATE" else None)
            yield conn

    with patch.object(store, "_connect", observed_connection):
        yield


class MaintenanceRaces(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "registry.json"
        self.now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        self.write_registry()

    def write_registry(self, *, enabled=True, **settings):
        self.path.write_text(json.dumps({
            "schema_version": 1,
            "control_plane": {"state_dir": "state", "maintenance": settings},
            "targets": [{"id": "alpha", "enabled": enabled, "local_path": "unused",
                         "governance": {"workflows": "auto"}}],
        }), encoding="utf-8")

    def fleet(self, probe=observation):
        config = load_warden_config(self.path)
        return Fleet(config, SnapshotStore(config.state_dir), clock=lambda: self.now, probe=probe)

    def test_waiting_claim_cannot_displace_owner_or_repeat_its_completed_scan(self):
        for finished in (False, True):
            with self.subTest(owner_finished=finished):
                self.now += timedelta(days=1)
                waiting, resume, running, finish = Event(), Event(), Event(), Event()

                def delayed_begin():
                    waiting.set()
                    resume.wait(10)

                def hold_probe(*_):
                    running.set()
                    finish.wait(10)
                    return observation()

                owner = self.fleet(hold_probe)
                delayed = self.fleet(Mock(side_effect=observation))
                initial_count = len(owner.detail("alpha")[0]["history"])
                with trace_writers(delayed.store, delayed_begin), ThreadPoolExecutor(2) as pool:
                    late = pool.submit(delayed.inspect, "alpha", due_only=True)
                    try:
                        self.assertTrue(waiting.wait(5))
                        self.now += timedelta(seconds=1)
                        first = pool.submit(owner.inspect, "alpha", due_only=True)
                        self.assertTrue(running.wait(5))
                        if finished:
                            finish.set()
                            self.assertEqual(first.result(timeout=5)["exit_code"], 0)
                        resume.set()
                        if finished:
                            self.assertIsNone(late.result(timeout=5))
                        else:
                            with self.assertRaises(InspectionBusy):
                                late.result(timeout=5)
                            self.assertTrue(owner.detail("alpha")[0]["busy"])
                    finally:
                        resume.set()
                        finish.set()
                    self.assertEqual(first.result(timeout=5)["exit_code"], 0)
                delayed.probe.assert_not_called()
                self.assertEqual(len(owner.detail("alpha")[0]["history"]), initial_count + 1)

    def test_publish_rechecks_authority_cancellation_and_expiry_after_waiting_for_writer(self):
        for error in (ConfigChanged, ScanCancelled, LeaseLost):
            with self.subTest(reason=error.__name__):
                self.write_registry()
                running, finish, publishing, stop = Event(), Event(), Event(), Event()

                def probe(*_):
                    running.set()
                    finish.wait(10)
                    return observation()

                def before_begin():
                    if running.is_set():
                        publishing.set()

                fleet = self.fleet(probe)
                with trace_writers(fleet.store, before_begin), ThreadPoolExecutor(1) as pool:
                    result = pool.submit(fleet.inspect, "alpha", stop=stop)
                    try:
                        self.assertTrue(running.wait(5))
                        with closing(sqlite3.connect(fleet.store.db_path)) as blocker, blocker:
                            blocker.execute("BEGIN IMMEDIATE")
                            finish.set()
                            self.assertTrue(publishing.wait(5))
                            if error is ConfigChanged:
                                self.write_registry(enabled=False)
                            elif error is ScanCancelled:
                                stop.set()
                            else:
                                self.now += timedelta(seconds=fleet.config.maintenance.timeout_seconds + 30)
                    finally:
                        finish.set()
                    with self.assertRaises(error):
                        result.result(timeout=5)
                self.assertFalse(fleet.detail("alpha")[0]["busy"])
                self.assertEqual(fleet.store.list_snapshot_history("alpha"), [])
                self.assertEqual(fleet.store.list_events(registry_key(fleet.config.get_target("alpha"))), [])
                with closing(sqlite3.connect(fleet.store.db_path)) as conn:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM inspection_claims").fetchone()[0], 0)

    def test_operational_and_cadence_edits_keep_missing_gate_blocked(self):
        baseline = self.fleet().inspect("alpha")["maintenance"]
        self.now += timedelta(hours=6)
        def missing(*_):
            return observation(workflow=False)

        lost = self.fleet(missing).inspect("alpha", due_only=True)["maintenance"]
        self.assertEqual(lost["change"], "coverage_lost")
        settings = {"poll_seconds": 75, "timeout_seconds": 90, "retention": 12}
        self.write_registry(**settings)
        operational = self.fleet(missing)
        self.assertIsNone(operational.inspect("alpha", due_only=True))
        repeated = operational.inspect("alpha")
        self.write_registry(**settings, stable_runs=5, base_hours=4)
        rescheduled = self.fleet(missing).inspect("alpha", due_only=True)
        for result in (repeated, rescheduled):
            frame = result["maintenance"]
            self.assertEqual((result["exit_code"], frame["status"], frame["change"]),
                             (1, "blocked", "coverage_lost"))
            self.assertEqual(frame["series"], baseline["series"])
            self.assertEqual(frame["lost"], ["workflow_supply_chain"])
            self.assertEqual(frame["delta"]["resolved"], [])

    def test_watch_backs_off_consecutive_storage_failures_then_resets(self):
        fleet = self.fleet()
        watch = ForegroundWatch(fleet)
        outcomes = ["storage_error", "storage_error", "expired", "storage_error", "not_due", "storage_error"]
        batches = [
            {"execution_status": "no_op" if status == "not_due" else "incomplete",
             "completed_at": self.now.isoformat(), "executed": 0, "exit_code": 0 if status == "not_due" else 2,
             "results": [{"execution_status": status}]}
            for status in outcomes
        ]
        delays = []

        def record_delay(seconds):
            delays.append(seconds)
            if len(delays) == len(batches):
                watch._stop.set()

        with patch.object(fleet, "maintain", side_effect=batches), patch.object(watch._stop, "wait", record_delay):
            watch._loop()
        self.assertEqual(delays, [120, 240, 480, 900, 60, 120])
