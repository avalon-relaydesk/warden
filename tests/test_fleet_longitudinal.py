"""Offline acceptance tests for scheduling, evidence and lease lifetimes."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from warden.config import load_warden_config
from warden.fleet import Fleet
from warden.identity import registry_key
from warden.observer.snapshot_store import SnapshotStore
from warden.observer.worker import ConfigChanged, ScanCancelled
from warden.report import render_report


def observation(tid="alpha", *, dlp="pass", workflow="pass", clean=True, head="a", instance="1"):
    # Model automatic workflow discovery and an advisory that does not pass.
    gates = [
        {"id": name, "label": name, "status": status, "detail": f"fixture {status}",
         "ok": None if status == "skipped" else status == "pass"}
        for name, status in (
            ("dlp_privacy", dlp), ("workflow_supply_chain", workflow),
            ("license_ast_boundary", "skipped"), ("sponsor_catalog", "skipped"),
            ("governance_pack", "skipped"), ("clean_genesis_export", "advisory"),
        )
    ]
    total = sum(g["status"] in {"pass", "fail"} for g in gates)
    passed = sum(g["status"] == "pass" for g in gates)
    return {
        "target_id": tid, "read_only": True, "available": True, "gate_matrix": gates,
        "git": {"instance_id": instance * 64, "stable": True, "clean_worktree": clean,
                "head_sha": head * 40, "branch": "main"},
        "summary": {"gates_total": total, "gates_passed": passed, "pre_genesis_gates_ok": passed == total},
    }


def missing():
    return {"target_id": "alpha", "available": False, "read_only": True,
            "error_code": "missing_path", "error": "fixture path missing"}


class FleetLongitudinalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "registry.json"
        self.raw = {
            "schema_version": 1,
            "control_plane": {"state_dir": "state", "maintenance": {"retention": 12}},
            "targets": [
                {"id": tid, "local_path": tid, "enabled": tid != "paused", "ai_ops_mode": "PAUSED",
                 "governance": {"workflows": "auto"}}
                for tid in ("alpha", "bravo", "paused")
            ],
        }
        self.write_config()
        self.now = datetime(2027, 12, 2, tzinfo=timezone.utc)
        self.calls = []
        self.alpha = observation()
        self.fleet = self.open_fleet()

    def write_config(self):
        self.path.write_text(json.dumps(self.raw), encoding="utf-8")

    def open_fleet(self, probe=None):
        cfg = load_warden_config(self.path)
        self.assertEqual(cfg.state_dir, self.path.parent.resolve() / "state")
        return Fleet(cfg, SnapshotStore(cfg.state_dir), clock=lambda: self.now, probe=probe or self.probe)

    def probe(self, config, target, stop):
        self.calls.append(target.id)
        if target.id == "alpha":
            if isinstance(self.alpha, Exception):
                raise self.alpha
            return self.alpha
        return observation(target.id)

    def inspect(self, *, manual=False):
        result = self.fleet.inspect("alpha", due_only=not manual)
        self.assertIsNotNone(result)
        frame = result["maintenance"]
        self.assertEqual(result["exit_code"], {"healthy": 0, "blocked": 1, "unavailable": 2}[frame["status"]])
        return frame

    def test_changed_private_deny_list_invalidates_cache_without_storing_it(self):
        first = "00aabbcc;" + "f" * 64 + "," + "a" * 64
        same = "00AABBCC;" + "A" * 64 + "," + "f" * 64
        with patch.dict(os.environ, {"PUBLICATION_DENY_HASHES": first}):
            self.fleet = self.open_fleet()
            self.inspect()
            self.assertNotIn("00aabbcc", json.dumps(self.fleet.summary()))
            self.assertNotIn(("f" * 64).encode(), self.fleet.store.db_path.read_bytes())
            os.environ["PUBLICATION_DENY_HASHES"] = same
            self.assertEqual(self.open_fleet().detail("alpha")[0]["status"], "healthy")
            os.environ["PUBLICATION_DENY_HASHES"] = "00aabbcc;" + "b" * 64
            self.assertTrue(self.fleet.restart_required())
            self.fleet = self.open_fleet()
            self.assertEqual(self.fleet.detail("alpha")[0]["status"], "stale")
            self.alpha = observation(dlp="fail")
            self.assertEqual(self.inspect()["status"], "blocked")

    def test_pruning_after_reusing_id_only_removes_events_for_pruned_frames(self):
        key = registry_key(self.fleet.config.get_target("alpha"))
        self.fleet.store.append_event(key, "manual_note", "do not prune")
        self.inspect()
        self.raw["targets"][0]["local_path"] = "replacement"
        self.write_config()
        self.fleet = self.open_fleet()
        for _ in range(12):
            self.inspect(manual=True)
        self.assertEqual([v["event_type"] for v in self.fleet.store.list_events(key)], ["manual_note"])
        new_key = registry_key(self.fleet.config.get_target("alpha"))
        self.assertEqual(len(self.fleet.store.list_events(new_key)), 12)

    def test_ninety_days_restarts_retention_and_one_catchup(self):
        store = self.fleet.store
        key = registry_key(self.fleet.config.get_target("alpha"))
        legacy = store.save_snapshot("alpha", {"audited_at": self.now.isoformat(), "available": True})
        store.append_event(key, "manual_note", "preserve")
        self.assertEqual(self.fleet.detail("alpha")[0]["binding"], "legacy")
        other = self.fleet.inspect("bravo")["snapshot_id"]
        # The first two intervals are 6h, the next three 12h, then 24h.
        # Cross a year boundary and leap day. Reopen the DB with no in-memory cadence.
        start = self.now
        calendar = [0, 6, 12, 24, 36, *range(48, 90 * 24, 24)]
        ids = []
        for index, hour in enumerate(calendar):
            self.now = start + timedelta(hours=hour)
            if hour in (24, 30 * 24, 60 * 24):
                self.fleet = self.open_fleet()
            with self.subTest(hour=hour):
                frame = self.inspect()
                ids.append(frame["snapshot_id"])
                self.assertEqual(frame["status"], "healthy")
                self.assertEqual(frame["stable_streak"], index + 1)
                self.assertEqual(frame["audited_at"], self.now.isoformat())
                interval = 6 if index < 2 else 12 if index < 5 else 24
                self.assertEqual(frame["interval_hours"], interval)
                self.now += timedelta(hours=interval)
                self.assertEqual(frame["next_due_at"], self.now.isoformat())
                self.now -= timedelta(microseconds=1)
                self.assertIsNone(self.fleet.inspect("alpha", due_only=True))
        self.assertEqual(self.calls, ["bravo"] + ["alpha"] * len(calendar))
        latest = list(reversed(ids[-12:]))
        project, audit = self.fleet.detail("alpha")
        self.assertEqual(audit["audited_at"], frame["audited_at"])
        self.assertEqual([p["snapshot_id"] for p in project["history"]], latest)
        self.assertEqual([r["id"] for r in store.list_snapshot_history("alpha", limit=200)], latest + [legacy])
        events = store.list_events(key, limit=200)
        self.assertEqual([r["detail"]["snapshot_id"] for r in events[:-1]], latest)
        self.assertEqual(events[-1]["event_type"], "manual_note")
        self.assertEqual(self.fleet.detail("bravo")[0]["last"]["snapshot_id"], other)

        self.now = start + timedelta(days=180)
        self.fleet = self.open_fleet()
        self.assertEqual(self.fleet.summary()["fleet_health"], "pending")
        batch = self.fleet.maintain(due_only=True)
        self.assertEqual((batch["executed"], batch["exit_code"]), (2, 0))
        self.assertEqual(self.fleet.maintain(due_only=True)["execution_status"], "no_op")
        self.assertCountEqual(self.calls[1 + len(calendar):], ["alpha", "bravo"])
        self.assertEqual(self.fleet.summary()["counts"]["disabled"], 1)

    def test_empty_or_invalid_selection_never_starts_an_unintended_scan(self):
        with self.assertRaises(KeyError):
            self.fleet.maintain(target_ids=["alpha", "unknown"])
        self.assertEqual(self.fleet.maintain(target_ids=[])["executed"], 0)
        for target in self.raw["targets"]:
            target["enabled"] = False
        self.write_config()
        batch = self.open_fleet().maintain(due_only=True)
        self.assertEqual((batch["fleet_health"], batch["exit_code"]), ("no_enabled_targets", 2))
        self.assertEqual(batch["counts"]["disabled"], 3)
        self.assertEqual(self.calls, [])

    def test_early_manual_refreshes_do_not_defer_checks_or_earn_streaks(self):
        for name, evidence in (
            ("healthy", observation()), ("dirty", observation(clean=False)),
            ("blocked", observation(dlp="fail")), ("coverage_lost", observation(workflow="skipped")),
            ("missing", missing()),
        ):
            with self.subTest(name=name):
                self.alpha = evidence
                frame = self.inspect()
                self.now += timedelta(minutes=5)
                for _ in range(4):
                    refreshed = self.inspect(manual=True)
                    self.assertTrue(refreshed["manual_early"])
                    for field in ("next_due_at", "stable_streak", "failure_streak"):
                        self.assertEqual(refreshed[field], frame[field], field)
                    self.now += timedelta(minutes=5)
            self.now = datetime.fromisoformat(frame["next_due_at"]) + timedelta(hours=1)

    def test_bad_observation_cannot_interrupt_its_neighbor(self):
        no_clean, no_detail, no_error = observation(), observation(dlp="fail"), missing()
        del no_clean["git"]["clean_worktree"]
        del no_detail["gate_matrix"][0]["detail"]
        del no_error["error"]
        wrong_stability = observation()
        wrong_stability["git"]["stable"] = "false"
        duplicate = observation()
        duplicate["gate_matrix"][1]["id"] = "dlp_privacy"
        for name, sample in (
            ("clean flag", no_clean), ("detail", no_detail), ("error", no_error),
            ("stable flag", wrong_stability), ("dirty flag", observation(clean="false")),
            ("duplicate", duplicate), ("identity", observation("bravo")), ("coverage", observation(dlp="skipped")),
        ):
            with self.subTest(field=name):
                self.alpha = sample
                batch = self.fleet.maintain()
                by_id = {row["target_id"]: row for row in batch["results"]}
                self.assertEqual((batch["exit_code"], batch["executed"]), (2, 2))
                self.assertEqual(by_id["alpha"]["error_code"], "invalid_result")
                self.assertEqual(by_id["bravo"]["status"], "healthy")
                self.assertEqual(by_id["paused"]["execution_status"], "disabled")
                self.assertIsNone(self.fleet.detail("alpha")[0]["last"]["last_valid_at"])

    def test_equal_pass_counts_can_mask_a_new_blocker(self):
        self.alpha = observation(dlp="fail")
        first = self.inspect()
        self.assertEqual((first["change"], first["interval_hours"]), ("new", 1))
        self.now += timedelta(hours=1)
        self.alpha = observation(workflow="fail")
        second = self.inspect()
        self.assertEqual(first["gates_passed"], second["gates_passed"])
        self.assertEqual(second["change"], "regressed")
        self.assertEqual(second["delta"], {
            "added": ["workflow_supply_chain"], "persisting": [], "resolved": ["dlp_privacy"],
        })
        self.assertEqual([e["id"] for e in second["evidence"]], ["workflow_supply_chain"])
        with patch.object(self.fleet.store, "claim", side_effect=AssertionError("not due: no write lock")):
            skipped = self.fleet.maintain(due_only=True, target_ids=["alpha"])
        self.assertEqual((skipped["execution_status"], skipped["exit_code"]), ("no_op", 0))
        self.assertEqual(skipped["fleet_health"], "blocked")
        self.assertEqual(self.calls, ["alpha", "alpha"])

    def test_deferred_project_that_becomes_due_mid_batch_is_still_checked(self):
        self.alpha = observation(workflow="fail")
        self.fleet.maintain()
        self.now += timedelta(hours=5, minutes=59)

        def slow(config, target, stop):
            if target.id == "alpha":
                self.now += timedelta(minutes=1)
            return observation(target.id)

        self.fleet.probe = slow
        result = self.fleet.maintain(due_only=True)
        self.assertEqual(result["executed"], 2)
        self.assertEqual(result["counts"]["healthy"], 2)
        self.assertEqual(result["counts"]["due"], 0)

    def test_backoff_keeps_last_valid_evidence_even_after_pruning(self):
        good = self.inspect()
        self.now += timedelta(hours=6)
        self.alpha = observation(workflow="fail")
        blocked = self.inspect()
        self.now += timedelta(hours=1)
        self.alpha = missing()
        for count, hours in enumerate([1, 2, 4, 8, 16] + [24] * 9, 1):
            frame = self.inspect()
            self.assertEqual((frame["failure_streak"], frame["interval_hours"]), (count, hours))
            self.assertEqual(frame["status"], "unavailable")
            self.assertEqual(frame["last_valid_at"], blocked["audited_at"])
            self.assertEqual(frame["last_healthy_at"], good["audited_at"])
            self.assertEqual(frame["failed"], ["workflow_supply_chain"])
            self.assertEqual(frame["first_seen_at"]["workflow_supply_chain"], blocked["audited_at"])
            self.assertEqual(frame["delta"]["resolved"], [])
            self.assertIsNone(frame["gates_passed"])
            self.assertIsNone(frame["gates_total"])
            self.now += timedelta(hours=hours)
            self.assertEqual(frame["next_due_at"], self.now.isoformat())

        self.fleet = self.open_fleet()
        history = self.fleet.detail("alpha")[0]["history"]
        self.assertEqual(len(history), 12)
        self.assertTrue(all(p["status"] == "unavailable" and p["gates_passed"] is None for p in history))
        self.alpha = observation(workflow="skipped")
        lost = self.inspect()
        self.assertEqual((lost["status"], lost["change"], lost["interval_hours"]), ("blocked", "coverage_lost", 1))
        self.assertEqual(lost["lost"], ["workflow_supply_chain"])
        self.assertEqual(lost["delta"]["persisting"], lost["lost"])
        self.assertEqual(lost["delta"]["resolved"], [])
        self.assertEqual((lost["gates_passed"], lost["gates_total"]), (1, 1))
        self.now += timedelta(hours=1)
        self.alpha = observation()
        restored = self.inspect()
        self.assertEqual((restored["status"], restored["change"], restored["interval_hours"]),
                         ("healthy", "recovered", 6))
        self.assertEqual(restored["delta"]["resolved"], lost["lost"])
        self.assertEqual((restored["stable_streak"], restored["failure_streak"]), (0, 0))
        self.assertEqual(restored["first_seen_at"], {})

    def test_review_digest_preserves_unresolved_findings_but_omits_private_details(self):
        self.alpha = observation(dlp="fail")
        self.alpha["gate_matrix"][0]["detail"] = "private path filename.txt"
        blocked = self.inspect()
        digest = render_report(self.fleet.summary())
        self.assertIn("隐私与资产，最早记录于 2027-12-02 00:00", digest)
        self.assertNotIn("filename.txt", digest)
        self.assertNotIn(str(self.path.parent), digest)
        self.assertLess(digest.index("`alpha`"), digest.index("`bravo`"))
        self.alpha = missing()
        self.now += timedelta(hours=1)
        self.inspect()
        digest = render_report(self.fleet.summary())
        self.assertIn("上次阻断尚未确认解决", digest)
        self.assertNotIn("0/0", digest)
        self.now += timedelta(hours=1)
        self.alpha = observation()
        self.inspect()
        self.assertIn("本轮解决 · 隐私与资产", render_report(self.fleet.summary()))
        self.assertEqual(self.calls, ["alpha"] * 3)
        self.assertNotIn("private path", str(blocked["action"]))

    def test_probe_errors_are_bounded_and_do_not_leak_into_history(self):
        marker = "fixture-content-never-persist"
        for problem, code in ((TimeoutError(marker), "probe_timeout"), (RuntimeError(marker), "probe_error")):
            self.alpha = problem
            batch = self.fleet.maintain(due_only=True)
            self.assertEqual((batch["execution_status"], batch["exit_code"]), ("incomplete", 2))
            project, audit = self.fleet.detail("alpha")
            self.assertEqual(audit["error_code"], code)
            self.assertNotIn(marker, json.dumps([batch, project, audit]))
            skipped = self.fleet.maintain(due_only=True)
            self.assertEqual((skipped["execution_status"], skipped["fleet_health"]), ("no_op", "unavailable"))
            self.now += timedelta(hours=1)
        self.assertEqual(self.calls, ["alpha", "bravo", "alpha"])

    def test_head_changed_dirty_and_expanded_coverage_reset_the_cadence(self):
        for params in ({"workflow": "skipped"}, {}, {"head": "b"}):
            self.alpha = observation(**params)
            for hours in (6, 6, 12):
                frame = self.inspect()
                self.assertEqual(frame["interval_hours"], hours)
                self.now += timedelta(hours=hours)
        self.alpha = observation(head="b", clean=False)
        for _ in range(4):
            frame = self.inspect()
            self.assertEqual((frame["stable_streak"], frame["interval_hours"]), (0, 6))
            self.now += timedelta(hours=6)
        self.alpha = observation(head="b")
        self.assertEqual(self.inspect()["stable_streak"], 1)
        self.alpha = observation(head="c")
        self.now += timedelta(minutes=1)
        early = self.inspect(manual=True)
        self.assertEqual((early["stable_streak"], early["interval_hours"]), (0, 6))

    def test_same_path_replacement_after_missing_is_a_new_series(self):
        self.alpha = observation(workflow="fail")
        original = self.inspect()
        self.alpha = missing()
        self.now += timedelta(hours=1)
        self.assertEqual(self.inspect()["instance_id"], original["instance_id"])
        self.alpha = observation(instance="2", workflow="skipped")
        self.now += timedelta(hours=1)
        fresh = self.inspect()
        self.assertTrue(fresh["reset"])
        self.assertNotEqual(fresh["series"], original["series"])
        self.assertEqual((fresh["change"], fresh["expected"], fresh["delta"]["resolved"]),
                         ("baseline", ["dlp_privacy"], []))
        self.assertEqual(len(self.fleet.detail("alpha")[0]["history"]), 1)

    def test_registry_and_policy_changes_cannot_reuse_old_observations(self):
        self.alpha = observation(dlp="fail")
        old = self.inspect()
        target = self.raw["targets"][0]
        target["name"] = "Display name only"
        self.write_config()
        self.assertTrue(self.fleet.restart_required())
        with self.assertRaises(ConfigChanged):
            self.fleet.inspect("alpha")
        self.fleet = self.open_fleet()
        self.assertEqual(self.fleet.detail("alpha")[0]["last"]["series"], old["series"])
        self.alpha = observation()
        for change in (
            {"local_path": "replacement"}, {"local_path": "alpha"}, {"repo_slug": "team/alpha"},
            {"default_branch": "release"}, {"policy": {"max_source_files": 3}},
            {"governance": {"workflows": "required"}},
        ):
            with self.subTest(change=change):
                target.update(change)
                self.write_config()
                self.fleet = self.open_fleet()
                project, audit = self.fleet.detail("alpha")
                self.assertEqual((project["status"], project["history"], audit), ("stale", [], None))
                fresh = self.inspect()
                self.assertNotEqual(fresh["series"], old["series"])
                self.assertEqual((fresh["change"], fresh["delta"]["resolved"]), ("baseline", []))
                old = fresh
        self.raw["control_plane"]["maintenance"]["stable_runs"] = 5
        self.write_config()
        self.fleet = self.open_fleet()
        self.assertEqual(self.fleet.detail("alpha")[0]["status"], "stale")
        self.assertEqual(self.inspect()["stable_streak"], 1)

    def test_fixed_interval_also_applies_to_blockers_and_failures(self):
        self.raw["control_plane"]["maintenance"].update(adaptive=False, base_hours=7)
        self.write_config()
        self.fleet = self.open_fleet()
        for evidence in [observation()] * 7 + [observation(dlp="fail"), missing(), missing(), observation()]:
            self.alpha = evidence
            frame = self.inspect()
            self.assertEqual(frame["interval_hours"], 7)
            self.now += timedelta(hours=7)
            self.assertEqual(frame["next_due_at"], self.now.isoformat())
        self.assertEqual(frame["change"], "recovered")

    def test_clock_rollback_forces_recheck_without_extending_stability(self):
        for hours in (6, 6, 12, 12, 12):
            self.inspect()
            self.now += timedelta(hours=hours)
        self.assertEqual(self.inspect()["interval_hours"], 24)
        self.now -= timedelta(days=2)
        self.fleet = self.open_fleet()
        self.assertTrue(self.fleet.detail("alpha")[0]["due"])
        fresh = self.inspect()
        self.assertTrue(fresh["clock_reset"])
        self.assertEqual((fresh["interval_hours"], fresh["stable_streak"]), (6, 0))
        self.assertEqual(fresh["next_due_at"], (self.now + timedelta(hours=6)).isoformat())

    def test_live_lease_excludes_only_its_target(self):
        entered, finish = Event(), Event()

        def pause(config, target, stop):
            entered.set()
            if not finish.wait(timeout=15):
                raise TimeoutError()
            return observation()

        other = self.open_fleet(pause)
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(other.inspect, "alpha", due_only=True)
            try:
                self.assertTrue(entered.wait(timeout=5))
                self.assertTrue(self.fleet.detail("alpha")[0]["busy"])
                batch = self.fleet.maintain(due_only=True)
                rows = {row["target_id"]: row for row in batch["results"]}
                self.assertEqual((batch["executed"], batch["exit_code"]), (1, 2))
                self.assertEqual(rows["alpha"]["execution_status"], "busy")
                self.assertEqual(rows["bravo"]["status"], "healthy")
                self.assertEqual(self.calls, ["bravo"])
            finally:
                finish.set()
            self.assertEqual(task.result(timeout=5)["exit_code"], 0)
        self.assertIsNone(self.fleet.inspect("alpha", due_only=True))
        self.assertEqual(len(self.fleet.detail("alpha")[0]["history"]), 1)

    def test_late_publish_cannot_replace_successor_or_clear_its_lease(self):
        # Simulate a suspended process. Another owner claims the same target at
        # the exact expiry boundary and keeps its claim while the first exits.
        held = []

        def expire(config, target, stop):
            self.now += timedelta(seconds=config.maintenance.timeout_seconds + 30)
            held.append(self.fleet.store.claim(
                "alpha", self.fleet.keys["alpha"], self.now, due_only=True, ttl_seconds=10,
            ))
            return observation(dlp="fail")

        slow = self.open_fleet(expire)
        batch = slow.maintain(target_ids=["alpha"])
        self.assertEqual((batch["executed"], batch["exit_code"]), (0, 2))
        self.assertEqual(batch["results"][0]["execution_status"], "expired")
        project, audit = self.fleet.detail("alpha")
        self.assertTrue(project["busy"])
        self.assertIsNone(audit)
        self.fleet.store.release(held[0])
        self.assertEqual(self.inspect()["change"], "baseline")

    def test_expiry_and_mid_probe_clock_rollback_discard_results_without_takeover(self):
        expiry = self.fleet.config.maintenance.timeout_seconds + 30
        for seconds in (expiry, -1):
            with self.subTest(seconds=seconds):
                def jump(config, target, stop):
                    self.now += timedelta(seconds=seconds)
                    return observation()

                batch = self.open_fleet(jump).maintain(target_ids=["alpha"])
                self.assertEqual(batch["results"][0]["execution_status"], "expired")
                self.assertEqual(self.fleet.store.list_snapshot_history("alpha"), [])
                self.assertFalse(self.fleet.detail("alpha")[0]["busy"])
        self.assertEqual(self.inspect()["status"], "healthy")

    def test_publish_failure_rolls_back_snapshot_frame_event_and_allows_retry(self):
        first = self.inspect()
        self.now += timedelta(hours=6)
        self.alpha = observation(dlp="fail")
        store = self.fleet.store
        key = registry_key(self.fleet.config.get_target("alpha"))
        with closing(sqlite3.connect(store.db_path)) as conn:
            # Fail after all three inserts. The transaction must remove all three.
            conn.executescript("""
                CREATE TRIGGER fail_alpha AFTER INSERT ON audit_events
                WHEN NEW.event_type = 'local_audit' AND
                    (SELECT target_id FROM audit_snapshots ORDER BY id DESC LIMIT 1) = 'alpha'
                BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;
            """)
            batch = self.fleet.maintain(due_only=True)
            rows = {row["target_id"]: row for row in batch["results"]}
            self.assertEqual((batch["executed"], batch["exit_code"]), (1, 2))
            self.assertEqual(rows["alpha"]["execution_status"], "storage_error")
            self.assertEqual(rows["bravo"]["status"], "healthy")
            self.assertEqual(self.fleet.detail("alpha")[0]["last"], first)
            self.assertEqual(len(store.list_snapshot_history("alpha")), 1)
            self.assertEqual(len(store.list_events(key)), 1)
            rows = conn.execute("SELECT snapshot_id FROM inspection_frames WHERE target_id='alpha'").fetchall()
            self.assertEqual(rows, [(first["snapshot_id"],)])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM inspection_claims").fetchone(), (0,))
            conn.execute("DROP TRIGGER fail_alpha")
        retry = self.inspect()
        self.assertEqual(retry["change"], "regressed")
        self.assertEqual(store.list_events(key)[0]["detail"]["snapshot_id"], retry["snapshot_id"])

    def test_stop_or_registry_change_during_probe_releases_claim_without_publication(self):
        stop = Event()

        def cancel(config, target, stop):
            stop.set()
            return observation()

        with self.assertRaises(ScanCancelled):
            self.open_fleet(cancel).maintain(stop=stop)
        self.assertFalse(self.fleet.detail("alpha")[0]["busy"])

        def revoke(config, target, stop):
            self.raw["targets"][0]["enabled"] = False
            self.write_config()
            return observation()

        running = self.open_fleet(revoke)
        with self.assertRaises(ConfigChanged):
            running.maintain()
        self.assertEqual(running.summary()["fleet_health"], "restart_required")
        self.raw["targets"][0]["enabled"] = True
        self.write_config()
        with self.assertRaises(ConfigChanged):
            running.maintain()
        self.fleet = self.open_fleet()
        self.assertEqual(self.fleet.summary()["counts"]["unscanned"], 2)
        self.assertEqual(self.fleet.summary()["counts"]["busy"], 0)
        self.assertEqual(self.inspect()["change"], "baseline")
