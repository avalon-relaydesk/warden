"""Local API, foreground lifecycle and registry boundaries, with zero live credentials."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
from threading import Event, Thread
import time
import unittest
from unittest.mock import patch

from warden.config import load_warden_config, parse_yaml_subset
from warden.control_plane import WardenControlPlane
from warden.engine.revocation import RevocationError, crypto_backend_name
from warden.observer.worker import ConfigChanged, ScanCancelled
from warden.server import create_server


class TemporaryControlPlane(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "config.json"
        self.raw = {
            "schema_version": 1, "control_plane": {"maintenance": {"poll_seconds": 5}},
            "targets": [
                {"id": "alpha", "local_path": "alpha", "repo_slug": "test/alpha"},
                {"id": "beta", "local_path": "beta", "enabled": False},
            ],
        }
        self.write_config()
        self.cp = WardenControlPlane.from_config_path(self.file)

    def write_config(self):
        self.file.write_text(json.dumps(self.raw), encoding="utf-8")

    def test_duplicate_key_detection(self):
        for source in ('{"enabled":false,"enabled":true}', 'a: 1\na: 2',
                       'targets:\n  - id: one\n    id: two', 'a: {"key":0,"key":1}'):
            with self.subTest(source=source), self.assertRaises(ValueError):
                parse_yaml_subset(source)

    def test_config_typed_and_bounded(self):
        for scope, key, value in [
            ("", "enabled", "false"), ("", "pr_intake_freeze", 1), ("", "repo_slug", "alice/repo?q=1"),
            ("", "enable", False), ("", "ai_mode", "PAUSED"), ("", "ai_ops_mode", False),
            ("", "ai_ops_mode", None), ("", "ai_ops_mode", ""), ("", "ai_ops_mode", "   "),
            ("governance", "require_files", ["NOTICE"]), ("governance", "required_checks", False),
            ("policy", "layer_c_constitution", ["src/**"]), ("policy", "layer_a", None),
            ("sponsors", "catalog_path", False), ("sponsors", "max_ttl", 700),
            ("triage", "faq_path", "faq.json"), ("triage", "faq_index_path", []),
            ("security", "license_boundary", {"enable": True}), ("control_plane", "bind_post", 8080),
            ("security", "brand_whitelist_dirs", {"assets": {"ext":".webp","max_bites": 32}}),
            ("budget", "tier1_sub_bucket_hours", 0), ("budget", "tier1_sub_bucket_cap_usd", -0.01),
            ("budget", "tier2a_monthly_cap_usd", float("inf")), ("budget", "monthly_budget_cap_usd", 46),
            ("budget", "provider_prepaid_ceiling_usd", 49), ("budget", "tier1_daily_cap_usd", True),
            ("governance", "required_files", ["/outside"]), ("governance", "required_files", ["../other"]),
            ("security", "license_boundary", {"enabled": "false"}), ("triage", "faq_index_path", "D:/outside"),
            ("control_plane", "bind_host", "0.0.0.0"), ("control_plane", "bind_port", 100000),
            ("control_plane", "state_dir", "beta/state"), ("control_plane", "state_dir", "alpha"),
            ("control_plane", "maintenance", {"adaptive": 1}), ("control_plane", "maintenance", {"base_hours": 25}),
            ("control_plane", "maintenance", {"stable_run": 3}), ("control_plane", "maintenance", {"min_hours": 10}),
        ]:
            raw = json.loads(json.dumps(self.raw))
            target = raw["targets"][0]
            group = raw[scope] if scope == "control_plane" else target.setdefault(scope, {}) if scope else target
            group[key] = value
            self.file.write_text(json.dumps(raw), encoding="utf-8")
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                load_warden_config(self.file)
        self.assertFalse((self.root / "beta").exists())
        self.assertFalse((self.root / "alpha").exists())

    def test_no_nonlocal_override(self):
        with self.assertRaises(ValueError):
            create_server(self.cp, host="0.0.0.0", port=0)

    @unittest.skipIf(crypto_backend_name() == "unavailable", "Requires one supported signing backend")
    def test_local_drill_obeys_project_lifetime_and_never_persists_a_key(self):
        from datetime import datetime, timedelta
        self.raw["targets"][0]["sponsors"] = {"max_revocation_ttl_days": 7}
        self.write_config()
        cp = WardenControlPlane.from_config_path(self.file)
        with self.assertRaises(RevocationError):
            cp.run_revocation_selfcheck("alpha", ttl_days=8)
        result = cp.run_revocation_selfcheck("alpha")
        payload = result["payload"]
        self.assertEqual(datetime.fromisoformat(payload["expires_at"]) - datetime.fromisoformat(payload["issued_at"]),
                         timedelta(days=7))
        self.assertTrue(result["rollback_guard"]["blocked"])
        self.assertTrue(result["tamper_guard"]["blocked"])
        self.assertNotIn(result["ephemeral_public_key_hex"].encode(), cp.store.db_path.read_bytes())
        self.assertEqual({p.name for p in cp.store.state_dir.iterdir()}, {"warden.db"})

    def test_inflight_scan_after_edit_discards_pending_result_and_requires_restart(self):
        original = self.file.read_bytes()

        def interrupted(config, target, stop):
            self.file.write_text("schema_version:", encoding="utf-8")
            return {"target_id": target.id, "available": False, "error_code": "io_error", "error": "io"}

        self.cp.fleet.probe = interrupted
        with self.assertRaises(ConfigChanged):
            self.cp.run_audit("alpha")
        self.file.write_bytes(original)
        with self.assertRaises(ConfigChanged):
            self.cp.run_ledger_action("alpha", action="set_mode", mode="PAUSED")
        self.assertIsNone(self.cp.store.get_latest_snapshot("alpha"))
        self.assertTrue(self.cp.get_fleet()["restart_required"])
        reopened = WardenControlPlane.from_config_path(self.file)
        self.assertFalse(reopened.get_fleet()["projects"][0]["busy"])
        self.assertFalse(reopened.get_fleet()["restart_required"])

    def test_watch_runs_one_due_round_stops_and_reopens(self):
        finished = Event()

        def observe(config, target, stop):
            self.assertEqual(target.id, "alpha")
            finished.set()
            return {"target_id": "alpha", "available": False, "error_code": "missing_path", "error": "缺失"}

        self.cp.fleet.probe = observe
        self.addCleanup(self.cp.watch.stop)
        self.cp.watch.start()
        self.assertTrue(finished.wait(3))
        for _ in range(200):
            if self.cp.watch.status()["state"] == "waiting":
                break
            time.sleep(.01)
        status = self.cp.watch.status()
        self.assertEqual(status["last_round"]["executed"], 1)
        self.assertEqual(status["last_round"]["exit_code"], 2)
        self.assertTrue(status["alive"])
        self.assertTrue(status["next_poll_at"])
        start = time.monotonic()
        self.cp.watch.stop()
        self.assertFalse(self.cp.watch.status()["alive"])
        self.assertLess(time.monotonic() - start, 2)
        reopened = WardenControlPlane.from_config_path(self.file)
        self.assertEqual(reopened.fleet.maintain(due_only=True)["execution_status"], "no_op")
        self.assertEqual(reopened.get_fleet()["fleet_health"], "unavailable")

    def test_running_watch_cancellation_frees_lease_and_never_publishes(self):
        entered = Event()

        def observe(config, target, stop):
            entered.set()
            stop.wait(5)
            raise ScanCancelled()

        self.cp.fleet.probe = observe
        self.cp.watch.start()
        self.addCleanup(self.cp.watch.stop)
        self.assertTrue(entered.wait(3))
        self.cp.watch.stop()
        self.assertEqual(self.cp.get_fleet()["counts"]["busy"], 0)
        self.assertIsNone(self.cp.store.get_latest_snapshot("alpha"))


class HttpContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "registry.json"
        self.file.write_text(json.dumps({"schema_version": 1, "targets": [
            {"id": "first", "local_path": "no-checkout", "repo_slug": "example/project"},
            {"id": "paused", "enabled": False, "local_path": "other"},
        ]}), encoding="utf-8")
        self.cp = WardenControlPlane.from_config_path(self.file)
        srv = create_server(self.cp, port=0)
        self.port = srv.server_port
        thread = Thread(target=srv.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def request(self, path, body=None, *, headers=None, status=200):
        client = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = {"Content-Type": "application/json", **(headers or {})}
            data = json.dumps(body) if isinstance(body, dict) else body
            client.request("GET" if body is None else "POST", "/api/" + path, data, hdrs)
            response = client.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, raw[:300])
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return json.loads(raw)
        finally:
            client.close()

    def test_instance_bound_posts_prevent_stale_browser_actions(self):
        path = "targets/first/ledger-action"
        action = {"action": "set_mode", "mode": "PAUSED"}
        instance = self.request("fleet")["server_instance"]
        headers = {"Origin": f"http://127.0.0.1:{self.port}", "Sec-Fetch-Site": "same-origin"}
        self.request(path, action, headers=headers, status=409)
        self.request(path, action, headers=headers | {"X-Warden-Instance": "previous"}, status=409)
        self.assertEqual(self.cp.ledger_status("first")["effective_mode"], "ACTIVE")
        result = self.request(path, action, headers=headers | {"X-Warden-Instance": instance})
        self.assertEqual(result["ledger"]["effective_mode"], "PAUSED")

    def test_explicit_list_cannot_be_widened_by_parameter_errors(self):
        with patch.object(self.cp.fleet, "probe") as scan:
            for payload in ({"target_ids": []}, {"target_id": "first"}, {"target_ids": "first"},
                            {"target_ids": ["first", "first"]}, {"target_ids": ["first", "paused"]}):
                self.request("maintain", payload, status=400)
            self.request("maintain?target=first", {}, status=400)
            self.request("maintain", {"target_ids": ["first", "other"]}, status=404)
            self.request("targets/first/audit", {"target": "other"}, status=400)
            scan.assert_not_called()
            scan.return_value = {"available": False, "target_id": "first", "error_code": "io", "error": "io"}
            batch = self.request("maintain", {"target_ids": ["first"], "due_only": False})
            self.assertEqual([r["target_id"] for r in batch["results"]], ["first"])
            self.assertEqual(scan.call_count, 1)

    def test_unavailable_pricing_does_not_mask_committed_audit(self):
        with patch("warden.ledger_service.load_pricing", side_effect=FileNotFoundError("private path")), \
                patch.object(self.cp.fleet, "probe", return_value={
                    "available": False, "target_id": "first", "error_code": "io", "error": "io",
                }):
            self.assertIn("预算", self.request("targets")["targets"][0]["ledger_error"])
            self.assertIsNone(self.request("targets/first/overview")["ledger"])
            result = self.request("targets/first/audit", {})
            self.assertEqual(result["fresh_audit"]["exit_code"], 2)
            self.assertEqual(result["fresh_audit"]["snapshot_id"], result["project"]["last"]["snapshot_id"])
            self.assertIsNone(result["ledger"])
            self.assertNotIn("private path", json.dumps(result))
            self.assertEqual(len(self.cp.store.list_snapshot_history("first")), 1)

    def test_guard_hosts_origins_payloads_and_disabled(self):
        path = "targets/first/ledger-action"
        self.request("health", headers={"Host": "foreign.invalid"}, status=403)
        for headers, status in [
            ({"Origin": "null"}, 403), ({"Origin": "https://foreign.invalid"}, 403),
            ({"Sec-Fetch-Site": "cross-site"}, 403), ({"Content-Type": "text/plain"}, 415),
        ]:
            self.request(path, {"action": "set_mode", "mode": "PAUSED"}, headers=headers, status=status)
        for invalid in ("NaN", "true", '"0.1"', "-1", "null", "1e999"):
            self.request(path, '{"action":"simulate_tier1","cost_usd":' + invalid + '}', status=400)
        self.request("maintain", {"due_only": "false"}, status=400)
        self.request("targets/first/simulate-policy", {"rfc_approved": "false"}, status=400)
        self.request("targets/first/overview?refresh=1", status=400)
        self.request("targets/paused/audit", {}, status=400)
        self.request("targets/paused/github", {}, status=400)
        self.request("targets/unknown/overview", status=404)
        self.assertEqual(self.cp.ledger_status("first")["effective_mode"], "ACTIVE")
        self.assertIsNone(self.cp.store.get_latest_snapshot("paused"))
        self.assertIsNone(self.cp.store.get_latest_snapshot("first"))

    def test_get_never_polls_and_config_changes_block_posts(self):
        with patch("warden.observer.github_observer.collect_github_telemetry") as remote, \
                patch.object(self.cp.fleet, "probe") as scan:
            self.assertEqual(self.request("health")["watch"]["state"], "off")
            self.assertEqual(self.request("targets")["targets"][1]["status"], "disabled")
            self.assertEqual(self.request("fleet")["counts"]["unscanned"], 1)
            self.assertIn("首次巡检", self.request("report")["markdown"])
            self.assertFalse(self.request("targets/first/thin-preview")["slimming"]["available"])
            self.assertFalse(self.request("targets/first/overview")["local_audit"]["available"])
            self.file.write_text("{", encoding="utf-8")
            self.assertTrue(self.request("health")["restart_required"])
            self.request("targets/first/audit", {}, status=409)
            self.request("targets/first/github", {}, status=409)
            self.request("targets/first/ledger-action", {"action": "reset_month"}, status=409)
            remote.assert_not_called()
            scan.assert_not_called()

    def test_busy_and_summary_outcomes_are_distinct(self):
        started, release = Event(), Event()

        def observe(config, target, stop):
            started.set()
            release.wait(6)
            return {"target_id": target.id, "available": False, "error_code": "git_error", "error": "Git"}

        self.cp.fleet.probe = observe
        with ThreadPoolExecutor(1) as workers:
            future = workers.submit(self.request, "maintain", {"due_only": True})
            try:
                self.assertTrue(started.wait(3))
                self.assertEqual(self.request("fleet")["counts"]["busy"], 1)
                self.request("targets/first/audit", {}, status=409)
            finally:
                release.set()
            self.assertEqual(future.result()["exit_code"], 2)
        repeat = self.request("maintain", {})
        self.assertEqual(repeat["execution_status"], "no_op")
        self.assertEqual(repeat["fleet_health"], "unavailable")
        self.assertEqual(self.request("targets/first/overview")["local_audit"]["data_source"], "cached_local_scan")
        local = self.request("targets/first/audit", {}, headers={
            "Origin": f"http://127.0.0.1:{self.port}", "X-Warden-Instance": self.request("fleet")["server_instance"],
        })
        self.assertEqual(local["fresh_audit"]["error_code"], "git_error")
        self.assertEqual(len(local["snapshot_history"]), 2)


if __name__ == "__main__":
    unittest.main()
