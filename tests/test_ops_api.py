"""Ops routes over real loopback HTTP, using a disposable registry and synthetic receipts."""
from __future__ import annotations

from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from warden.control_plane import WardenControlPlane
from warden.ops import approvals
from warden.server import WardenHTTPServer, create_server


class OperationsHTTP(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.file = root / "fixture.json"
        self.raw = {
            "schema_version": 1,
            "targets": [{"id": "alpha"}, {"id": "beta"}, {"id": "observe"},
                        {"id": "legacy", "local_path": "missing"}, {"id": "disabled", "enabled": False}],
            "control_plane": {"operations": {"enabled": True, "projects": {
                "alpha": {"mode": "diagnose", "brief": "alpha-private", "engineering": {},
                          "services": [{"id": "app", "runtime": "systemd", "actions": ["restart"]}]},
                "beta": {"mode": "diagnose", "engineering": {}, "triggers": ["issue"]},
                "observe": {}, "disabled": {},
            }}},
        }
        self.file.write_text(json.dumps(self.raw), encoding="utf-8")
        self.enterContext(patch("warden.ops.agent_cli._executable", return_value=None))
        self.helper = self.enterContext(patch("warden.ops.services._call", side_effect=AssertionError))
        self.cp = WardenControlPlane.from_config_path(self.file)
        self.ops = self.cp.ops
        self.token = "synthetic-only-" * 3
        with patch("warden.ops.approvals.secrets.token_urlsafe", return_value=self.token):
            approvals.initialize(self.cp.config)
        self.server = create_server(self.cp, port=0)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.owner = {"X-Warden-Operator": self.token, "X-Warden-Instance": self.server.instance}
        self.new = {"target": "alpha", "kind": "diagnose", "title": "排查异常"}

    def test_dead_scheduler_fails_the_service_but_never_auto_loads_a_changed_registry(self):
        from types import SimpleNamespace
        fake = SimpleNamespace(control_plane=SimpleNamespace(ops=SimpleNamespace(pump=SimpleNamespace(
            thread=Thread(), stop=self.ops.pump.stop)), fleet=self.cp.fleet))
        with self.assertRaisesRegex(RuntimeError, "scheduler"):
            WardenHTTPServer.service_actions(fake)
        with patch.object(self.cp.fleet, "restart_required", return_value=True):
            WardenHTTPServer.service_actions(fake)
        fake.control_plane.ops.pump.stop.set()
        WardenHTTPServer.service_actions(fake)
        with self.assertRaises(OSError):
            create_server(self.cp, port=self.server.server_port)

    def request(self, path, body=None, *, headers=None, duplicate=None, status=200):
        client = HTTPConnection("127.0.0.1", self.server.server_port, timeout=6)
        try:
            fields = {"Content-Type": "application/json", **(headers or {})}
            data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
            client.putrequest("GET" if data is None else "POST", "/api/" + path, skip_host="Host" in fields)
            if data is not None:
                fields["Content-Length"] = str(len(data))
            for name, value in fields.items():
                client.putheader(name, value)
            if duplicate:
                client.putheader(duplicate, fields[duplicate])
            client.endheaders(data)
            response = client.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, (path, raw[:240]))
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(response.getheader("X-Warden-Instance"), self.server.instance)
            self.assertNotIn(self.token.encode(), raw)
            result = json.loads(raw)
            if status >= 400:
                self.assertEqual(set(result), {"error"})
            return result
        finally:
            client.close()

    def write(self, route, body, status=200):
        return self.request("ops/" + route, body, headers=self.owner, status=status)

    def test_protected_writes_require_current_instance_and_one_valid_operator_per_request(self):
        origin = f"http://127.0.0.1:{self.server.server_port}"
        self.assertEqual(self.request("fleet")["server_instance"], self.server.instance)
        for headers, duplicate, status in [
            ({}, None, 403),
            ({"X-Warden-Operator": self.token}, None, 403),
            ({"X-Warden-Instance": self.server.instance}, None, 403),
            (self.owner | {"X-Warden-Operator": "x" * 48}, None, 403),
            (self.owner | {"Origin": origin, "X-Warden-Instance": "stale"}, None, 409),
            (self.owner | {"Host": "foreign.invalid"}, None, 403),
            (self.owner | {"Origin": "https://foreign.invalid"}, None, 403),
            (self.owner | {"Sec-Fetch-Site": "cross-site"}, None, 403),
            (self.owner | {"Content-Type": "text/plain"}, None, 415),
            (self.owner, "X-Warden-Operator", 403),
            (self.owner, "X-Warden-Instance", 409),
            (self.owner, "Content-Length", 411),
        ]:
            with self.subTest(status=status, duplicate=duplicate):
                self.request("ops/jobs", self.new, headers=headers, duplicate=duplicate, status=status)
        self.assertEqual(self.request("ops/jobs")["counts"], {})
        self.assertTrue(self.request("ops/unlock", {}, headers=self.owner | {
            "Origin": origin, "Sec-Fetch-Site": "same-origin"})["unlocked"])
        self.assertTrue(self.request("ops", headers=self.owner)["unlocked"])
        self.assertFalse(self.request("ops")["unlocked"])
        self.request("ops/dossier?target=alpha", status=403)
        self.request("ops/dossier?target=alpha", headers=self.owner, duplicate="X-Warden-Operator", status=403)
        self.assertEqual(self.request("ops/dossier?target=alpha", headers=self.owner)["brief"], "alpha-private")
        self.request("ops/jobs", self.new, status=403)

    def test_no_approval_or_arbitrary_execution_route_even_for_operator(self):
        for action in ("approve", "apply", "deploy", "export", "exec", "tick", "worker", "init-owner"):
            with self.subTest(action=action):
                self.write(action, {}, 404)
        for route in ("jobs", "pause", "resume", "cancel", "retry", "reject", "propose", "resolve", "note"):
            self.request("ops/" + route, {}, status=403)
        self.helper.assert_not_called()

    def test_invalid_input_is_not_persisted(self):
        for body in (b'{"target":"alpha","target":"beta"}', b'{"priority":NaN}', b'[]', b'\xff', b''):
            self.write("jobs", body, 400)
        for change in ({"kind": "action"}, {"kind": "patch", "accept": "ok"}, {"title": " "},
                       {"title": "a" * 161}, {"priority": True}, {"priority": 96}, {"priority": 0},
                       {"paths": "foo.py"}, {"paths": ["foo.py"]}, {"parent": {}}, {"parent": False},
                       {"context": []}, {"target": "observe"}, {"command": "custom"}):
            with self.subTest(change=change):
                self.write("jobs", self.new | change, 400)
        self.write("jobs?target=beta", self.new, 400)
        self.write("cancel", {"id": "123"}, 400)
        self.write("cancel", {"id": "0" * 32}, 404)
        self.write("note", {"target": "alpha", "note": None}, 400)
        for target in ("disabled", "legacy", "missing"):
            self.write("jobs", self.new | {"target": target}, 404)
            self.write("pause", {"target": target}, 404)
            self.request("ops/jobs?target=" + target, status=404)
        self.assertEqual(self.request("ops/jobs")["jobs"], [])

    def test_cursor_and_dedup_are_project_bound(self):
        first = self.write("jobs", self.new)
        same = self.write("jobs", self.new)
        other = self.write("jobs", self.new | {"target": "beta"})
        last = self.write("jobs", self.new | {"title": "第二项"})
        self.assertTrue(first["created"])
        self.assertFalse(same["created"])
        self.assertEqual(first["id"], same["id"])
        self.assertNotEqual(first["id"], other["id"])
        page = self.request("ops/jobs?target=alpha&limit=1")
        self.assertEqual(page["counts"], {"queued": 2})
        self.assertEqual([j["id"] for j in page["jobs"]], [last["id"]])
        rest = self.request(f'ops/jobs?target=alpha&limit=1&before={page["next"]}')
        self.assertEqual([j["id"] for j in rest["jobs"]], [first["id"]])
        self.assertIsNone(rest["next"])
        for query in ("limit=0", "limit=101", "before=0", "before=9223372036854775808", "limit=bad",
                      "unexpected=1", "target=alpha&target=beta", "target=&target=alpha"):
            self.request("ops/jobs?" + query, status=400)
        self.request("ops/jobs/" + first["id"] + "?target=beta", status=400)
        self.request("ops/jobs/extra/" + first["id"], status=400)
        self.request("ops/jobs/" + "0" * 32, status=404)
        self.request("ops/jobs?target=", status=404)

    def test_public_receipt_only_exposes_verification_counts_decision_and_digest(self):
        queue = self.ops.queue
        with queue.transaction() as (db, now):
            job, _ = queue.insert(db, now, target_id="alpha", event="fixture", origin="manual",
                                  title="private-title", kind="patch", context="private-context",
                                  paths=["private-source.md"],
                                  accept="private-criteria", result={"evidence": {"raw": "private-observation"}})
        path = "ops/jobs/" + job["id"]
        self.assertNotIn("private-", str(self.request(path)))
        self.write("resolve", {"id": job["id"], "note": "too early"}, 400)
        data = "private-patch"
        digest = sha256(data.encode()).hexdigest()
        checks = {"profile": "warden-json-parity", "cases": 3, "failures": 1}
        queue.finish(queue.claim("alpha"), {
            "status": "ready", "patch": data, "summary": "private-free-form-output", "evidence": {
                "patch_sha256": digest, "baseline": checks | {"suite": "private-tests"},
                "candidate": checks | {"failures": 0, "suite": "private-tests"},
                "review": {"decision": "approve", "summary": "private-review"},
            },
        })
        self.write("resolve", {"id": job["id"], "decision": "accepted", "note": "private-decision"})
        public = self.request(path)
        self.assertEqual(public["status"], "archived")
        self.assertEqual(public["verification"], {
            "baseline": checks, "candidate": checks | {"failures": 0}, "decision": "approve", "sha256": digest,
        })
        self.assertFalse({"context", "accept", "patch", "decisions", "evidence"} & public.keys())
        self.assertNotIn("private-", str(public))
        self.assertNotIn("private-", str(self.request("ops")))
        self.assertNotIn("private-", str(self.request("ops/jobs")))
        self.assertNotIn("config_file", self.request("ops"))
        self.assertTrue(all("note" not in step for step in public["timeline"]))
        owner = self.request(path, headers=self.owner)
        self.assertEqual(owner["patch"], data)
        self.assertEqual(owner["summary"], "private-free-form-output")
        self.assertEqual(owner["title"], "private-title")
        self.assertEqual(owner["paths"], ["private-source.md"])
        self.assertEqual(self.request("ops", headers=self.owner)["config_file"], str(self.file))
        self.assertEqual(owner["evidence"]["observation"]["raw"], "private-observation")
        self.assertEqual(owner["decisions"][0]["note"], "private-decision")
        self.assertEqual(owner["timeline"][-1]["note"], "private-decision")
        self.assertEqual(self.request("ops/dossier?target=beta", headers=self.owner)["decisions"], [])

    def test_pause_blocks_claim_discards_result_and_preserves_per_project_metering(self):
        queue = self.ops.queue
        alpha = self.write("jobs", self.new)
        running = queue.claim("alpha")
        self.write("jobs", self.new | {"target": "beta"})
        self.write("jobs", self.new | {"title": "稍后执行"})
        self.assertTrue(self.write("pause", {"target": "alpha"})["paused"])
        self.write("jobs", self.new, 400)
        self.assertFalse(queue.pulse(running))
        record = {"agent": "fixture", "model": "test", "stage": "diagnosing",
                  "input_tokens": 10, "output_tokens": 2, "cost_usd": .25}
        queue.finish(running, {"status": "ready", "patch": "discard", "usage": [record, record | {"cost_usd": None}]})
        receipt = self.request("ops/jobs/" + alpha["id"], headers=self.owner)
        self.assertEqual((receipt["status"], receipt["patch"], len(receipt["usage"])), ("cancelled", "", 2))
        self.assertIsNone(queue.claim("alpha"))
        queue.finish(queue.claim("beta"), {"status": "diagnosed", "usage": [record | {"cost_usd": 1}]})
        ledger = self.request("ops/usage?target=alpha")
        self.assertEqual(ledger["usage"], [{"target_id": "alpha", "agent": "fixture", "model": "test",
                          "calls": 2, "input_tokens": 20, "output_tokens": 4, "known_usd": .25, "unknown_cost": 1}])
        self.assertIsNone(ledger["monthly_limit_usd"])
        self.assertEqual(self.request("ops/usage?target=beta")["usage"][0]["known_usd"], 1)
        simulation = self.request("targets/alpha/ledger-action", {"action": "simulate_tier1", "cost_usd": .005})
        self.assertEqual(simulation["ledger"]["combined_monthly_usd"], .005)
        self.assertEqual(self.request("ops/usage?target=alpha"), ledger)
        self.assertEqual(self.request("ops")["paused"], ["alpha"])
        self.assertFalse(self.write("resume", {"target": "alpha"})["paused"])
        self.assertEqual(queue.claim("alpha")["title"], "稍后执行")

    def test_cancel_retry_and_notes_do_not_cross_projects(self):
        job = self.write("jobs", self.new)
        identity = {"id": job["id"]}
        self.write("retry", identity, 400)
        self.write("resolve", identity | {"target": "beta", "note": "wrong project"}, 400)
        self.assertEqual(self.write("cancel", identity)["status"], "cancelled")
        again = self.write("retry", identity)
        self.assertEqual((again["target_id"], again["parent"]), ("alpha", job["id"]))
        self.assertEqual(self.write("retry", identity)["id"], again["id"])
        self.ops.queue.finish(self.ops.queue.claim("alpha"), {"status": "failed"})
        self.assertEqual(self.write("retry", {"id": again["id"]})["parent"], again["id"])
        self.write("note", {"target": "beta", "note": "beta-private token=remove_me"})
        dossier = self.request("ops/dossier?target=beta", headers=self.owner)
        self.assertIn("beta-private", dossier["decisions"][0]["note"])
        self.assertNotIn("remove_me", str(dossier))
        self.assertNotIn("beta-private", str(self.request("ops/dossier?target=alpha", headers=self.owner)))

    def test_retry_cannot_promote_unauthorized_limited_or_cancelled_automatic_work(self):
        queue = self.ops.queue
        with queue.transaction() as (db, now):
            event = {"kind": "issue", "key": "blocked", "title": "未授权来源"}
            blocked, = self.ops.register_event(db, now, "alpha", event)
            batch = [self.ops.register_event(db, now, "beta", event | {"key": str(n)})[0] for n in range(11)]
        self.assertEqual(blocked["status"], "needs_review")
        self.assertEqual([job["status"] for job in batch], ["queued"] * 10 + ["needs_review"])
        self.write("cancel", {"id": batch[0]["id"]})
        for job in (blocked, batch[0], batch[-1]):
            self.write("retry", {"id": job["id"]}, 400)
        self.assertIsNone(queue.claim("alpha"))
        self.assertEqual(self.request("ops/jobs?target=beta")["counts"],
                         {"queued": 9, "cancelled": 1, "needs_review": 1})

    def test_incident_proposal_can_be_rejected_or_invalidated_but_never_executed_on_http(self):
        runtime = {"runtime_status": "failed", "runtime_fingerprint": "a" * 64, "running": False}
        proposal = {"fingerprint": "b" * 64, "preset": "c" * 64, "runtime_fingerprint": "a" * 64}
        self.helper.side_effect = [runtime] * 3 + [proposal] * 2
        request = {"target": "alpha", "service": "app", "action": "restart"}
        self.write("propose", request, 400)
        self.write("propose", request | {"action": "deploy"}, 400)
        self.write("propose", request | {"target": "beta"}, 404)
        for _ in range(3):
            self.ops.pump.sample("alpha", "service:app", force=True)
        self.assertEqual(self.request("ops/incidents?target=alpha")["services"][0]["status"], "incident")
        self.assertEqual(self.request("ops/incidents?target=beta")["services"], [])
        first = self.write("propose", request)
        self.assertEqual(first["status"], "pending_approval")
        self.assertEqual(self.request("ops/approvals")["approvals"][0]["id"], first["id"])
        self.assertEqual(self.request("ops/approvals?target=beta")["approvals"], [])
        self.write("approve", {"id": first["id"], "confirm": first["evidence"]["fingerprint"]}, 404)
        self.assertEqual(self.write("reject", {"id": first["id"]})["status"], "rejected")
        self.write("reject", {"id": first["id"]}, 400)
        second = self.write("propose", request)
        self.write("pause", {"target": "alpha"})
        self.assertEqual(self.request("ops/jobs/" + second["id"])["status"], "cancelled")
        self.assertEqual([len(c.args) for c in self.helper.call_args_list], [1, 1, 1, 2, 2])

    def test_passive_reads_and_legacy_inspection_keep_their_existing_contract(self):
        with patch.object(self.cp.fleet, "probe", return_value={
            "available": False, "target_id": "legacy", "error_code": "missing_path", "error": "missing",
        }) as scan, patch.object(self.ops.pump, "sample") as poll:
            self.assertTrue(self.request("fleet")["operations_supported"])
            self.assertEqual(self.request("health")["watch"]["state"], "off")
            self.assertEqual(set(self.request("ops/agents")), {"agents", "processes"})
            self.assertEqual({p["id"] for p in self.request("ops")["projects"]}, {"alpha", "beta", "observe"})
            scan.assert_not_called()
            result = self.request("maintain", {"target_ids": ["legacy"]})
            self.assertEqual((result["executed"], result["exit_code"]), (1, 2))
            self.assertEqual(self.request("targets/legacy/overview")["local_audit"]["data_source"], "cached_local_scan")
            self.assertEqual(self.request("ops/jobs")["jobs"], [])
            poll.assert_not_called()
            scan.assert_called_once()

    def test_errors_are_bounded_and_configuration_change_requires_restart(self):
        with patch.object(self.ops, "dashboard", side_effect=RuntimeError("internal-path")):
            self.assertNotIn("internal-path", str(self.request("ops", status=500)))
        with patch.object(self.ops, "add", side_effect=RuntimeError("internal-path")):
            self.assertNotIn("internal-path", str(self.write("jobs", self.new, 500)))
        self.file.write_text("{", encoding="utf-8")
        self.assertTrue(self.request("health")["restart_required"])
        self.request("ops/jobs", status=409)
        self.write("jobs", self.new, 409)


if __name__ == "__main__":
    unittest.main()
