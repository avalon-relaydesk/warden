"""Offline scheduling across independent Warden instances sharing a temporary database."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
from threading import Barrier, Event
import unittest
from unittest.mock import patch

from warden.control_plane import WardenControlPlane
from warden.observer.worker import ConfigChanged
from warden.ops.engineering import run_job
from warden.ops.github import GitHubError
from warden.ops.isolation import RunnerError
from warden.ops.registry import iso
from warden.ops.runtime import Operations
from warden.ops.store import LEASE
from warden.ops.worker import Worker


SHA = "a" * 40


def ci(key, *, recovered=False, sha=SHA, workflow=71):
    return dict(key=key, kind="ci_recovered" if recovered else "ci_failed",
                title=key, base_sha=sha, workflow=workflow)


def sync(*events, status="ok", retry=0):
    state = dict(repo_id=42, head_sha=SHA, visibility="public")
    return dict(state=state, head_sha=SHA, visibility="public", events=list(events),
                status=status, summary=status, retry_seconds=retry)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.time = datetime(2026, 12, 19, tzinfo=timezone.utc).timestamp()
        self.file = Path(self.enterContext(tempfile.TemporaryDirectory())) / "fixture.json"
        self.settings = {
            "enabled": True,
            "avalon": {"enabled": True, "thread_id": 5, "base_url": "https://relay.invalid"},
            "projects": {
                "alpha": {"mode": "patch", "triggers": ["incident", "ci_failed", "issue", "pr"],
                          "engineering": {"test_argv": ["warden-json-parity", "locales/en.json"],
                                          "context_paths": ["locales/en.json"],
                                          "patch_paths": ["locales/zh.json"]},
                          "services": [{"id": "web", "health_url": "https://alpha.invalid/health"}]},
                "beta": {"mode": "diagnose", "triggers": ["incident", "issue"], "engineering": {},
                         "services": [{"id": "api", "health_url": "https://beta.invalid/health"}]},
            },
        }
        self.raw = dict(schema_version=1, control_plane=dict(operations=self.settings, state_dir="state"),
                        targets=[{"id": "alpha", "policy": {"layer_a": ["locales/*.json"]}}, {"id": "beta"}])
        for target in ("socket.getaddrinfo", "socket.socket", "subprocess.Popen"):
            guard = self.enterContext(patch(target, side_effect=AssertionError(target)))
            self.addCleanup(guard.assert_not_called)
        self.send = self.enterContext(patch("warden.ops.notify.send_notice", return_value={"ok": True}))
        self.health = self.enterContext(patch("warden.ops.services.request_status", return_value=200))
        self.poll = self.enterContext(patch("warden.ops.github.poll", return_value=sync()))
        self.enterContext(patch("warden.ops.github.verify_head"))
        self.engine = self.enterContext(patch("warden.ops.engineering.run_job",
                                              return_value=dict(status="diagnosed", summary="checked")))
        self.reload_registry()

    def open_ops(self):
        return Operations(WardenControlPlane.from_config_path(self.file), now=lambda: self.time)

    def reload_registry(self, *, github=False):
        if github:
            self.raw["targets"][0]["repo_slug"] = "fixtures/alpha"
            self.settings["projects"]["alpha"]["github"] = {"poll_seconds": 60, "sync_source": True}
        self.file.write_text(json.dumps(self.raw), encoding="utf-8")
        self.ops = self.open_ops()
        self.q, self.pump = self.ops.queue, self.ops.pump

    def github(self, *events, **kwargs):
        self.poll.return_value = sync(*events, **kwargs)
        return self.pump.sample("alpha", "github", force=True)

    def test_concurrent_enqueue_and_claim_are_atomic_per_project(self):
        peers = [self.open_ops() for _ in range(6)]
        start = Barrier(len(peers), timeout=10)

        def submit(ops):
            start.wait()
            return ops.add("alpha", "diagnose", "same event")

        def claim(ops):
            start.wait()
            return ops.queue.claim()

        with ThreadPoolExecutor(max_workers=len(peers)) as pool:
            jobs = list(pool.map(submit, peers))
            self.assertEqual(len({j["id"] for j in jobs}), 1)
            self.assertEqual(sum(j["created"] for j in jobs), 1)
            other = self.ops.add("beta", "diagnose", "same event")
            urgent = self.ops.add("alpha", "diagnose", "urgent", priority=95)
            taken = [j for j in pool.map(claim, peers) if j]
        self.assertCountEqual([j["id"] for j in taken], [urgent["id"], other["id"]])
        self.assertEqual(len({j["lease"] for j in taken}), 2)
        self.assertIsNone(self.q.claim())
        alpha = next(j for j in taken if j["target_id"] == "alpha")
        self.q.finish(alpha, {"status": "diagnosed"})
        self.assertEqual(self.q.claim()["id"], jobs[0]["id"])
        self.assertIsNone(self.q.claim())

    def test_target_scoped_worker_heartbeat_cannot_mask_unstaffed_projects(self):
        self.q.beat("worker:alpha", "limited", "busy")
        self.assertNotIn("worker", self.q.dashboard("beta")["processes"])
        self.assertEqual(self.q.dashboard()["processes"]["worker"]["covered_targets"], ["alpha"])
        self.q.beat("worker", "shared", "idle")
        self.assertEqual(self.q.dashboard("beta")["processes"]["worker"]["state"], "idle")
        self.assertEqual(self.q.dashboard()["processes"]["worker"]["covered_targets"], ["alpha", "beta"])

    def test_metadata_only_github_uses_fileless_diagnosis_and_blocks_code_work(self):
        self.reload_registry(github=True)
        self.settings["projects"]["alpha"]["github"]["sync_source"] = False
        self.reload_registry()
        self.github()
        self.ops.add("alpha", "diagnose", "check")
        for kind in ("plan", "patch"):
            with self.assertRaisesRegex(ValueError, "sync_source"):
                self.ops.add("alpha", kind, "change", accept="verify")
        with patch("warden.ops.sources.pinned_source", side_effect=AssertionError):
            self.assertEqual(Worker(self.ops).once()["status"], "diagnosed")
            job, = self.github(ci("failure"))["new_jobs"]
            self.assertEqual(self.q.get(job)["kind"], "diagnose")
            self.assertEqual(Worker(self.ops).once()["status"], "diagnosed")
        self.assertTrue(all(not c.args[1]["context_paths"] for c in self.engine.call_args_list))

    def test_second_github_verification_timeout_waits_but_identity_mismatch_is_terminal(self):
        self.reload_registry(github=True)
        self.engine.side_effect = run_job
        job, = self.github(dict(kind="issue", key="one", title="sample"))["new_jobs"]
        with patch("warden.ops.github.verify_head", side_effect=[None, GitHubError("timeout")]):
            result = Worker(self.ops).once()
        self.assertEqual((result["status"], result["code"]), ("waiting", "timeout"))
        self.time += 300
        with patch("warden.ops.github.verify_head", side_effect=[None, GitHubError("repository_mismatch")]):
            result = Worker(self.ops).once()
        self.assertEqual((result["id"], result["status"]), (job, "stale"))
        self.assertFalse(self.q.get(job)["usage"])

    def test_recovery_must_be_confirmed_before_discarding_a_queued_diagnosis(self):
        for _ in range(3):
            progress = self.sample_web(503)
        job, = progress["new_jobs"]
        self.assertEqual(self.sample_web(200)["status"], "recovering")
        self.assertIsNone(Worker(self.ops).once())
        self.assertEqual(self.q.get(job)["status"], "queued")
        self.assertEqual(self.sample_web(503)["new_jobs"], [])
        self.assertEqual(Worker(self.ops).once()["id"], job)
        self.engine.assert_called_once()

    def test_provider_warnings_are_counted_but_candidate_test_timeouts_are_not(self):
        for n in range(3):
            self.ops.add("alpha", "diagnose", f"test timeout {n}")
            self.q.finish(self.q.claim(), dict(status="failed", code="process_timeout",
                                               usage=[dict(stage="writing", agent="codex")]))
        self.assertFalse(self.q.dashboard()["paused"])
        self.engine.side_effect = run_job
        def fail(*args, usage, **kwargs):
            usage.append({"stage": "diagnosing", "agent": "antigravity"})
            raise RunnerError("unexpected_process_warning")
        with patch("warden.ops.engineering.invoke", side_effect=fail):
            for n in range(3):
                self.ops.add("alpha", "diagnose", f"model warning {n}")
                self.assertEqual(Worker(self.ops).once()["status"], "failed")
        self.assertEqual(self.q.dashboard()["paused"], ["alpha"])

    def test_flapping_service_limits_automatic_diagnoses_but_preserves_incidents(self):
        self.settings["projects"]["alpha"]["services"].append(
            dict(id="another", health_url="https://another.invalid/health"))
        self.reload_registry()
        with self.q.transaction() as (db, now):
            def incident(i, service):
                job, = self.ops.register_event(db, now, "alpha", dict(key=str(i), kind="incident",
                                               service_id=service, title="incident"))
                return job["status"]
            self.assertEqual([incident(i, "web") for i in range(11)], ["queued"] * 10 + ["needs_review"])
            self.assertEqual(incident(11, "another"), "queued")
        self.assertEqual(self.q.dashboard()["notices"], {"pending": 12})

    def test_heartbeat_extends_only_its_lease_and_crash_is_never_replayed(self):
        self.ops.add("alpha", "diagnose", "first")
        job = self.q.claim()
        self.time += LEASE - 1
        self.assertFalse(self.q.pulse(dict(job, lease="wrong"), "writing"))
        self.assertTrue(self.q.pulse(job, "diagnosing"))
        self.assertTrue(self.q.pulse(job, "diagnosing"))
        self.time += 1
        survivor = self.open_ops().queue
        self.assertIsNone(survivor.claim())
        self.assertEqual(survivor.get(job["id"])["stage"], "diagnosing")
        self.time += LEASE - 1
        self.assertFalse(self.q.pulse(job))
        self.assertIsNone(survivor.claim())
        self.assertIsNone(survivor.claim())
        with self.assertRaises(ValueError):
            self.q.finish(job, {"status": "diagnosed", "usage": [{"cost_usd": 39}]})
        with self.assertRaises(ValueError):
            self.ops.retry(job["id"])
        record = survivor.get(job["id"])
        self.assertEqual(record["usage"], [])
        self.assertEqual([r["status"] for r in record["timeline"]],
                         ["queued", "running", "diagnosing", "unknown"])
        self.assertEqual(survivor.dashboard()["notices"], {"pending": 1})

    def test_rollback_invalidates_future_lease_and_process_heartbeat(self):
        self.ops.add("alpha", "diagnose", "clock")
        job = self.q.claim()
        self.q.beat("worker", "w", "busy")
        self.time -= 30
        self.assertFalse(self.q.pulse(job))
        self.assertFalse(self.q.dashboard()["processes"]["worker"]["alive"])
        self.assertIsNone(self.q.claim())
        self.time += 31
        with self.assertRaises(ValueError):
            self.q.finish(job, {"status": "diagnosed"})
        self.assertEqual(self.q.get(job["id"])["status"], "unknown")

    def test_stopped_one_shot_does_not_hide_live_worker(self):
        self.q.beat("worker", "resident", "busy")
        self.time += 1
        Worker(self.open_ops()).run(once=True)
        report = self.q.dashboard()["processes"]["worker"]
        self.assertTrue(report["alive"])
        self.assertEqual(report["state"], "busy")
        self.time += 89
        self.assertFalse(self.q.dashboard()["processes"]["worker"]["alive"])

    def test_reregistered_project_does_not_receive_a_lost_lease_or_its_notice(self):
        old = self.ops
        old.remember("alpha", "old team")
        old.add("alpha", "diagnose", "check")
        lost = self.q.claim()
        self.settings["projects"]["alpha"]["brief"] = "new team"
        self.reload_registry()
        with self.assertRaises(ConfigChanged):
            old.queue.pulse(lost)
        self.assertNotEqual(old.keys["alpha"], self.ops.keys["alpha"])
        self.assertEqual(old.keys["beta"], self.ops.keys["beta"])
        with self.assertRaises(KeyError):
            self.q.get(lost["id"])
        self.assertEqual(self.ops.dossier("alpha")["decisions"], [])
        fresh = self.ops.add("alpha", "diagnose", "check")
        self.assertTrue(fresh["created"])
        self.assertIsNone(self.q.claim())
        self.time += LEASE
        self.assertEqual(self.q.claim()["id"], fresh["id"])
        self.assertEqual(self.q.dashboard()["notices"], {})

    def test_forced_poll_respects_rate_limit_even_after_clock_rollback(self):
        self.reload_registry(github=True)
        limited = self.github(status="rate_limited", retry=900)
        self.assertEqual(limited["due_at"], iso(self.time + 900))
        start = self.time
        for offset in (0, -60, 899):
            self.time = start + offset
            self.assertNotIn(("alpha", "github"), self.pump.due(force=True))
            self.assertIsNone(self.pump.sample("alpha", "github", force=True))
        self.poll.assert_called_once()
        self.time = start + 900
        self.assertEqual(self.github()["status"], "ok")
        self.assertEqual(self.poll.call_count, 2)

    def test_recovered_workflow_rejects_retry_even_when_head_is_unchanged(self):
        self.reload_registry(github=True)
        first, second = self.github(ci("one"), ci("two", workflow=72))["new_jobs"]
        for _ in range(2):
            self.q.finish(self.q.claim(), {"status": "failed"})
        self.time += 1
        self.github(ci("green", recovered=True))
        with self.assertRaises(ValueError):
            self.ops.retry(first)
        self.assertTrue(self.ops.retry(second)["created"])

    def test_ci_recovery_during_retry_head_check_wins_even_on_clock_rollback(self):
        self.reload_registry(github=True)
        job, = self.github(ci("one"))["new_jobs"]
        self.q.finish(self.q.claim(), {"status": "failed"})

        def check_head(ops, tid):
            self.time -= 10
            self.github(ci("green", recovered=True))
            return SHA

        with patch("warden.ops.sources.code_head", side_effect=check_head), self.assertRaises(ValueError):
            self.ops.retry(job)
        self.assertEqual(self.q.dashboard()["counts"], {"failed": 1, "recovered": 1})

    def test_ci_reruns_deduplicate_and_only_matching_green_cancels_work(self):
        self.reload_registry(github=True)
        other = "b" * 40
        jobs = self.github(ci("original"), ci("rerun"), ci("other-head", sha=other),
                           ci("other-workflow", workflow=72))["new_jobs"]
        self.assertEqual(len(jobs), 3)
        running = self.q.claim()
        self.assertEqual(running["id"], jobs[0])
        self.github(ci("green-on-other-head", recovered=True, sha=other))
        self.assertEqual(self.q.get(jobs[1])["status"], "cancelled")
        self.assertTrue(self.q.pulse(running))
        self.github(ci("green", recovered=True))
        self.assertFalse(self.q.pulse(running))
        late = self.q.finish(running, {"status": "ready", "patch": "late diff"})
        self.assertEqual((late["status"], late["patch_size"]), ("cancelled", 0))
        self.assertEqual(self.q.claim()["id"], jobs[2])

    def test_event_burst_limits_only_new_automatic_work_for_that_origin(self):
        self.reload_registry(github=True)
        issues = [dict(kind="issue", title=f"issue {i}", key=str(i)) for i in range(12)]
        created = self.github(*issues, issues[0], dict(issues[0], kind="pr"))["new_jobs"]
        self.assertEqual(len(created), 13)
        self.assertEqual(self.q.dashboard()["counts"], {"queued": 11, "needs_review": 2})
        self.assertEqual(self.q.get(created[10])["status"], "needs_review")
        self.assertEqual(self.q.get(created[-1])["status"], "queued")
        self.time += 3601
        job, = self.github(issues[10], dict(issues[0], key="new"))["new_jobs"]
        self.assertEqual(self.q.get(job)["status"], "queued")
        self.assertEqual(self.q.get(created[10])["status"], "needs_review")

    def test_tick_scopes_lease_recovery_source_and_notification_to_target(self):
        for tid in ("alpha", "beta"):
            self.ops.add(tid, "diagnose", "lost")
            self.q.claim(tid)
        self.time += LEASE
        beta, = self.pump.tick("beta")
        self.assertEqual((beta["target_id"], beta["name"]), ("beta", "service:api"))
        self.assertEqual(self.q.dashboard("alpha")["counts"], {"running": 1})
        self.assertEqual(self.q.dashboard("beta")["counts"], {"unknown": 1})
        self.assertEqual(self.health.call_args.args[0], "https://beta.invalid/health")
        self.assertEqual(self.send.call_args.args[1]["target_id"], "beta")
        self.assertEqual(self.pump.tick("beta"), [])
        self.assertEqual(self.pump.tick("alpha")[0]["name"], "service:web")
        self.assertEqual(self.send.call_args.args[1]["target_id"], "alpha")
        self.assertEqual((self.health.call_count, self.send.call_count), (2, 2))
        self.assertEqual(self.q.dashboard()["notices"], {"sent": 2})

    def test_outbox_persists_backoff_without_crossing_projects_or_changing_keys(self):
        for tid in ("alpha", "beta"):
            self.ops.add(tid, "diagnose", "sensitive title")
            self.q.finish(self.q.claim(tid), {"status": "diagnosed", "summary": "sensitive report"})
        self.send.side_effect = [TimeoutError(), {"ok": False}, {"ok": True}]
        self.assertTrue(self.pump.deliver("beta"))
        for delay in (60, 120):
            self.time += delay - 1
            self.assertFalse(self.pump.deliver("beta"))
            self.time += 1
            self.assertTrue(self.open_ops().pump.deliver("beta"))
        events = [call.args[1] for call in self.send.call_args_list]
        self.assertEqual(events, [events[0]] * 3)
        self.assertEqual(events[0]["target_id"], "beta")
        self.assertNotIn("sensitive", json.dumps(events))
        self.assertEqual(self.q.dashboard("beta")["notices"], {"sent": 1})
        self.assertEqual(self.q.dashboard("alpha")["notices"], {"pending": 1})
        self.send.side_effect = OSError()
        for delay in (0, 60, 120, 240, 480):
            self.time += delay
            self.assertTrue(self.pump.deliver("alpha"))
        self.time += 86400
        self.assertFalse(self.pump.deliver())
        self.assertEqual(self.q.dashboard("alpha")["notices"], {"failed": 1})

    def test_late_delivery_failure_cannot_undo_reclaimed_acknowledgement(self):
        self.ops.add("alpha", "diagnose", "one")
        self.q.finish(self.q.claim(), {"status": "diagnosed"})
        waiting, release = Event(), Event()

        def deliver(settings, event):
            if not waiting.is_set():
                waiting.set()
                release.wait(10)
                return {"ok": False}
            return {"ok": True}

        self.send.side_effect = deliver
        peer = self.open_ops().pump
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.pump.deliver)
            try:
                self.assertTrue(waiting.wait(10))
                self.assertFalse(peer.deliver())
                self.time += 60
                self.assertTrue(peer.deliver())
            finally:
                release.set()
            self.assertTrue(first.result())
        self.assertEqual(self.send.call_args_list[0], self.send.call_args_list[1])
        self.assertEqual(self.q.dashboard()["notices"], {"sent": 1})

    def test_paused_worker_skips_queue_and_discards_inflight_output(self):
        first = self.ops.add("alpha", "diagnose", "work in progress")
        waiting = self.ops.add("alpha", "diagnose", "later")
        other = self.ops.add("beta", "diagnose", "independent")
        peer = self.open_ops()
        cancelled = []

        def run(target, settings, job, *, stop, progress, on_usage):
            progress("diagnosing")
            peer.queue.pause("alpha", True)
            progress("reviewing")
            cancelled.append(stop.is_set())
            return dict(status="diagnosed", summary="discard", evidence={"unsafe": "discard"},
                        usage=[{"input_tokens": 41}])

        self.engine.side_effect = run
        worker = Worker(self.ops)
        result = worker.once("alpha")
        self.assertEqual(cancelled, [True])
        self.assertEqual((result["id"], result["status"]), (first["id"], "cancelled"))
        record = self.q.get(first["id"])
        self.assertEqual(record["evidence"], {})
        self.assertNotIn("discard", record["summary"])
        self.assertEqual(record["usage"][0]["tokens_in"], 41)
        self.assertIsNone(worker.once("alpha"))
        self.engine.assert_called_once()
        self.engine.side_effect = None
        self.assertEqual(worker.once()["id"], other["id"])
        peer.queue.pause("alpha", False)
        self.assertEqual(worker.once()["id"], waiting["id"])
        self.assertIsNone(worker.once())

    def test_pause_then_immediate_resume_cannot_revive_inflight_patch(self):
        self.reload_registry(github=True)
        job, = self.github(ci("broken"))["new_jobs"]
        running = self.q.claim()
        self.q.pause("alpha", True)
        self.q.pause("alpha", False)
        self.assertFalse(self.q.pulse(running, "writing"))
        self.q.finish(running, dict(status="ready", patch="old patch", evidence={"candidate": True}))
        item = self.q.get(job, include_patch=True)
        self.assertEqual((item["status"], item["patch"], item["evidence"]), ("cancelled", "", {}))

    def test_unavailable_before_work_has_bounded_backoff_but_paid_attempt_never_replays(self):
        self.ops.add("alpha", "diagnose", "offline")
        worker = Worker(self.ops)
        self.engine.return_value = {"status": "unavailable"}
        for attempt, delay in enumerate((300, 600, 1200), 1):
            result = worker.once()
            self.assertEqual((result["attempt"], result["status"]), (attempt, "waiting"))
            self.assertEqual(result["available_at"], iso(self.time + delay))
            self.time += delay - 1
            self.assertIsNone(worker.once())
            self.time += 1
        self.assertEqual(worker.once()["status"], "needs_review")
        self.ops.add("alpha", "diagnose", "partial call")
        self.engine.return_value = {"status": "unavailable", "usage": [{"input_tokens": 17}]}
        self.assertEqual(worker.once()["status"], "needs_review")
        self.time += 86400
        self.assertIsNone(worker.once())
        self.assertEqual(self.engine.call_count, 5)

    def test_unexpected_worker_error_persists_unknown_without_a_second_call(self):
        self.ops.add("alpha", "diagnose", "crash")
        self.engine.side_effect = RuntimeError("private provider message")
        result = Worker(self.ops).once()
        self.assertEqual((result["status"], result["code"]), ("unknown", "worker_interrupted"))
        self.time += 86400
        self.assertIsNone(Worker(self.open_ops()).once())
        self.assertNotIn("private provider message", json.dumps(self.q.get(result["id"])))
        self.engine.assert_called_once()

    def test_durable_provider_attempt_and_idempotent_accounting_in_fresh_worker(self):
        first = self.ops.add("alpha", "diagnose", "healthcheck")
        peer = self.open_ops().queue
        self.engine.side_effect = run_job
        snapshots = []

        def reply(settings, stage, prompt, schema, *, usage, stop):
            entry = dict(agent="codex", model=settings["model"], stage=stage)
            usage.append(entry)
            snapshots.append(peer.get(first["id"])["usage"])
            entry.update(input_tokens=21, output_tokens=5, cost_usd=0.005)
            return dict(summary="ok", steps=["inspect"], evidence=[dict(path="@incident", line=1, quote="health")])

        with patch("warden.ops.engineering.invoke", side_effect=reply):
            result = Worker(self.ops).once()
        self.assertEqual(result["status"], "diagnosed")
        self.assertEqual(len(snapshots[0]), 1)
        self.assertIsNone(snapshots[0][0]["cost_usd"])
        self.assertEqual(snapshots[0][0]["model"], "gpt-6.3-astra")
        record, = peer.dashboard()["usage"]
        self.assertEqual((record["calls"], record["input_tokens"], record["output_tokens"], record["known_usd"]),
                         (1, 21, 5, 0.005))

    def test_worker_loss_and_missing_provider_receipt_never_repeat_a_recorded_attempt(self):
        item = dict(agent="codex", model="fixture", stage="diagnosing")
        self.ops.add("alpha", "diagnose", "missing receipt")
        job = self.q.claim()
        self.assertFalse(self.q.record_usage(dict(job, lease="wrong"), [item]))
        self.assertTrue(self.q.record_usage(job, [item]))
        self.assertTrue(self.q.record_usage(job, [item]))
        with self.assertRaises(ValueError):
            self.q.record_usage(job, [dict(item, agent="other")])
        self.assertEqual(self.q.finish(job, {"status": "unavailable"})["status"], "needs_review")
        self.ops.add("alpha", "diagnose", "power loss")
        lost = self.q.claim()
        self.assertTrue(self.q.record_usage(lost, [item]))
        self.time += LEASE + 1
        peer = self.open_ops().queue
        self.assertIsNone(peer.claim())
        self.assertFalse(peer.record_usage(lost, [dict(item, cost_usd=9)]))
        self.assertEqual(peer.get(lost["id"])["status"], "unknown")
        usage, = peer.dashboard()["usage"]
        self.assertEqual((usage["calls"], usage["unknown_cost"], usage["known_usd"]), (2, 2, None))

    def test_repeated_provider_failures_pause_only_that_project_until_resumed(self):
        for index in range(4):
            self.ops.add("alpha", "diagnose", f"offline {index}")
        other = self.ops.add("beta", "diagnose", "other provider")
        self.engine.return_value = {"status": "unavailable", "code": "provider_key_unavailable"}
        for _ in range(3):
            last = Worker(self.open_ops()).once("alpha")
            self.assertEqual(last["status"], "waiting")
        self.assertEqual(self.q.get(last["id"])["timeline"][-1]["status"], "paused")
        self.assertEqual(self.q.dashboard()["paused"], ["alpha"])
        self.assertIn("凭据", self.q.dashboard()["pause_reasons"]["alpha"])
        self.assertNotIn("alpha", self.q.dashboard("beta")["pause_reasons"])
        self.assertEqual(self.q.claim()["id"], other["id"])
        self.time += 7200
        self.assertIsNone(self.q.claim("alpha"))
        self.q.pause("alpha", False)
        self.assertIsNotNone(Worker(self.ops).once("alpha"))
        self.assertEqual(self.q.dashboard()["pause_reasons"], {})

    def test_preflight_retries_and_unrelated_test_failures_do_not_trip_provider_pause(self):
        self.engine.return_value = {"status": "unavailable", "code": "codex_login_unavailable"}
        self.ops.add("alpha", "diagnose", "not signed in")
        for delay in [300, 600, 1200, 0]:
            Worker(self.ops).once()
            self.time += delay
        self.assertFalse(self.q.dashboard()["paused"])
        for i, status in enumerate(("failed", "failed", "diagnosed", "failed", "failed")):
            self.ops.add("alpha", "diagnose", f"outcome {i}")
            self.q.finish(self.q.claim(), dict(status=status, code="process_timeout" if i < 2 else "agent_exit"))
        self.time += 3601
        self.ops.add("alpha", "diagnose", "after window")
        self.q.finish(self.q.claim(), dict(status="failed", code="agent_exit"))
        self.assertFalse(self.q.dashboard()["paused"])

    def test_projects_may_not_share_keys_even_between_two_different_vendors(self):
        alpha = self.settings["projects"]["alpha"]["engineering"]
        beta = self.settings["projects"]["beta"]["engineering"]
        alpha["api_key_env"] = "WARDEN_DEMO_KEY"
        beta.update(reviewer="claude", claude_api_key_env="WARDEN_DEMO_KEY")
        with self.assertRaises(ValueError):
            self.reload_registry()
        beta["claude_api_key_env"] = "WARDEN_OTHER_KEY"
        self.reload_registry()

    def test_next_worker_context_is_bounded_to_human_decisions_and_outcome_facts(self):
        self.ops.remember("beta", "unrelated decision")
        self.ops.remember("alpha", "older than window")
        job = self.ops.add("alpha", "diagnose", "old title", context="private input")
        self.q.finish(self.q.claim(), {"status": "diagnosed", "summary": "private model answer"})
        self.ops.remember("alpha", "leave unchanged", job_id=job["id"], decision="declined")
        for index in range(3):
            self.ops.remember("alpha", f"rule {index}")
        self.time += 8 * 86400
        self.ops.add("alpha", "diagnose", "new", context="new question")
        peer = self.open_ops()
        self.assertEqual(Worker(peer).once()["status"], "diagnosed")
        context = self.engine.call_args.args[2]["context"]
        self.assertTrue(context.startswith("new question"))
        for value in ("private", "unrelated", "older than window", "old title"):
            self.assertNotIn(value, context)
        history = json.loads(context.splitlines()[-1])
        self.assertEqual(history["decisions"], ["rule 2", "rule 1", "rule 0", "leave unchanged"])
        self.assertEqual(history["history"], [dict(age_days=8, kind="diagnose", outcome="archived")])
        self.assertEqual(len(peer.dossier("alpha")["decisions"]), 5)
        self.assertEqual(peer.queue.get(job["id"])["decisions"][0]["decision"], "declined")

    def test_unknown_costs_are_not_silently_zero_or_a_budget_and_usage_rolls_over_utc(self):
        usage = dict(agent="fixture", model="small")
        self.time = datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()
        self.ops.add("alpha", "diagnose", "a")
        self.q.finish(self.q.claim(), dict(status="diagnosed", usage=[
            usage | dict(input_tokens=7, output_tokens=2, cost_usd=5000.5),
            usage | dict(input_tokens=8, output_tokens=-1),
            usage | dict(input_tokens=True, cost_usd=float("nan")),
        ]))
        self.ops.add("beta", "diagnose", "b")
        self.q.finish(self.q.claim(), dict(status="diagnosed", usage=[usage]))
        dashboard = self.q.dashboard()
        self.assertIsNone(dashboard["monthly_limit_usd"])
        alpha, beta = dashboard["usage"]
        self.assertEqual((alpha["calls"], alpha["input_tokens"], alpha["output_tokens"]), (3, 15, 2))
        self.assertEqual((alpha["known_usd"], alpha["unknown_cost"]), (5000.5, 2))
        self.assertEqual((beta["known_usd"], beta["unknown_cost"]), (None, 1))
        self.ops.add("alpha", "diagnose", "still authorized")
        self.assertEqual(Worker(self.ops).once()["status"], "diagnosed")
        self.time += 1
        current = self.q.dashboard()
        self.assertEqual((current["month"], current["usage"]), ("2027-01", []))

    def test_expired_poll_cannot_overwrite_newer_cursor_or_enqueue_stale_events(self):
        self.reload_registry(github=True)
        peer = self.open_ops().pump
        waiting, release = Event(), Event()

        def poll(target, settings, previous, *, now):
            if not waiting.is_set():
                waiting.set()
                release.wait(10)
                return sync(ci("obsolete"))
            result = sync(ci("latest", sha="b" * 40))
            result["head_sha"] = result["state"]["head_sha"] = "b" * 40
            return result

        self.poll.side_effect = poll
        with ThreadPoolExecutor(max_workers=1) as pool:
            original = pool.submit(self.pump.sample, "alpha", "github")
            try:
                self.assertTrue(waiting.wait(10))
                self.assertIsNone(peer.sample("alpha", "github", force=True))
                self.assertTrue(self.q.dashboard()["sources"][0]["busy"])
                self.time += 600
                new = peer.sample("alpha", "github")
            finally:
                release.set()
            self.assertIsNone(original.result())
        job, = self.q.dashboard()["jobs"]
        self.assertEqual([job["id"]], new["new_jobs"])
        self.assertEqual(job["title"], "latest")
        self.assertEqual(self.q.dashboard()["sources"][0]["updated_at"], iso(self.time))
        self.assertEqual(self.poll.call_count, 2)
        self.poll.side_effect = None
        self.github()
        self.assertEqual(self.poll.call_args.args[2]["head_sha"], "b" * 40)

    def sample_web(self, status):
        self.health.return_value = status
        result = self.pump.sample("alpha", "service:web")
        self.time += 60
        return result

    def test_incident_recovery_cancels_derived_repair_and_recurrence_gets_new_diagnosis(self):
        self.reload_registry(github=True)
        self.github()
        for _ in range(2):
            self.assertEqual(self.sample_web(503)["new_jobs"], [])
        # An independent scheduler must resume the streak from SQLite.
        self.pump = self.open_ops().pump
        incident, = self.sample_web(503)["new_jobs"]
        self.assertEqual(self.sample_web(503)["new_jobs"], [])
        result = Worker(self.ops).once()
        self.assertEqual((result["id"], result["status"]), (incident, "diagnosed"))
        self.assertEqual(self.engine.call_args.args[1]["patch_paths"], [])
        repair, = [j for j in self.q.dashboard()["jobs"] if j["origin"] == "repair"]
        self.assertEqual((repair["parent"], repair["base_sha"], repair["status"]), (incident, SHA, "queued"))
        self.assertEqual(self.sample_web(200)["status"], "recovering")
        self.assertEqual(self.q.get(repair["id"])["status"], "queued")
        recovery, = self.sample_web(200)["new_jobs"]
        self.assertEqual(self.q.get(recovery)["status"], "recovered")
        self.assertEqual(self.q.get(repair["id"])["status"], "cancelled")
        self.assertEqual(self.sample_web(200)["new_jobs"], [])
        self.assertIsNone(Worker(self.ops).once())
        for _ in range(2):
            self.assertEqual(self.sample_web(503)["new_jobs"], [])
        recurrence, = self.sample_web(503)["new_jobs"]
        self.assertNotEqual(recurrence, incident)
        self.assertEqual(Worker(self.ops).once()["id"], recurrence)
        self.assertEqual(self.engine.call_count, 2)
        self.assertIsNone(self.q.claim())  # Same pinned revision may be repaired only once.
        self.assertEqual(self.q.dashboard()["counts"], {"diagnosed": 2, "cancelled": 1, "recovered": 1})

    def test_recovery_while_diagnosing_suppresses_follow_up_work(self):
        self.reload_registry(github=True)
        self.github()
        for _ in range(3):
            self.sample_web(503)

        def recover(target, settings, job, *, stop, progress, on_usage):
            self.sample_web(200)
            progress("diagnosing")
            self.sample_web(200)
            return dict(status="diagnosed", summary="obsolete")

        self.engine.side_effect = recover
        self.assertEqual(Worker(self.ops).once()["status"], "cancelled")
        self.assertEqual(self.q.dashboard()["counts"], {"cancelled": 1, "recovered": 1})
        self.assertIsNone(self.q.claim())
