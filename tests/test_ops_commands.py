"""Exercise the CLI against persistent temporary state. Provider and service calls are fixtures."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from warden import cli
from warden.control_plane import WardenControlPlane
from warden.ops.isolation import RunnerError


class OperationsCLI(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.registry = self.root / "registry.json"
        self.raw = {
            "schema_version": 1,
            "targets": [{"id": "alpha"}, {"id": "beta"}, {"id": "legacy", "local_path": "none"}],
            "control_plane": {"state_dir": "state", "operations": {"enabled": True, "projects": {
                "alpha": {"mode": "diagnose", "brief": "alpha-only", "engineering": {},
                          "services": [{"id": "app", "runtime": "systemd", "actions": ["restart"]}]},
                "beta": {"mode": "diagnose", "engineering": {}},
            }}},
        }
        self.save()
        self.token = "fictional-operator-" * 3
        self.env = {}
        self.enterContext(patch("warden.ops.commands.os", SimpleNamespace(environ=self.env)))
        self.enterContext(patch("warden.ops.commands.sys.stdin", StringIO()))
        self.enterContext(patch("warden.ops.agent_cli._executable", return_value=None))
        self.invoke = self.enterContext(patch("warden.ops.engineering.invoke", side_effect=AssertionError))
        self.helper = self.enterContext(patch("warden.ops.services._call", side_effect=AssertionError))
        self.add = ("jobs", "add", "--target", "alpha", "--kind", "diagnose", "--title", "核对告警")
        self.worker = ("worker", "--once", "--target", "alpha", "--json")

    def save(self):
        self.registry.write_text(json.dumps(self.raw), encoding="utf-8")

    def run_cli(self, *args, code=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            actual = cli.main(["--config", str(self.registry), *map(str, args)])
        stdout, stderr = out.getvalue(), err.getvalue()
        self.assertNotIn(self.token, stdout + stderr)
        self.assertNotIn("Traceback", stdout + stderr)
        self.assertEqual(actual, code, (args, stdout, stderr))
        if code == 2 and "--json" not in args and not stdout:
            self.assertTrue(stderr.strip())
            return None
        self.assertEqual(stderr, "")
        result = json.loads(stdout)
        if code == 2 and "--json" in args:
            self.assertEqual(result["exit_code"], 2)
            self.assertTrue(result["error"])
        return result

    def init_owner(self):
        with patch("warden.ops.approvals.secrets.token_urlsafe", return_value=self.token):
            result = self.run_cli("ops", "init-owner")
        self.assertTrue(result["created"])
        path = self.root / "state" / "operator.key"
        self.assertEqual(Path(result["key_file"]), path)
        self.assertTrue(path.is_file())
        return path

    def test_status_commands_are_passive_and_owner_initialization_is_exclusive(self):
        before = self.run_cli("doctor", "--json")
        self.assertTrue(before["enabled"])
        self.assertFalse(before["operator"])
        self.assertFalse(before["authentication_checked"])
        self.assertEqual(before["production_approval"], "operator-cli-only")
        self.assertFalse(any(a["available"] for a in before["agents"].values()))
        path = self.init_owner()
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.run_cli("ops", "init-owner", code=2)
        self.assertTrue(self.run_cli("doctor")["operator"])
        self.assertEqual(self.run_cli("jobs")["jobs"], [])
        self.assertEqual(self.run_cli("jobs", "list", "--json")["sources"], [])
        self.helper.assert_not_called()
        self.invoke.assert_not_called()

    def test_new_commands_opt_in_and_legacy_registry_remains_usable(self):
        del self.raw["control_plane"]["operations"]
        self.save()
        self.assertFalse(self.run_cli("doctor")["enabled"])
        self.assertEqual(self.run_cli("jobs")["projects"], [])
        self.run_cli(*self.worker, code=2)
        self.run_cli(*self.add, code=2)
        self.assertEqual(len(self.run_cli("status", "--json")["targets"]), 3)
        self.assertEqual(self.run_cli("fleet", "--json")["counts"]["unscanned"], 3)
        self.helper.assert_not_called()
        self.invoke.assert_not_called()

    def test_invalid_parameters_have_nonzero_exit_and_no_queue_effect(self):
        for args in (("jobs", "list", "--limit", "101", "--json"),
                     ("jobs", "list", "--before", "0", "--json"),
                     ("jobs", "list", "--target", "legacy", "--json"),
                     ("jobs", "pause", "--target", "legacy"), ("ops", "tick", "--target", "missing"),
                     ("jobs", "approve", "missing"), ("jobs", "show", "missing"),
                     (*self.add, "--path", "never.py"), (*self.add, "--priority", "0"),
                     (*self.add, "--parent", "bad"), ("jobs", "add", "--kind", "action"),
                     ("worker", "--once", "--target", "missing", "--json")):
            with self.subTest(args=args):
                self.run_cli(*args, code=2)
        self.assertEqual(self.run_cli("jobs")["jobs"], [])
        self.helper.assert_not_called()
        self.invoke.assert_not_called()

    def test_note_pause_resume_worker_and_resolve_persist_across_invocations(self):
        self.run_cli("ops", "note", "--target", "beta", "--note", "beta-only")
        self.run_cli("ops", "note", "--target", "alpha", "--note", "alpha-note")
        job = self.run_cli(*self.add, "--priority", 91, "--context", "inspect")
        self.assertEqual(job["priority"], 91)
        self.assertTrue(self.run_cli("jobs", "pause", "--target", "alpha")["paused"])
        self.assertIsNone(self.run_cli(*self.worker)["job"])
        self.invoke.assert_not_called()
        self.assertFalse(self.run_cli("jobs", "resume", "--target", "alpha")["paused"])

        def diagnose(settings, stage, prompt, schema, *, usage, stop):
            usage.append({"stage": stage, "agent": "fixture", "model": "test", "input_tokens": 12})
            return {"summary": "检查最近一次健康记录。", "steps": ["查阅状态"],
                    "evidence": [{"path": "@incident", "line": 1, "quote": "核对告警"}]}

        self.invoke.side_effect = diagnose
        old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
        result = self.run_cli(*self.worker)["job"]
        self.assertEqual((result["id"], result["status"]), (job["id"], "diagnosed"))
        self.assertEqual({s: signal.getsignal(s) for s in old}, old)
        self.invoke.assert_called_once()
        prompt = self.invoke.call_args.args[2]
        self.assertIn("alpha-note", prompt)
        self.assertIn("alpha-only", prompt)
        self.assertNotIn("beta-only", prompt)
        self.run_cli("jobs", "resolve", job["id"], "--decision", "accepted", "--note", "已核对")
        receipt = self.run_cli("jobs", "show", job["id"])
        self.assertEqual(receipt["status"], "archived")
        self.assertEqual(receipt["usage"][0]["tokens_in"], 12)
        self.assertEqual(receipt["decisions"][0]["decision"], "accepted")
        self.assertEqual(self.run_cli("ops", "dossier", "--target", "alpha")["decisions"][0]["note"], "已核对")
        self.assertIsNone(self.run_cli(*self.worker)["job"])

    def test_worker_distinguishes_no_start_from_a_lost_receipt(self):
        job = self.run_cli(*self.add)
        self.invoke.side_effect = RunnerError("agent_unavailable", "unavailable")
        self.assertEqual(self.run_cli(*self.worker, code=1)["job"]["status"], "waiting")
        self.assertIsNone(self.run_cli(*self.worker)["job"])
        again = self.run_cli("jobs", "retry", job["id"])
        self.assertEqual(again["parent"], job["id"])
        self.assertEqual(self.run_cli("jobs", "show", job["id"])["status"], "cancelled")
        self.invoke.side_effect = RuntimeError("internal-exception-details")
        lost = self.run_cli(*self.worker, code=1)["job"]
        self.assertEqual(lost["status"], "unknown")
        self.assertNotIn("internal-exception-details", str(self.run_cli("jobs", "show", again["id"])))
        self.run_cli("jobs", "retry", again["id"], code=2)
        self.assertIsNone(self.run_cli(*self.worker)["job"])
        self.assertEqual(self.invoke.call_count, 2)

    def test_issue_and_pr_retries_remain_fileless_even_with_a_registered_source(self):
        self.raw["targets"][0]["local_path"] = "example"
        (self.root / "example").mkdir()
        self.raw["control_plane"]["operations"]["projects"]["alpha"].update(
            triggers=["issue", "pr"], engineering={"context_paths": ["locales/en.json"]})
        self.save()
        ops = WardenControlPlane.from_config_path(self.registry).ops
        with patch("warden.ops.sources.pinned_source") as source, patch("warden.ops.sources.code_head") as head:
            for kind in ("issue", "pr"):
                with ops.queue.transaction() as (db, now):
                    job, = ops.register_event(db, now, "alpha", {
                        "kind": kind, "key": kind, "title": "核对告警", "base_sha": "c" * 40,
                    })
                self.invoke.side_effect = [RunnerError("agent_exit"), {
                    "summary": "查看告警。", "steps": ["检查状态"],
                    "evidence": [{"path": "@incident", "line": 1, "quote": "核对告警"}],
                }]
                self.assertEqual(self.run_cli(*self.worker, code=1)["job"]["status"], "failed")
                retry = self.run_cli("jobs", "retry", job["id"])
                self.assertEqual((retry["base_sha"], retry["paths"]), ("", []))
                self.assertEqual(self.run_cli(*self.worker)["job"]["status"], "diagnosed")
            source.assert_not_called()
            head.assert_not_called()
        self.assertEqual(self.invoke.call_count, 4)
        for invocation in self.invoke.call_args_list:
            self.assertEqual(invocation.args[0]["context_paths"], [])
            self.assertNotIn("locales/en.json", invocation.args[2])

    def test_reregistered_project_does_not_inherit_previous_jobs_or_notes(self):
        job = self.run_cli(*self.add)
        self.run_cli("ops", "note", "--target", "alpha", "--note", "previous-project")
        self.run_cli("jobs", "pause", "--target", "alpha")
        self.raw["targets"][0]["default_branch"] = "new-main"
        self.save()
        self.assertEqual(self.run_cli("jobs", "list", "--target", "alpha")["counts"], {})
        self.assertEqual(self.run_cli("jobs")["paused"], [])
        self.assertEqual(self.run_cli("ops", "dossier", "--target", "alpha")["decisions"], [])
        self.run_cli("jobs", "show", job["id"], code=2)
        self.run_cli("jobs", "cancel", job["id"], code=2)
        self.assertNotEqual(self.run_cli(*self.add)["id"], job["id"])

    def test_module_entrypoints_share_state_and_leave_legacy_commands_available(self):
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
        env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1]), PYTHONNOUSERSITE="1",
                   PATH=str(self.root), TEMP=str(self.root), TMP=str(self.root))

        def module(*args):
            result = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", "-m", "warden", "--config", self.registry, *args],
                env=env, cwd=self.root, encoding="utf-8", capture_output=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        job = module(*self.add)
        self.assertEqual(module("jobs", "show", job["id"])["status"], "queued")
        self.assertEqual(module("jobs", "cancel", job["id"])["status"], "cancelled")
        self.assertEqual(module("fleet", "--json")["source"], "local_cache")
        self.assertEqual(self.run_cli("jobs")["counts"], {"cancelled": 1})

    def test_serve_watch_and_ops_switches_start_separate_schedulers(self):
        for flags in ([], ["--watch"], ["--ops"], ["--ops", "--watch"]):
            with self.subTest(flags=flags), patch("warden.cli.create_server") as factory, \
                    patch("warden.watch.ForegroundWatch.start") as watch, \
                    patch("warden.ops.sources.SourcePump.start") as pump, redirect_stdout(StringIO()):
                server = factory.return_value
                server.server_address = ("127.0.0.1", 12345)
                server.serve_forever.side_effect = KeyboardInterrupt
                self.assertEqual(cli.main(["--config", str(self.registry), "serve", *flags]), 0)
                self.assertEqual(watch.called, "--watch" in flags)
                self.assertEqual(pump.called, "--ops" in flags)
                server.server_close.assert_called_once()
        self.invoke.assert_not_called()
        self.helper.assert_not_called()

    def test_tick_restricts_to_one_project_and_distinguishes_no_work_from_missing_evidence(self):
        self.helper.side_effect = OSError("do-not-print")
        self.assertEqual(self.run_cli("ops", "tick", "--target", "beta", "--force")["observations"], [])
        self.helper.assert_not_called()
        result = self.run_cli("ops", "tick", "--target", "alpha", code=2)
        self.assertEqual(result["observations"][0]["status"], "unknown")
        self.assertNotIn("do-not-print", str(result))
        self.assertEqual(self.run_cli("ops", "tick")["observations"], [])
        self.helper.assert_called_once()
        self.invoke.assert_not_called()

    def propose(self):
        self.init_owner()
        self.down = {"running": False, "runtime_status": "failed", "runtime_fingerprint": "a" * 64}
        self.proposal = {"fingerprint": "b" * 64, "preset": "c" * 64, "runtime_fingerprint": "a" * 64}
        self.helper.side_effect = [self.down] * 3 + [self.proposal]
        for status in ("suspect", "suspect", "incident"):
            row, = self.run_cli("ops", "tick", "--target", "alpha", "--force")["observations"]
            self.assertEqual(row["status"], status)
        self.propose_args = ("jobs", "propose", "--target", "alpha", "--service", "app", "--action", "restart")
        ticket = self.run_cli(*self.propose_args)
        self.assertEqual(ticket["status"], "pending_approval")
        self.helper.reset_mock()
        return ("jobs", "approve", ticket["id"], "--confirm", ticket["evidence"]["fingerprint"])

    def test_local_approval_checks_operator_and_fingerprint_rechecks_service_and_cannot_replay(self):
        approve = self.propose()
        self.run_cli(*approve, code=2)
        self.env["WARDEN_OPERATOR_TOKEN"] = "w" * 48
        self.run_cli(*approve, code=2)
        self.env["WARDEN_OPERATOR_TOKEN"] = self.token
        self.run_cli(*approve[:-1], "f" * 64, code=2)
        self.helper.assert_not_called()
        self.helper.side_effect = [self.down, {"result": "completed"}, self.down]
        result = self.run_cli(*approve)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual([step["status"] for step in result["timeline"]],
                         ["pending_approval", "approved", "succeeded"])
        self.run_cli(*approve, code=2)
        self.run_cli("jobs", "retry", result["id"], code=2)
        self.assertEqual([c.args[1:] for c in self.helper.call_args_list], [(), ("restart", "b" * 64), ()])

    def test_expired_and_rejected_approvals_cannot_be_used(self):
        approve = self.propose()
        self.env["WARDEN_OPERATOR_TOKEN"] = self.token
        cp = WardenControlPlane.from_config_path(self.registry)
        deadline = datetime.fromisoformat(cp.ops.queue.get(approve[2])["expires_at"]).timestamp()
        cp.ops.queue.now = lambda: deadline + 1
        with patch.object(WardenControlPlane, "from_config_path", return_value=cp):
            self.run_cli(*approve, code=2)
            self.helper.assert_not_called()
            self.helper.side_effect = [self.down, self.proposal]
            self.run_cli("ops", "tick", "--target", "alpha", "--force")
            self.assertEqual(self.run_cli("jobs", "show", approve[2])["status"], "expired")
            replacement = self.run_cli(*self.propose_args)
            self.assertNotEqual(replacement["evidence"]["fingerprint"], approve[-1])
            self.assertEqual(self.run_cli("jobs", "reject", replacement["id"])["status"], "rejected")
            self.run_cli("jobs", "approve", replacement["id"], "--confirm",
                         replacement["evidence"]["fingerprint"], code=2)
        self.assertEqual([len(c.args) for c in self.helper.call_args_list], [1, 2])

    def test_change_before_confirmation_invalidates_original_action(self):
        approve = self.propose()
        self.env["WARDEN_OPERATOR_TOKEN"] = self.token
        self.helper.side_effect = [self.down | {"runtime_fingerprint": "d" * 64}]
        self.run_cli(*approve, code=2)
        self.assertEqual(self.run_cli("jobs", "show", approve[2])["status"], "stale")
        self.helper.assert_called_once()
        self.assertEqual(len(self.helper.call_args.args), 1)

    def test_interrupted_action_retains_uncertain_receipt_and_blocks_replay(self):
        approve = self.propose()
        self.env["WARDEN_OPERATOR_TOKEN"] = self.token
        self.helper.side_effect = [self.down, TimeoutError("do-not-print"), self.down, self.proposal]
        result = self.run_cli(*approve, code=1)
        self.assertEqual(result["status"], "unknown")
        self.assertNotIn("do-not-print", str(result))
        self.run_cli(*approve, code=2)
        self.run_cli("jobs", "retry", result["id"], code=2)
        self.run_cli(*self.propose_args, code=2)
        self.assertEqual(sum(len(c.args) == 3 for c in self.helper.call_args_list), 1)

    @unittest.skipUnless(shutil.which("git"), "An offline Git repository is needed for patch verification")
    def test_from_plan_to_verified_export_with_real_git_and_synthetic_provider(self):
        repo = self.root / "sample"
        (repo / "locales").mkdir(parents=True)
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1",
                   GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0")

        def git(*args):
            subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false",
                            "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", *args],
                           env=env, cwd=repo, capture_output=True, check=True, timeout=10)

        git("init", "--template=", "-b", "main")
        source, target = "locales/en.json", "locales/zh.json"
        before, after = '{"hello":"你好"}', '{"hello":"你好","bye":"再见"}'
        (repo / source).write_bytes(b'{"hello":"Hello","bye":"Goodbye"}\n')
        (repo / target).write_bytes((before + "\n").encode())
        git("add", "locales")
        git("commit", "-m", "fixture")
        self.raw["targets"][1].update(local_path="sample", policy={"layer_a": ["locales/*.json"]})
        self.raw["control_plane"]["operations"]["projects"]["beta"] = {
            "mode": "patch", "daily": False, "engineering": {
                "patch_paths": [target], "context_paths": [source], "test_argv": ["warden-json-parity", source],
            },
        }
        self.save()
        plan = self.run_cli("jobs", "add", "--target", "beta", "--kind", "plan", "--title", "补齐译文")
        submit = ("jobs", "add", "--target", "beta", "--kind", "patch", "--title", "修正中文翻译",
                  "--parent", plan["id"])
        worker = ("worker", "--once", "--target", "beta")
        self.run_cli(*submit, "--accept", "对齐", code=2)
        report = {"summary": "补齐 bye。", "evidence": [{"path": target, "line": 1, "quote": '"hello"'}]}
        self.invoke.side_effect = [
            {"summary": "核对翻译", "steps": ["比对键名"], "evidence": [{"path": source, "line": 1, "quote": "bye"}]},
            report | {"edits": [{"path": target, "before": before, "after": after}]},
            report | {"decision": "approve"},
        ]
        self.assertEqual(self.run_cli(*worker)["job"]["status"], "diagnosed")
        self.run_cli(*self.add, "--parent", plan["id"], code=2)
        self.run_cli(*submit, "--path", target, code=2)
        self.run_cli(*submit, "--accept", "对齐", "--path", source, code=2)
        job = self.run_cli(*submit, "--accept", "对齐", "--path", target)
        export = ("jobs", "export", job["id"], "--out")
        output = self.root / "review.patch"
        self.run_cli(*export, output, code=2)
        self.assertFalse(output.exists())
        dirty = b'{"untracked_edits":"preserve"}\n'
        (repo / target).write_bytes(dirty)
        index = (repo / ".git" / "index").read_bytes()
        self.assertEqual(self.run_cli(*worker)["job"]["status"], "ready")
        self.assertEqual([c.args[1] for c in self.invoke.call_args_list], ["diagnosing", "writing", "reviewing"])
        self.assertNotIn("untracked_edits", str(self.invoke.call_args_list))
        self.assertIn("1. 比对键名", self.invoke.call_args_list[1].args[2])
        receipt = self.run_cli("jobs", "show", job["id"])
        self.assertEqual(receipt["evidence"]["baseline"]["failures"], 1)
        self.assertEqual(receipt["evidence"]["candidate"]["failures"], 0)
        self.assertEqual(receipt["evidence"]["review"]["decision"], "approve")
        for denied in (repo / "write.patch", self.root / "write.py"):
            self.run_cli(*export, denied, code=2)
            self.assertFalse(denied.exists())
        result = self.run_cli(*export, output)
        self.run_cli(*export, output, code=2)
        self.assertEqual(result["sha256"], sha256(output.read_bytes()).hexdigest())
        self.assertIn("+" + after, output.read_text(encoding="utf-8"))
        self.assertEqual((repo / target).read_bytes(), dirty)
        self.assertEqual((repo / ".git" / "index").read_bytes(), index)
        self.run_cli("jobs", "resolve", job["id"], "--decision", "accepted", "--note", "approved")
        archived = self.root / "archived.patch"
        self.run_cli(*export, archived)
        self.assertEqual(archived.read_bytes(), output.read_bytes())
        git("commit", "--allow-empty", "-m", "new baseline")
        self.run_cli(*submit, "--accept", "新的验收标准", "--path", target, code=2)
        self.run_cli(*export, self.root / "stale.diff", code=2)
        self.assertFalse((self.root / "stale.diff").exists())


if __name__ == "__main__":
    unittest.main()
