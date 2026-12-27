"""Fake provider envelopes and bounded local Python children. No login or network."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from warden.ops import agent_cli
from warden.ops.isolation import RunnerError, clean_env, run_bounded, run_unittest


def stream(*extra, message='{"summary":"verified"}'):
    events = [
        {"type": "thread.started", "thread_id": "synthetic"},
        {"type": "item.completed", "item": {
            "type": "error", "severity": "warning",
            "message": "Code Mode is unavailable because code-mode host is disabled.",
        }},
        {"type": "turn.started"},
        *extra,
        {"type": "item.completed", "item": {"type": "agent_message", "text": message}},
        {"type": "turn.completed", "usage": {"input_tokens": 43, "output_tokens": 11}},
    ]
    return b"".join(json.dumps(e).encode() + b"\n" for e in events)


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.parent = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {
            "WARDEN_EXAMPLE_KEY": "sample-only-001", "WARDEN_CLAUDE_KEY": "sample-only-002",
            "CODEX_HOME": self.parent, "OPENAI_API_KEY": "never-inherit",
            "CODEX_API_KEY": "never-inherit", "ANTHROPIC_API_KEY": "never-inherit",
            "WARDEN_USE_SYSTEM_PROXY": "", "HTTPS_PROXY": "https://127.0.0.1:8080",
            "GITHUB_TOKEN": "never-inherit", "PYTHONPATH": "never-inherit",
            "AWS_ACCESS_KEY_ID": "never-inherit", "NODE_OPTIONS": "never-inherit",
        }))
        self.settings = {
            "visibility": "public", "writer": "codex", "reviewer": "codex",
            "api_key_env": "WARDEN_EXAMPLE_KEY", "claude_api_key_env": "WARDEN_CLAUDE_KEY",
            "model": "gpt-6.3-astra", "review_model": "gpt-6.3-astra",
            "effort": "high", "agent_timeout_seconds": 15,
        }
        self.command = self.enterContext(patch.object(agent_cli, "_executable", return_value=["test-executable"]))
        self.child = self.enterContext(patch.object(agent_cli, "run_bounded", return_value=(0, stream())))
        self.usage = []

    def invoke(self, stage="writing"):
        return agent_cli.invoke(self.settings, stage, "sensitive task input", {}, usage=self.usage)

    def test_codex_public_separate_roles_and_no_inherited_auth(self):
        self.assertEqual(self.invoke()["summary"], "verified")
        self.invoke("reviewing")
        self.assertEqual(self.usage[0]["input_tokens"], 43)
        self.assertEqual(self.usage[1]["stage"], "reviewing")
        self.assertIsNone(self.usage[1]["cost_usd"])
        first, second = self.child.call_args_list
        self.assertNotEqual(first.kwargs["cwd"], second.kwargs["cwd"])
        for call in (first, second):
            args, env = call.args[0], call.kwargs["env"]
            self.assertEqual(call.kwargs["data"], b"sensitive task input")
            self.assertNotIn(b"sensitive task input", str(args).encode())
            self.assertNotIn("sample-only", str(args))
            self.assertNotIn("never-inherit", str(env))
            self.assertNotIn("HTTPS_PROXY", env)
            self.assertNotIn("WARDEN_EXAMPLE_KEY", env)
            self.assertEqual(env["CODEX_API_KEY"], "sample-only-001")
            self.assertNotEqual(env["CODEX_HOME"], self.parent)
            self.assertFalse(Path(env["CODEX_HOME"]).exists())
            self.assertEqual(args[-1], "-")
            for flag in ("--ephemeral", "--ignore-user-config", "--ignore-rules", "never",
                         "--no-daemon", "read-only", "--json", 'forced_login_method="api"'):
                self.assertIn(flag, args)
            for feature in ("shell_tool", "hooks", "plugins", "apps", "multi_agent", "unified_exec"):
                self.assertEqual(args[args.index(feature) - 1], "--disable")

    def test_private_login_does_not_inherit_a_key(self):
        self.settings.update(visibility="private", api_key_env="")
        self.invoke()
        call = self.child.call_args
        env = call.kwargs["env"]
        self.assertEqual(env["CODEX_HOME"], self.parent)
        self.assertNotIn("never-inherit", str(env))
        self.assertNotIn("CODEX_API_KEY", env)
        self.assertIn('forced_login_method="chatgpt"', call.args[0])

    def test_missing_public_key_never_falls_back_to_login(self):
        self.settings.update(api_key_env="")
        with self.assertRaisesRegex(RunnerError, "provider_key_unavailable"):
            self.invoke()
        self.child.assert_not_called()
        self.assertFalse(self.usage)

    def test_claude_is_bare_with_no_tools_or_other_provider_credentials(self):
        self.settings.update(reviewer="claude", review_model="")
        self.child.return_value = (0, json.dumps({
            "type": "result", "is_error": False, "subtype": "success", "num_turns": 1,
            "usage": {"input_tokens": 5, "output_tokens": 2}, "total_cost_usd": 0.01,
            "result": '{"summary":"ok"}',
        }).encode())
        self.assertEqual(self.invoke("reviewing")["summary"], "ok")
        args, env = self.child.call_args.args[0], self.child.call_args.kwargs["env"]
        for flag in ("--bare", "--disable-slash-commands", "--strict-mcp-config", "--no-session-persistence"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--tools") + 1], "")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "sample-only-002")
        self.assertNotIn("CODEX_HOME", env)
        self.assertNotIn("sample-only-001", str(env))
        self.assertNotIn("never-inherit", str(env))
        self.assertEqual(self.usage[-1]["cost_usd"], 0.01)

    def test_unrecognized_events_credential_echo_and_invalid_json_fail_closed(self):
        for stdout in (
            stream({"type": "item.completed", "item": {"type": "command_execution"}}),
            stream({"type": "item.completed", "item": {"type": "error", "severity": "warning"}}),
            stream({"type": "item.completed", "item": {"type": "agent_message", "text": "{}"}}),
            stream(message='{"key":"sample-only-001"}'),
            stream(message='{"summary":"a","summary":"b"}'),
            stream(message='{"summary":NaN}'), stream()[:-5], b"not json",
            stream().replace(b"Code Mode is unavailable", b"Unexpected warning"),
        ):
            self.child.return_value = (0, stdout)
            with self.subTest(stdout=stdout[:8]), self.assertRaises(RunnerError) as caught:
                self.invoke()
            self.assertNotIn("sample-only", str(caught.exception))
        self.assertNotIn("sample-only", str(self.usage))

    def test_proxy_requires_explicit_process_opt_in_and_numeric_loopback(self):
        with patch.dict(os.environ, {"WARDEN_USE_SYSTEM_PROXY": "1", "HTTP_PROXY": "http://localhost:8000"}):
            self.invoke()
            call = self.child.call_args
            self.assertEqual(call.kwargs["env"]["HTTP_PROXY"], "http://127.0.0.1:8000")
            self.assertIn("respect_system_proxy", call.args[0])
            for bad in ("http://user:p@127.0.0.1:88", "http://example.org:443", "file://localhost:1234",
                        "https://localhost:8080/auth", "http://localhost:invalid"):
                with self.subTest(bad=bad), patch.dict(os.environ, {"HTTP_PROXY": bad}):
                    with self.assertRaisesRegex(RunnerError, "invalid_cli_proxy"):
                        self.invoke()
            self.assertEqual(self.child.call_count, 1)

    def test_doctor_does_not_execute_any_agent(self):
        self.assertEqual(set(agent_cli.doctor()), {"codex", "claude", "antigravity"})
        self.child.assert_not_called()


class ChildBoundsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def child(self, code, **options):
        return run_bounded([sys.executable, "-I", "-B", "-c", code], cwd=self.root,
                           env=clean_env(self.root), **options)

    def test_no_inherited_stdin_or_credentials(self):
        with patch.dict(os.environ, {"GITHUB_TOKEN": "no", "HTTP_PROXY": "no", "CODEX_API_KEY": "no"}):
            code, out = self.child(
                "import sys, os; assert all(k not in os.environ for k in "
                "('GITHUB_TOKEN','HTTP_PROXY','CODEX_API_KEY')); sys.stdout.buffer.write(sys.stdin.buffer.read())",
                data=b"one turn",
            )
            self.assertEqual((code, out), (0, b"one turn"))

    def test_cancellation_timeout_and_both_pipe_limits(self):
        event = threading.Event()
        timer = threading.Timer(0.15, event.set)
        timer.start()
        self.addCleanup(timer.cancel)
        with self.assertRaisesRegex(RunnerError, "cancelled"):
            self.child("import time;time.sleep(10)", stop=event)
        with self.assertRaisesRegex(RunnerError, "process_timeout"):
            self.child("import time;time.sleep(10)", timeout=0.15)
        for stream in ("stdout", "stderr"):
            with self.assertRaisesRegex(RunnerError, "output_limit"):
                self.child(f"import sys;sys.{stream}.buffer.write(b'X' * 300000)", limit=128)

    def test_missing_os_sandbox_does_not_start_python(self):
        with patch("warden.ops.linux_sandbox.sys.platform", "win32"), \
                patch("warden.ops.linux_sandbox.run_bounded") as child:
            with self.assertRaisesRegex(RunnerError, "sandbox_unavailable"):
                run_unittest(self.root, timeout=1, stop=None)
            child.assert_not_called()

    def test_stderr_is_discarded_except_for_explicit_probes(self):
        command = "import sys;sys.stderr.write('probe')"
        self.assertEqual(self.child(command), (0, b""))
        self.assertEqual(self.child(command, merge_stderr=True), (0, b"probe"))
        with self.assertRaisesRegex(RunnerError, "unexpected_process_warning"):
            self.child(command, reject_stderr=True)
        with self.assertRaises(ValueError):
            self.child(command, reject_stderr=True, merge_stderr=True)


if __name__ == "__main__":
    unittest.main()
