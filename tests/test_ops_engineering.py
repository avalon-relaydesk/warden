"""Temporary, synthetic repositories only. No agents or credentials are needed."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from warden.config import load_warden_config
from warden.ops import engineering
from warden.ops.isolation import Checks, RunnerError


REFERENCE = "locales/en.json"
TARGET = "locales/zh.json"
RED = '{"hello":"你好 {name}"}'
GREEN = '{"hello":"你好 {name}","bye":"再见"}'


def answer(*, after=GREEN, decision=None):
    result = {
        "summary": "补齐缺少的 bye 译文。",
        "evidence": [{"path": TARGET, "line": 1, "quote": '"hello"'}],
    }
    if decision:
        result["decision"] = decision
    else:
        result["edits"] = [{"path": TARGET, "before": RED, "after": after}]
    return result


class EngineeringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.template = root / "repo"
        (cls.template / "locales").mkdir(parents=True)
        config = root / "control.json"
        config.write_text(json.dumps({
            "schema_version": 1,
            "targets": [{"id": "sample", "local_path": "repo",
                         "policy": {"layer_a": ["locales/*.json", "src/**", "tests/**", "docs/*.md",
                                                "server/requirements.txt", "client/package.json"],
                                    "layer_c_core": ["src/core.py"]}}],
        }))
        cls.original_target = load_warden_config(config).get_target("sample")
        cls._git(cls.template, "init", "--quiet", "--template=")
        (cls.template / REFERENCE).write_bytes(b'{"hello":"Hello {name}","bye":"Goodbye"}\n')
        (cls.template / TARGET).write_bytes((RED + "\n").encode())
        (cls.template / "ignored.md").write_text("NEVER_SEND_THIS", encoding="utf-8")
        (cls.template / "src").mkdir()
        (cls.template / "src/add.py").write_bytes(b"def add(a, b):\n    return a - b\n")
        (cls.template / "tests").mkdir()
        (cls.template / "tests/test_add.py").write_bytes(
            b"import unittest\nfrom src.add import add\n"
            b"class Sum(unittest.TestCase):\n    def test_add(self):\n"
            b"        self.assertEqual(add(5, 3), 8)\n"
        )
        (cls.template / "docs/archive").mkdir(parents=True)
        (cls.template / "docs/archive/guide.md").write_bytes(b"Guide\n")
        (cls.template / "docs/intro.md").write_bytes(b"See [the guide](old/guide.md).\n")
        (cls.template / "server").mkdir()
        (cls.template / "server/requirements.txt").write_bytes(b"widget==1.2.3\nother==1.0.4\n")
        (cls.template / "client").mkdir()
        (cls.template / "client/package.json").write_bytes(
            b'{"scripts":{"preinstall":"never run"},"dependencies":{"widget":"1.2.3"}}\n'
        )
        cls._git(cls.template, "add", "--all")
        cls._git(cls.template, "commit", "-qm", "synthetic test data")
        cls.head = cls._git(cls.template, "rev-parse", "HEAD")

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = shutil.copytree(self.template, root / "repo")
        self.target = replace(self.original_target, local_path=self.repo)
        self.raw = {
            "patch_paths": [TARGET], "context_paths": [REFERENCE],
            "test_argv": ["warden-json-parity", REFERENCE], "visibility": "private",
        }
        self.settings = engineering.validate_engineering(self.raw, self.target)
        self.job = {
            "id": "job-001", "kind": "patch", "title": "Missing Chinese translation",
            "context": "The bye key is absent.", "base_sha": self.head,
            "paths": [TARGET], "accept": "All translation keys and placeholders must match.",
        }
        self.agent = self.enterContext(patch("warden.ops.engineering.invoke"))
        self.agent.side_effect = [answer(), answer(decision="approve")]

    @staticmethod
    def _git(cwd, *args):
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="",
                   GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.org",
                   GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.org")
        return subprocess.check_output([
            "git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false", *args,
        ], cwd=cwd, env=env, timeout=10).decode().strip()

    def git(self, *args):
        return self._git(self.repo, *args)

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-qm", "synthetic test data")

    def run_job(self, **kwargs):
        return engineering.run_job(self.target, self.settings, self.job, **kwargs)

    def test_real_json_red_green_and_gate_with_unmodified_dirty_source(self):
        dirty = b'{"uncommitted":"NEVER_SEND_THIS_EITHER"}\n'
        (self.repo / TARGET).write_bytes(dirty)
        index = (self.repo / ".git/index").read_bytes()
        stages = []
        result = self.run_job(progress=stages.append)
        self.assertEqual(result["status"], "ready", result)
        self.assertIn("diff --git a/" + TARGET + " b/" + TARGET, result["patch"])
        self.assertIn("+" + GREEN, result["patch"])
        self.assertEqual(stages, ["preparing", "testing", "writing", "testing", "reviewing"])
        self.assertEqual((self.repo / TARGET).read_bytes(), dirty)
        self.assertEqual((self.repo / ".git/index").read_bytes(), index)
        self.assertEqual(self.agent.call_count, 2)
        self.assertNotIn("NEVER_SEND_THIS", repr(self.agent.call_args_list))
        self.assertIn("approve", str(result["evidence"]))

    def test_noop_unsafe_and_out_of_scope_never_return_patches(self):
        bad_path = answer()
        bad_path["edits"][0]["path"] = REFERENCE
        wrong_evidence = answer()
        wrong_evidence["evidence"][0]["line"] = 2
        for reply in (bad_path, wrong_evidence, answer(after=RED),
                      answer(after='{"hello":"x","bye":"<script>alert(1)</script>"}'),
                      answer(after='{"hello":"x","bye":"ghp_' + "9" * 38 + '"}')):
            with self.subTest(reply=reply):
                self.agent.side_effect = [reply]
                out = self.run_job()
                self.assertNotEqual(out["status"], "ready")
                self.assertFalse(out["patch"])
                self.assertNotIn("ghp_", str(out))

    def test_only_one_revision_and_never_accept_a_rejected_review(self):
        self.agent.side_effect = [answer(), answer(decision="revise"),
                                  answer(after=GREEN.replace("再见", "拜拜")), answer(decision="reject")]
        stages = []
        result = self.run_job(progress=stages.append)
        self.assertEqual(result["status"], "needs_review", result)
        self.assertEqual(stages.count("revising"), 1)
        self.assertEqual(stages.count("reviewing"), 2)
        self.assertFalse(result["patch"])

    def test_baseline_green_skips_writer(self):
        (self.repo / TARGET).write_bytes((GREEN + "\n").encode())
        self.commit()
        self.job["base_sha"] = self.git("rev-parse", "HEAD")
        self.assertEqual(self.run_job()["code"], "baseline_not_reproduced")
        self.agent.assert_not_called()

    def test_detached_bare_source_supports_read_only_patches(self):
        bare = shutil.copytree(self.repo / ".git", self.repo.parent / "bare")
        self._git(bare, "config", "core.bare", "true")
        self._git(bare, "update-ref", "--no-deref", "HEAD", self.head)
        self.target = replace(self.target, local_path=bare)
        result = self.run_job()
        self.assertEqual(result["status"], "ready", result.get("code"))
        self.assertEqual((bare / "HEAD").read_text().strip(), self.head)
        self.assertFalse((bare / TARGET).exists())

    def test_head_moved_during_review_invalidates_candidate(self):
        def move_head(stage):
            if stage == "reviewing":
                (self.repo / "ignored.md").write_bytes(b"concurrent edit\n")
                self.commit()
        out = self.run_job(progress=move_head)
        self.assertEqual(out["code"], "base_changed")
        self.assertFalse(out["patch"])

    def test_no_provider_for_committed_secret_or_symlink(self):
        (self.repo / TARGET).write_bytes(b'{"unwanted":"ghp_' + b"2" * 32 + b'"}\n')
        self.commit()
        self.job["base_sha"] = self.git("rev-parse", "HEAD")
        out = self.run_job()
        self.assertEqual(out["code"], "sensitive_or_invalid_content")
        self.assertNotIn("ghp_", repr(out))
        blob = self.git("rev-parse", "HEAD:" + TARGET)
        self.git("update-index", "--cacheinfo", "120000," + blob + "," + TARGET)
        self.git("commit", "-qm", "synthetic gitlink")
        self.job["base_sha"] = self.git("rev-parse", "HEAD")
        self.assertEqual(self.run_job()["code"], "unsupported_blob")
        self.agent.assert_not_called()

    def python_fixture(self, after="return a + b"):
        path = "src/add.py"
        self.settings = engineering.validate_engineering({
            "patch_paths": [path], "test_paths": ["tests/test_add.py"],
            "test_argv": ["python3", "-I", "-m", "unittest", "discover", "-s", "tests"],
        }, self.target)
        self.job.update(paths=[path], title="Incorrect sum", context="5 + 3 = 8", accept="Fix addition.")
        self.agent.side_effect = [
            {"summary": "修正加法。", "evidence": [{"path": path, "line": 2, "quote": "return a - b"}],
             "edits": [{"path": path, "before": "return a - b", "after": after}]},
            {"summary": "加法符合要求。", "decision": "approve",
             "evidence": [{"path": path, "line": 2, "quote": "return a + b"}]},
        ]

    def test_python_isolated_suites_receive_only_their_snapshot(self):
        self.python_fixture()
        seen = []

        def isolated(tree, timeout, stop):
            self.assertEqual({p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()},
                             {"src/add.py", "tests/test_add.py"})
            seen.append((tree, (tree / "src/add.py").read_bytes()))
            return Checks("python-unittest", 1, int(b"return a - b" in seen[-1][1]), "fixed-suite")

        with patch.object(engineering, "run_unittest", side_effect=isolated):
            out = self.run_job()
        self.assertEqual(out["status"], "ready", out)
        self.assertNotEqual(seen[0][0], seen[1][0])
        self.assertFalse(seen[0][0].exists())
        self.assertNotIn("test_add.py", repr([c.args[2] for c in self.agent.call_args_list]))
        self.assertEqual(out["evidence"]["baseline"]["failures"], 1)
        self.assertEqual(out["evidence"]["candidate"]["failures"], 0)

    def test_daily_python_baseline_is_pinned_scoped_and_model_free(self):
        self.python_fixture()
        (self.repo / "src/add.py").write_bytes(b"unexpected local edit")
        seen = []

        def inspect(tree, timeout, stop):
            seen.append(tree)
            self.assertEqual(tree.name, "a")
            self.assertEqual({p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()},
                             {"src/add.py", "tests/test_add.py"})
            self.assertIn(b"return a - b", (tree / "src/add.py").read_bytes())
            return Checks("python-unittest", 2, 2, "suite")

        with patch.object(engineering, "run_unittest", side_effect=inspect) as runner:
            result = engineering.python_baseline(self.target, self.settings, self.head)
            self.assertEqual(result.failures, 2)
            self.assertFalse(seen[0].exists())
            for target, settings, sha in (
                (self.target, self.raw, self.head),
                (self.target, self.settings, "a" * 40),
                (self.target, self.settings, ""),
                (replace(self.target, ai_ops_mode="PAUSED"), self.settings, self.head),
                (self.target, {**self.settings, "patch_paths": ["src/core.py"]}, self.head),
                (self.target, {**self.settings, "test_paths": []}, self.head),
            ):
                with self.assertRaises(RunnerError):
                    engineering.python_baseline(target, settings, sha)
            self.assertEqual(runner.call_count, 1)
        self.agent.assert_not_called()

    def test_existing_policy_blocks_untrusted_candidate_before_second_test(self):
        self.python_fixture("import socket\n    return a + b")
        with patch.object(engineering, "run_unittest", return_value=Checks("python-unittest", 1, 1, "suite")) as runner:
            out = self.run_job()
        self.assertEqual(out["code"], "policy_rejected", out)
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(self.agent.call_count, 1)
        self.assertFalse(out["patch"])

    def test_green_with_different_suite_is_rejected_before_review(self):
        self.python_fixture()
        with patch.object(engineering, "run_unittest", side_effect=[
            Checks("python-unittest", 1, 1, "suite-a"), Checks("python-unittest", 1, 0, "suite-b"),
        ]):
            out = self.run_job()
        self.assertEqual(out["code"], "test_suite_changed", out)
        self.assertEqual(self.agent.call_count, 1)
        self.assertFalse(out["patch"])

    def daily_fixture(self, path, old, new, *, extra="", registry=""):
        self.settings = engineering.validate_engineering({
            **self.raw, "patch_paths": [TARGET, path],
        }, self.target)
        self.assertEqual(self.settings, engineering.validate_engineering(self.settings, self.target))
        self.job.update(paths=[path], title="Daily maintenance", context="", accept="One exact edit")
        self.agent.side_effect = [
            {"summary": "只更改目标项。", "evidence": [{"path": path, "line": 1, "quote": old}],
             "edits": [{"path": path, "before": old, "after": new + extra}]},
            {"summary": "未发现无关改动。", "decision": "approve",
             "evidence": [{"path": path, "line": 1, "quote": new}]},
        ]
        proof = {"kind": "markdown", "file": path, "old": old, "new": new}
        if registry:
            proof.update(kind="dependency", registry=registry, package="widget")
        return proof

    def test_markdown_exact_relative_move_uses_commit_tree(self):
        proof = self.daily_fixture("docs/intro.md", "old/guide.md", "archive/guide.md")
        (self.repo / "docs/old").mkdir()
        (self.repo / "docs/old/guide.md").write_text("untracked")
        out = self.run_job(daily_check=proof)
        self.assertEqual(out["status"], "ready", out)
        self.assertIn("+See [the guide](archive/guide.md).", out["patch"])
        self.assertNotIn(REFERENCE, self.agent.call_args.args[2])
        self.assertNotIn("untracked", self.agent.call_args.args[2])
        self.assertEqual(out["evidence"]["daily_check"], proof)

    def test_markdown_missing_destination_or_label_change_is_blocked(self):
        proof = self.daily_fixture("docs/intro.md", "old/guide.md", "other/guide.md")
        self.assertEqual(self.run_job(daily_check=proof)["code"], "link_not_reproduced")
        self.agent.assert_not_called()
        proof = self.daily_fixture("docs/intro.md", "old/guide.md", "archive/guide.md", extra=") Extra [link](x")
        self.assertEqual(self.run_job(daily_check=proof)["code"], "daily_scope_violation")
        self.assertEqual(self.agent.call_count, 1)

    def test_npm_and_pypi_exact_pins_only(self):
        for registry, path in (("npm", "client/package.json"), ("pypi", "server/requirements.txt")):
            with self.subTest(registry=registry):
                proof = self.daily_fixture(path, "1.2.3", "1.3.0", registry=registry)
                before = (self.repo / path).read_bytes()
                out = self.run_job(daily_check=proof)
                self.assertEqual(out["status"], "ready", out)
                self.assertIn("1.3.0", out["patch"])
                self.assertEqual((self.repo / path).read_bytes(), before)

    def test_daily_role_cannot_be_claimed_by_untrusted_task_or_manifest_edit(self):
        proof = self.daily_fixture("client/package.json", "1.2.3", "1.2.4",
                                   extra='","other":"4.0.0', registry="npm")
        self.job["daily_check"] = proof
        self.assertEqual(self.run_job()["code"], "daily_check_required")
        self.agent.assert_not_called()
        self.settings["test_argv"] = ["warden-daily"]
        self.assertEqual(self.run_job()["code"], "daily_check_required")
        self.assertEqual(self.run_job(daily_check=proof)["code"], "daily_scope_violation")
        self.assertEqual(self.agent.call_count, 1)

    def test_declarative_checker_refuses_major_upgrades_and_changed_pins(self):
        proof = self.daily_fixture("server/requirements.txt", "1.2.3", "2.0.0", registry="pypi")
        self.assertEqual(self.run_job(daily_check=proof)["code"], "unsupported_version_change")
        proof.update(old="1.2.0", new="1.2.4")
        self.assertEqual(self.run_job(daily_check=proof)["code"], "dependency_pin_changed")
        self.agent.assert_not_called()

    def test_cancel_and_wrong_base_before_any_model(self):
        stop = threading.Event()
        stop.set()
        self.assertEqual(self.run_job(stop=stop)["status"], "cancelled")
        self.job["base_sha"] = "a" * 40
        self.assertEqual(self.run_job()["code"], "base_changed")
        self.agent.assert_not_called()

    def test_missing_sandbox_does_not_substitute_a_local_subprocess(self):
        self.settings = {**self.settings, "test_argv": []}
        self.assertEqual(self.run_job()["status"], "unavailable")
        self.agent.assert_not_called()

    def test_diagnosis_without_checkout_and_without_tests(self):
        self.target = replace(self.target, local_path=None)
        self.settings = engineering.validate_engineering({}, self.target)
        self.job.update(kind="diagnose", paths=[], base_sha="")
        self.agent.side_effect = [{"summary": "中文翻译缺少键。", "steps": ["检查语言文件。"],
                                   "evidence": [{"path": "@incident", "line": 1, "quote": "Chinese"}]}]
        out = self.run_job()
        self.assertEqual(out["status"], "diagnosed", out)
        self.assertFalse(out["patch"])

    def test_incident_without_a_pinned_commit_cannot_borrow_project_context(self):
        self.job.update(kind="diagnose", paths=[], base_sha="")
        self.agent.side_effect = [{"summary": "需检查最近一次巡检。", "steps": ["核对最近一次就绪状态。"],
                                   "evidence": [{"path": "@incident", "line": 1, "quote": "Chinese"}]}]
        with patch.object(engineering, "Source") as source:
            out = self.run_job()
        self.assertEqual(out["status"], "diagnosed", out)
        source.assert_not_called()
        self.assertNotIn("Goodbye", self.agent.call_args.args[2])

    def test_strict_authority(self):
        for path in ("../x.py", "src/.github/file.py", "src/Auth.py", "src/core.py",
                     "src/CI/workflow.py", "tests/test_bypass.py", "src/private/key.py",
                     "src/../test.py", "src/*.py", "src/x.py:zone", "src/secret_store.py"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                engineering.validate_engineering({"patch_paths": [path]}, self.target)
        for raw in ({"api_key_env": "GITHUB_TOKEN"}, {"api_key": "bad"}, {"writer": "sh"},
                    {"api_key_env": "WARDEN_PRODUCTION_KEY"},
                    {"reviewer": "antigravity"}, {"writer": "antigravity", "visibility": "public"},
                    {"test_argv": ["sh", "-c", "exit 0"]}, {"effort": "unbounded"}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                engineering.validate_engineering(raw, self.target)


class ParityTests(unittest.TestCase):
    def test_empty_target_nested_placeholders_and_invariant_existing_keys(self):
        check = engineering.verify_json_parity
        reference = '{"a":{"b":"Hello {name}, %d"},"c":"Bye"}'
        red = '{"a":{"b":"你好 {name}"},"c":"再见"}'
        green = '{"a":{"b":"你好 {name}, %d"},"c":"再见"}'
        self.assertEqual(check(reference, "{}", "{}").failures, 2)
        self.assertEqual(check(reference, red, red).failures, 1)
        self.assertEqual(check(reference, red, green).failures, 0)
        for invalid in (green.replace("再见", "误改"), green.replace("再见", r"\u003cscript\u003e"),
                        '{"c":"重复","c":"再见"}', '{"c":"再见"}', '{"a":["wrong"]}'):
            with self.subTest(invalid=invalid), self.assertRaises(RunnerError):
                check(reference, red, invalid)


if __name__ == "__main__":
    unittest.main()
