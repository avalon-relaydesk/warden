"""Offline, cross-process acceptance tests for the maintainer's CLI workflow."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


def snapshot(root: Path) -> dict:
    """Include untracked files, directories, and Git metadata, especially the index."""
    return {
        p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns) if p.is_file() else None
        for p in root.rglob("*")
    }


@unittest.skipUnless(shutil.which("git"), "Git is required for the offline CLI workflow")
class WorkflowCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC")
                    if key in os.environ}
        self.env.update({
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            "PYTHONNOUSERSITE": "1", "TEMP": str(self.root), "TMP": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "",
        })
        # A harmless default registry in the caller's CWD, distinct from external drafts.
        self.default = self.root / "warden.config.yaml"
        self.registry(self.default, [{"id": "paused", "local_path": "paused", "enabled": False}])

    def registry(self, path, targets, *, state="state"):
        path.write_text(json.dumps({
            "schema_version": 1, "control_plane": {"state_dir": state}, "targets": targets,
        }), encoding="utf-8")

    def repo(self, name, *, empty=False, blocked=False):
        root = self.root / name
        root.mkdir()

        def git(*args):
            subprocess.run(
                ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                cwd=root, env=self.env, check=True, capture_output=True, timeout=15,
            )

        git("init", "--template=", "-b", "main")
        if not empty:
            (root / "LICENSE").write_bytes(b"local fixture\n")
            if blocked:
                # A tracked workflow lacking top-level permissions. Never executed.
                workflow = root / ".github" / "workflows" / "ci.yml"
                workflow.parent.mkdir(parents=True)
                workflow.write_bytes(b"name: local\non: workflow_dispatch\njobs: {}\n")
            git("add", "--all")
            git("commit", "-m", "local fixture")
            if blocked:
                (root / "notes.txt").write_bytes(b"untracked changes\n")
        before = snapshot(root)
        if not empty:
            self.assertIn(".git/index", before)
        self.addCleanup(lambda: self.assertEqual(snapshot(root), before, name))
        return root

    def cli(self, *args, code=0):
        proc = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "warden", *args],
            cwd=self.root, env=self.env, capture_output=True, encoding="utf-8", timeout=45,
        )
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, code, f"{args}\n{proc.stdout}\n{proc.stderr}")
        return proc.stdout

    def report(self, config, *args, code=0):
        result = json.loads(self.cli("--config", config, *args, "--json", code=code))
        if args[0] in {"maintain", "audit"} or code:
            self.assertEqual(result["exit_code"], code)
        return result

    def test_observation_draft_only_enables_daily_checks_and_preserves_existing_projects(self):
        alpha, beta = self.repo("alpha"), self.repo("beta")
        a, b = self.root / "a.json", self.root / "b.json"
        self.cli("init", "--target", alpha, "--branch", "main", code=2)
        self.cli("init", "--target", alpha, "--ops-observe", "--branch", "other", code=2)
        output = self.cli("init", "--target", alpha, "--ops-observe", "--out", a)
        self.assertIn(" ops tick --target alpha", output)
        original = a.read_bytes()
        output = self.cli("init", "--target", beta, "--ops-observe", "--branch", "main", "--merge-with", a, "--out", b)
        self.assertIn(" maintain --target beta", output)
        self.assertNotIn("ops tick", output)
        self.assertEqual(a.read_bytes(), original)
        registry = json.loads(b.read_bytes())
        ops = registry["control_plane"]["operations"]
        self.assertEqual(ops["projects"], {
            name: {"mode": "observe", "daily": True, "triggers": []} for name in ("alpha", "beta")})
        self.assertTrue(all(t["ai_ops_mode"] == "PAUSED" and not t["policy"]["layer_a"] for t in registry["targets"]))
        report = self.report(b, "doctor")
        self.assertTrue(report["enabled"])
        self.assertEqual(len(report["projects"]), 2)
        tick = json.loads(self.cli("--config", b, "ops", "tick", "--target", "alpha"))
        self.assertEqual({x["name"] for x in tick["observations"]}, {"gate", "daily"})
        self.assertFalse(self.report(b, "jobs", "list")["usage"])
        disabled = json.loads(original)
        disabled["control_plane"]["operations"]["enabled"] = False
        a.write_text(json.dumps(disabled), encoding="utf-8")
        self.cli("init", "--target", beta, "--ops-observe", "--merge-with", a, code=2)

    def test_standalone_draft_then_merge_maintain_and_reopen_cached_fleet(self):
        alpha = self.repo("项目 alpha")
        bravo = self.repo("bravo", blocked=True)
        draft = self.root / "external registry" / "alpha.json"
        candidate = draft.with_name("candidate.json")
        self.cli("init", "--target", alpha, "--id", "alpha", "--out", draft)
        original = draft.read_bytes()
        config = json.loads(original)
        target, = config["targets"]
        self.assertEqual((target["id"], target["name"], Path(target["local_path"])), ("alpha", alpha.name, alpha))
        self.assertEqual(target["ai_ops_mode"], "PAUSED")
        self.assertIs(target["pr_intake_freeze"], True)
        self.assertEqual(target["policy"]["layer_a"], [])
        self.assertEqual(target["governance"]["required_files"], ["LICENSE"])
        first = self.report(draft, "maintain", "--target", "alpha")
        self.assertEqual((first["executed"], first["fleet_health"]), (1, "healthy"))
        self.assertTrue((draft.parent / config["control_plane"]["state_dir"] / "warden.db").is_file())
        self.assertFalse((self.root / "state").exists())

        self.cli("init", "--target", bravo, "--merge-with", draft, "--out", candidate)
        self.assertEqual(draft.read_bytes(), original)
        old, new = json.loads(candidate.read_bytes())["targets"]
        self.assertEqual(old, target)
        self.assertEqual((new["id"], new["governance"]["workflows"]), ("bravo", "required"))
        audit = self.report(candidate, "audit", "--target", "bravo", code=1)
        self.assertTrue(audit["available"] and audit["read_only"])
        self.assertFalse(audit["git"]["clean_worktree"])
        self.assertEqual(audit["maintenance"]["failed"], ["workflow_supply_chain"])

        batch = self.report(candidate, "maintain", code=1)
        self.assertEqual(batch["executed"], 2)
        rows = {row["target_id"]: row for row in batch["results"]}
        self.assertEqual({k: v["exit_code"] for k, v in rows.items()}, {"alpha": 0, "bravo": 1})
        fleet = self.report(candidate, "fleet")
        self.assertEqual((fleet["source"], fleet["fleet_health"]), ("local_cache", "blocked"))
        self.assertEqual([p["id"] for p in fleet["projects"]], ["bravo", "alpha"])
        for project in fleet["projects"]:
            self.assertEqual(project["last"]["snapshot_id"], rows[project["id"]]["snapshot_id"])
        skipped = self.report(candidate, "maintain", "--due-only")
        self.assertEqual((skipped["execution_status"], skipped["executed"]), ("no_op", 0))
        self.assertEqual(skipped["fleet_health"], "blocked")
        self.assertEqual([r["execution_status"] for r in skipped["results"]], ["not_due", "not_due"])
        self.assertEqual(self.report(candidate, "fleet")["projects"], fleet["projects"])

    def test_incomplete_batch_continues_to_healthy_project_and_skips_disabled(self):
        self.repo("empty", empty=True)
        self.repo("working")
        self.registry(self.default, [
            {"id": "empty", "local_path": "empty"},
            {"id": "missing", "local_path": "missing"},
            {"id": "paused", "local_path": "paused", "enabled": False},
            {"id": "working", "local_path": "working", "governance": {"workflows": "auto"}},
        ])
        rejected = self.report(self.default, "maintain", "--target", "working", "--target", "paused", code=2)
        self.assertIn("paused", rejected["error"])
        self.assertEqual(self.report(self.default, "fleet")["counts"]["unscanned"], 3)
        batch = self.report(self.default, "maintain", code=2)
        self.assertEqual((batch["execution_status"], batch["executed"]), ("incomplete", 3))
        rows = {row["target_id"]: row for row in batch["results"]}
        self.assertEqual(rows["empty"]["error_code"], "empty_repository")
        self.assertEqual(rows["missing"]["error_code"], "missing_path")
        self.assertEqual(rows["working"]["status"], "healthy")
        self.assertEqual(rows["paused"]["execution_status"], "disabled")
        audit = self.report(self.default, "audit", "--target", "missing", code=2)
        self.assertFalse(audit["available"])
        self.assertEqual(audit["error_code"], "missing_path")
        self.assertFalse((self.root / "missing").exists())
        self.assertFalse((self.root / "paused").exists())

    def test_init_and_control_plane_outputs_stay_outside_every_target(self):
        alpha = self.repo("alpha")
        bravo = self.repo("bravo")
        paused = self.root / "paused"
        targets = [{"id": "alpha", "local_path": "alpha"},
                   {"id": "paused", "local_path": "paused", "enabled": False}]
        self.registry(self.default, targets)
        original = self.default.read_bytes()
        init = ("init", "--target", bravo)
        self.assertEqual([t["id"] for t in json.loads(self.cli(*init))["targets"]], ["bravo"])
        for out in (alpha / "draft.json", alpha / "nested" / "draft.json", bravo / "draft.json",
                    paused / "draft.json"):
            with self.subTest(output=out):
                self.cli(*init, "--out", out, code=2)
                self.assertFalse(out.exists())
        self.cli(*init, "--merge-with", self.default, "--out", self.default, code=2)
        elsewhere = self.root / "elsewhere" / "candidate.json"
        self.cli(*init, "--merge-with", self.default, "--out", elsewhere, code=2)
        self.assertFalse(elsewhere.exists())
        self.cli("--config", self.default, *init, code=2)
        self.assertEqual(self.default.read_bytes(), original)
        self.cli("--config", self.default, "emit-thin", "--target", "alpha", "--out", paused, code=2)
        self.registry(self.default, targets, state="paused/state")
        self.assertTrue(self.report(self.default, "fleet", code=2)["error"])
        self.assertFalse(paused.exists())

    def test_emit_thin_is_non_deployable_and_refuses_partial_overwrite(self):
        self.registry(self.default, [{"id": "alpha", "local_path": "alpha"}])
        out = self.root / "preview"
        command = ("--config", self.default, "emit-thin", "--target", "alpha", "--out", out)
        manifest = json.loads(self.cli(*command))
        self.assertIs(manifest["deployable"], False)
        self.assertEqual({Path(p) for p in manifest["files"]}, set(out.iterdir()))
        self.assertFalse(any(p.suffix in {".yml", ".yaml"} for p in out.iterdir()))
        self.assertIn("preview_only: true", (out / "warden-target.yml.example").read_text(encoding="utf-8"))
        workflow = out / "warden-ops-bridge.yml.example"
        lines = workflow.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines and all(line.startswith("#") for line in lines if line.strip()))
        # An existing file later in the bundle must prevent even the first write.
        other = self.root / "existing"
        other.mkdir()
        (other / workflow.name).write_bytes(b"reviewer's edits")
        before = snapshot(other)
        self.cli(*command[:-1], other, code=2)
        self.assertEqual(snapshot(other), before)

    def test_review_report_does_not_probe_or_overwrite_any_target(self):
        root = self.repo("working")
        self.registry(self.default, [{"id": "working", "name": "private display name", "local_path": "working"}])
        self.cli("report", "--out", root / "notes.md", code=2)
        brief = self.cli("report")
        self.assertIn("首次巡检", brief)
        self.assertNotIn("private display name", brief)
        self.assertNotIn(str(root), brief)
        out = self.root / "local-review.md"
        self.cli("report", "--out", out)
        self.assertIn("首次巡检", out.read_text(encoding="utf-8"))
        self.cli("report", "--out", out, code=2)
        self.assertEqual(self.report(self.default, "fleet")["counts"]["unscanned"], 1)

    def test_json_errors_are_structured_before_scanning(self):
        for command in (("audit",), ("maintain", "--targt", "alpha"), ("gate-diff", "--target", "alpha")):
            with self.subTest(command=command):
                report = self.report(self.default, *command, code=2)
                self.assertEqual(report["exit_code"], 2)
                self.assertTrue(report["error"])
        self.assertEqual(self.report(self.default, "maintain", code=2)["execution_status"], "no_enabled_targets")
        self.assertTrue(self.report(self.default, "audit", "--target", "paused", code=2)["error"])
        for bad in ({"enabled": "false"}, {"policy": {"max_source_files": None}}):
            with self.subTest(value=bad):
                self.registry(self.default, [{"id": "alpha", "local_path": "alpha", **bad}])
                self.assertTrue(self.report(self.default, "fleet", code=2)["error"])
