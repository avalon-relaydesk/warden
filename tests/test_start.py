"""Local-only entry points. Real Git, no remotes or model accounts."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from warden.cli import main
from warden.control_plane import WardenControlPlane
from warden.start import brief, first_run, register, sample


class FirstRunTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(contextlib.chdir(self.root))
        self.enterContext(patch.object(Path, "home", return_value=self.root))
        for name in ("socket.getaddrinfo", "socket.socket", "warden.ops.notify.send_notice",
                     "warden.ops.engineering.invoke"):
            guard = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(guard.assert_not_called)

    def test_blank_install_and_temporary_example(self):
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(main([]), 0)
            self.assertIn("warden start", stream.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as stream:
            self.assertEqual(main(["fleet"]), 2)
            self.assertIn("warden start", stream.getvalue())
        with first_run(None) as (cfg, data):
            self.assertEqual(data["counts"]["needs_review"], 1)
            self.assertTrue(cfg.config_path.exists())
            cp = WardenControlPlane(cfg)
            self.assertEqual(cp.get_fleet()["review"], {"pending": 1, "ready": 0, "scheduled": []})
            cp.ops.queue.beat("scheduler", cp.ops.pump.instance, "running")
            self.assertEqual(cp.get_fleet()["review"]["scheduled"], [data["target"]])
        self.assertFalse(cfg.config_path.exists())

    def test_real_path_isolated_across_branches_and_brief_is_passive(self):
        repo = sample(self.root)
        (repo / "warden.config.yaml").write_text("invalid: [", encoding="utf-8")
        with contextlib.chdir(repo), first_run(repo) as (config, data):
            self.assertEqual(data["schema"], "warden.brief.v1")
            self.assertFalse(config.config_path.is_relative_to(repo))
            self.assertEqual(data["counts"]["needs_review"], 1)
            self.assertNotIn("example-notes", json.dumps(data))
            self.assertNotIn("README.md", json.dumps(data))
            self.assertNotIn("guide.md", json.dumps(data))
            self.assertNotIn(str(repo), json.dumps(data))
            with patch("warden.ops.sources.SourcePump.tick", side_effect=AssertionError("scan")):
                with contextlib.redirect_stdout(io.StringIO()) as stream:
                    self.assertEqual(main(["--config", str(config.config_path), "brief",
                                          "--target", data["target"], "--json"]), 0)
                saved = json.loads(stream.getvalue())
                self.assertEqual(data["sources"], saved["sources"])
        with first_run(repo) as (same, again):
            self.assertEqual(same.config_path, config.config_path)
            self.assertEqual(again["counts"]["needs_review"], 1)
        subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull,
                        "branch", "-m", "trunk"], check=True, env={
                            k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")
                        } | {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        with first_run(repo) as (other, result):
            self.assertNotEqual(other.config_path, config.config_path)
            self.assertNotEqual(result["target"], data["target"])
            self.assertEqual(result["counts"]["needs_review"], 1)

    def test_registry_changes_do_not_enable_additional_capabilities(self):
        repo = sample(self.root)
        home = self.root / "outside"
        cfg = register(repo, home)
        data = json.loads(cfg.config_path.read_text(encoding="utf-8"))
        data["targets"][0]["name"] = "Changed"
        cfg.config_path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(ValueError):
            register(repo, home)
        with self.assertRaises(ValueError):
            register(repo, repo / "inside")
        self.assertFalse((repo / "inside").exists())

    @unittest.skipUnless(os.name == "nt", "Windows short filenames")
    def test_windows_short_name_maps_to_verified_worktree(self):
        import ctypes
        from warden.repo_io import checked_root
        long_path = self.root / "Long project name for observation"
        long_path.mkdir()
        buf = ctypes.create_unicode_buffer(32768)
        size = ctypes.windll.kernel32.GetShortPathNameW(str(long_path), buf, len(buf))
        if not size or size >= len(buf) or Path(buf.value) == long_path:
            self.skipTest("Volume has no short filenames")
        repo = sample(long_path)
        alias = Path(buf.value) / repo.name
        self.assertEqual(checked_root(alias), repo)
        with first_run(alias) as (config, data):
            self.assertEqual(config.get_target(data["target"]).local_path, repo)
            self.assertEqual(data["counts"]["needs_review"], 1)

    def test_host_projection_drops_free_text_and_private_identifiers(self):
        ops = WardenControlPlane(register(sample(self.root), self.root / "home")).ops
        tid, = ops.keys
        fake = dict(counts={"private": 7}, paused=[tid], as_of=None, jobs=["private"],
                    sources=[dict(name="service:private", status="private", summary="private",
                                  updated_at=None, due_at=None)])
        with patch.object(ops.queue, "dashboard", return_value=fake):
            data = brief(ops, tid)
            self.assertTrue(data["paused"])
            self.assertNotIn("private", json.dumps(data))
            self.assertEqual(data["sources"][0]["status"], "unknown")
