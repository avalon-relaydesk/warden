"""No live accounts, service manager, network, registry or agent login is used here."""
from __future__ import annotations

import contextlib
import errno
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

from scripts import install_linux as installer


class InstallerTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd()))
        self.home = Path(tmp).resolve()
        self.layout = installer.Layout(self.home)
        self.config = self.home / "demo.json"
        self.project = {"mode": "observe", "daily": False}
        self.cp = {"state_dir": str(self.layout.state), "bind_host": "127.0.0.1",
                   "operations": {"enabled": True, "projects": {"demo": self.project}}}
        self.target = {"id": "demo", "local_path": str(self.home / "checkout")}
        self.save()
        # Windows builders without Developer Mode cannot create real symbolic links.
        # Emulate only the two pointers. Linux runs exactly the deployed link operations.
        if os.name == "nt":
            self.enterContext(patch.object(Path, "symlink_to",
                lambda p, dest, **kw: p.write_text(str(dest), encoding="utf-8")))
            self.enterContext(patch.object(Path, "readlink", lambda p: Path(p.read_text("utf-8"))))
            original = Path.is_symlink
            self.enterContext(patch.object(Path, "is_symlink",
                lambda p: (p.parent == self.layout.root and p.name in ("previous", "current")) or original(p)))

    def save(self):
        data = {"schema_version": 1, "control_plane": self.cp, "targets": [self.target]}
        self.config.write_text(json.dumps(data), encoding="utf-8")

    def run_install(self, *args):
        return installer.install(installer.parse(list(args)), self.layout)

    def test_units_are_isolated_and_proxy_is_explicit_worker_only(self):
        for name in installer.UNITS:
            unit = installer.unit(name, 57900, True).decode()
            self.assertIn("WorkingDirectory=%h/.local/share/warden/current", unit)
            self.assertIn("/usr/bin/python3 -I -S -B -u", unit)
            self.assertIn("%h/.local/share/warden/bin/warden-service", unit)
            self.assertNotIn("HTTP_PROXY", unit)
            self.assertNotIn("HTTPS_PROXY", unit)
            self.assertNotIn("EnvironmentFile", unit)
            self.assertIn("--config %h/.config/warden/warden.json", unit)
            self.assertIn("NoNewPrivileges=yes", unit)
            self.assertIn("Restart=always", unit)
            self.assertIn("UMask=0077", unit)
            self.assertNotIn("TOKEN", unit)
            self.assertNotIn("PrivateNetwork", unit)
            self.assertNotIn("ProtectHome", unit)
            if name == installer.WORKER:
                self.assertIn("warden.json worker\n", unit)
                self.assertIn("--system-proxy", unit)
                self.assertNotIn("--system-proxy", installer.unit(name, 57900, False).decode())
                self.assertIn("/usr/bin/env -i HOME=%h", installer.unit(name, 57900, False).decode())
            else:
                self.assertIn("serve --ops --host 127.0.0.1 --port 57900", unit)
                self.assertIn("/usr/bin/env -i HOME=%h", unit)
                self.assertNotIn("--system-proxy", unit)
        for value in (0, 80, True, 65536, "1024\nUser=root"):
            with self.assertRaises(ValueError):
                installer.unit(installer.WEB, value, False)

    def test_reject_ambiguous_modes_and_unrequested_activation(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for args in ([], ["--activ"], ["--check", "--activate"], ["--verify", "--activate"],
                         ["--verify", "--port", "59999"], ["--activate", "--use-system-proxy"],
                         ["--upgrade", "--config", "other"], ["--upgrade", "--rollback"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    installer.parse(args)
        with patch.object(installer.sys, "argv", ["install_linux.py", "--activate"]), \
             patch.object(installer.os, "getuid", return_value=0, create=True), \
             patch.object(installer.os, "geteuid", return_value=0, create=True), \
             patch.object(installer, "install") as install:
            with self.assertRaises(ValueError):
                installer.main()
            install.assert_not_called()

    def test_archive_allowlist_manifest_and_no_checkout_discovery(self):
        tree = self.home / "bundle"
        scripts = {"scripts/build_release.py": ("FILES=" + repr(sorted(installer.REQUIRED))).encode(),
                   "scripts/install_linux.py": b"# synthetic installer"}
        runtime = {name: b"# synthetic runtime" for name in installer.REQUIRED}
        extras = {"warden.config.yaml": b"not a registry", ".env": b"ignored", "warden/private.py": b"ignored",
                  "warden/private.json": b"ignored", "warden/web/.env": b"ignored"}
        for name, data in (scripts | runtime | extras).items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        with patch.object(installer, "ROOT", tree):
            self.assertEqual(installer.source(), runtime)
            (tree / "SHA256SUMS").write_bytes(installer.checksums(runtime | scripts))
            self.assertEqual(installer.source(), runtime)
            (tree / "warden/cli.py").write_bytes(b"# tampered")
            with self.assertRaisesRegex(ValueError, "SHA256SUMS"):
                installer.source()
            with contextlib.ExitStack() as stack:
                if os.name == "nt":
                    # Restricted Windows CI denies CreateHardLink. Use the same stat result as a linked file.
                    info = list((tree / "warden/cli.py").lstat())
                    info[3] = 2
                    stack.enter_context(patch.object(Path, "lstat", return_value=os.stat_result(info)))
                else:
                    os.link(tree / "warden/cli.py", tree / "duplicate")
                with self.assertRaisesRegex(ValueError, "regular"):
                    installer.source()

    def test_reject_bad_registry_without_writing(self):
        for mutation in (
                {"state_dir": "./relative"}, {"bind_host": "0.0.0.0"}, {"bind_port": 12345},
                {"pricing_file": "/tmp/elsewhere"}, {"operations": {"enabled": False}},
                {"name": "sk-proj-" + "a" * 50}):
            with self.subTest(mutation=mutation), patch.dict(self.cp, mutation):
                self.save()
                with self.assertRaises(ValueError):
                    installer.validate(self.layout, installer.ROOT, self.config, 57831)
        service = {"id": "demo-api", "runtime": "systemd", "actions": ["restart"]}
        with patch.dict(self.project, services=[service]):
            self.save()
            with self.assertRaises(ValueError):
                installer.validate(self.layout, installer.ROOT, self.config, 57831)
            service["actions"] = []
            self.save()
            with self.assertRaisesRegex(ValueError, "HTTP"):
                installer.validate(self.layout, installer.ROOT, self.config, 57831)
        for path in (".", str(self.home), str(self.layout.root / "project")):
            self.target["local_path"] = path
            self.save()
            with self.assertRaises(ValueError):
                installer.validate(self.layout, installer.ROOT, self.config, 57831)
        self.assertFalse(self.layout.state.exists())

    def test_busy_port_prevents_fresh_activation_before_any_writes(self):
        with patch.object(installer, "source", return_value={"sample": b"test"}), \
             patch.object(installer, "check_port", side_effect=OSError("already in use")), \
             patch.object(installer, "systemctl") as manager:
            with self.assertRaisesRegex(OSError, "already in use"):
                self.run_install("--config", str(self.config), "--activate")
            manager.assert_not_called()
            self.assertFalse(any(p.exists() for p in self.layout.outputs))

    def test_preflight_refuses_existing_files_and_state(self):
        for conflict in (self.layout.state, self.layout.config.parent, self.layout.root,
                         self.layout.units / installer.WORKER):
            with self.subTest(conflict=conflict):
                conflict.parent.mkdir(parents=True, exist_ok=True)
                conflict.write_bytes(b"keep")
                with self.assertRaises(ValueError):
                    self.layout.preflight(True)
                self.assertEqual(conflict.read_bytes(), b"keep")
                conflict.unlink()

    def test_real_release_isolated_startup_no_service_changes_until_activate(self):
        args = ("--config", str(self.config), "--port", "57922", "--use-system-proxy")
        with patch.object(installer, "activate") as activate:
            checked = self.run_install("--check", *args)
            self.assertFalse(self.layout.state.exists())
            self.assertEqual(self.run_install(*args), checked)
            self.assertEqual(self.run_install("--verify"), checked)
            self.assertFalse((self.layout.state / "warden.db").exists())
            self.assertEqual(self.layout.config.read_bytes(), self.config.read_bytes())
            self.assertEqual(self.layout.installed(), {"port": 57922, "proxy": True})
            with self.assertRaises(ValueError):
                self.run_install(*args)
            activate.assert_not_called()
            self.run_install("--activate")
            activate.assert_called_once_with(self.layout, 57922, rollback=False)
        release = self.layout.linked_release("current")
        self.assertEqual({f.relative_to(release).as_posix() for f in release.rglob("*") if f.is_file()},
                         set(installer.source()))
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        (self.home / "sitecustomize.py").write_bytes(b"raise RuntimeError('must not load')")
        for cmd in ("worker", "serve"):
            result = subprocess.run([sys.executable, "-I", "-S", "-B", "-u", str(self.layout.service),
                                     "--config", str(self.layout.config), cmd, "--help"],
                                    cwd=release, env=dict(env, PYTHONPATH=str(self.home)),
                                    capture_output=True, timeout=30, check=True)
            self.assertIn(("warden " + cmd).encode(), result.stdout)
            self.assertNotIn(b"must not load", result.stderr)
        self.assertFalse(list(release.rglob("*.pyc")))
        (self.layout.units / installer.WEB).write_bytes(b"unmanaged")
        with self.assertRaisesRegex(ValueError, "unit"):
            self.run_install("--activate")

    def test_upgrade_rollback_verify_immutable_payload_and_preserve_state(self):
        original = self.run_install("--config", str(self.config))
        db = self.layout.state / "warden.db"
        installer.create(db, b"never overwrite")
        files = installer.source()
        files["warden/__init__.py"] += b"\n# Next build\n"
        with patch.object(installer, "source", return_value=files):
            new = self.run_install("--upgrade")
            self.assertEqual(new, self.run_install("--upgrade"))
        self.assertNotEqual(original, new)
        self.assertEqual(self.layout.linked_release("previous").name, original)
        self.assertEqual(self.run_install("--rollback"), original)
        self.assertEqual(db.read_bytes(), b"never overwrite")
        self.assertEqual(self.layout.config.read_bytes(), self.config.read_bytes())
        (self.layout.linked_release("previous") / "warden/cli.py").write_bytes(b"# changed")
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.run_install("--rollback")
        self.assertEqual(self.run_install("--verify"), original)
        (self.layout.linked_release("current") / "extra.py").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            self.run_install("--verify")

    def test_cli_outside_release_uses_installed_registry_and_accepts_override(self):
        self.run_install("--config", str(self.config))
        self.assertFalse((self.home / ".local/bin").exists())
        project = self.home / "checkout"
        project.mkdir()
        (project / "warden.py").write_bytes(b"raise RuntimeError('untrusted cwd import')")
        (project / "warden.config.yaml").write_bytes(b"not a valid registry")
        self.cp.update(name="Other")
        self.save()
        launch = [str(self.layout.launcher)]
        if os.name == "nt":
            # The fixture's emulated links are text files only in Windows CI.
            setup = ("import pathlib,runpy,sys;sys.argv.pop(0);"
                     "pathlib.Path.readlink=lambda p:pathlib.Path(p.read_text('utf-8'));"
                     "runpy.run_path(sys.argv[0],run_name='__main__')")
            launch = [sys.executable, "-I", "-S", "-B", "-c", setup, *launch]
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        for flags, name in (([], "Warden"), (["--config", str(self.config)], "Other")):
            result = subprocess.run([*launch, *flags, "status", "--json"], cwd=project,
                                    env=dict(env, HOME=str(self.home), PYTHONPATH=str(project)),
                                    capture_output=True, timeout=30, check=True)
            self.assertEqual(json.loads(result.stdout)["control_plane"], name)
        self.assertTrue((self.layout.state / "warden.db").is_file())
        self.assertFalse((project / ".warden-state").exists())
        self.layout.launcher.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "launcher"):
            self.run_install("--verify")

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("git"), "Linux user launcher with Git")
    def test_installed_observation_hint_runs_without_an_importable_checkout(self):
        self.run_install("--config", str(self.config))
        project = self.home / "sample"
        env = dict(HOME=str(self.home), PATH="/usr/bin:/bin", LANG="C.UTF-8",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        def run(*args):
            return subprocess.run(args, env=env, cwd=self.home, capture_output=True, check=True,
                                  timeout=30, encoding="utf-8").stdout
        run("git", "init", "--template=", "-b", "main", project)
        run("git", "-C", project, "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
            "commit", "--allow-empty", "-m", "fixture")
        out = self.home / "trial 'one'.json"
        hint = run(self.layout.launcher, "init", "--target", project, "--ops-observe", "--out", out)
        prefix = "~/.local/share/warden/bin/warden"
        line = next(row for row in hint.splitlines() if row.startswith(prefix + " "))
        self.assertEqual(shlex.split(line), [prefix, "--config", str(out), "ops", "tick", "--target", "sample"])
        tick = json.loads(run(self.layout.launcher, *shlex.split(line)[1:]))
        self.assertEqual({s["name"] for s in tick["observations"]}, {"gate", "daily"})
        self.assertFalse((self.layout.state / "warden.db").exists())
        self.assertEqual(run("git", "-C", project, "status", "--porcelain"), "")

    def test_service_secrets_are_role_specific_and_absent_from_error_output(self):
        self.target["repo_slug"] = "owner/demo"
        self.project.update(mode="diagnose", github={"token_env": "WARDEN_GITHUB_DEMO"},
                            engineering={"api_key_env": "WARDEN_DEMO_KEY"})
        self.cp["operations"]["avalon"] = {
            "enabled": True, "base_url": "https://relay.example.org", "thread_id": "demo"}
        self.save()
        self.run_install("--config", str(self.config))
        release = self.layout.linked_release("current")
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ}
        service = runpy.run_path(str(self.layout.service))
        self.assertEqual(service["credentials"](self.home / "missing", set()), {})
        for role, cmd, allowed, denied in (
                ("web", "serve", "WARDEN_AVALON_TOKEN", "WARDEN_DEMO_KEY"),
                ("worker", "worker", "WARDEN_DEMO_KEY", "WARDEN_AVALON_TOKEN")):
            path = self.layout.config.with_name(role + ".secrets.json")
            payload = {allowed: "synthetic-value", "WARDEN_GITHUB_DEMO": "synthetic-github"}
            installer.create(path, json.dumps(payload).encode())
            self.assertEqual(service["credentials"](path, set(payload)), payload)
            command = [sys.executable, "-I", "-S", "-B", str(self.layout.service),
                       "--config", str(self.layout.config), cmd, "--help"]
            ok = subprocess.run(command, cwd=release, env=env, capture_output=True, timeout=30)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertNotIn(b"synthetic", ok.stdout + ok.stderr)
            path.write_text(json.dumps({denied: "synthetic-secret"}), encoding="utf-8")
            bad = subprocess.run(command, cwd=release, env=env, capture_output=True, timeout=30)
            self.assertNotEqual(bad.returncode, 0)
            self.assertNotIn(b"synthetic", bad.stdout + bad.stderr)
            self.assertIn(b"credentials", bad.stderr)
            for data in ('{"x":"a","x":"b"}', '{"x":1}', '{"y":"bad"}'):
                path.write_text(data, encoding="utf-8")
                with self.assertRaises(ValueError):
                    service["credentials"](path, {"x"})
            if os.name == "posix":
                path.write_text("{}", encoding="utf-8")
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    service["credentials"](path, set())
        self.run_install("--verify")  # Never parse even malformed secrets in the installer.

    def test_restart_revalidates_trusted_layout_before_injecting_secrets(self):
        self.run_install("--config", str(self.config))
        check = runpy.run_path(str(self.layout.service))["secure_config"]
        accepted = check(self.home, self.layout.config)
        self.assertEqual(accepted.state_dir, self.layout.state)
        with self.assertRaises(ValueError):
            check(self.home, self.config)
        good = self.layout.config.read_bytes()
        for change in ({"state_dir": str(self.home / "other")}, {"bind_port": 4544},
                       {"pricing_file": "replacement.json"}, {"operations": {"enabled": False}}):
            data = json.loads(good)
            data["control_plane"].update(change)
            self.layout.config.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                check(self.home, self.layout.config)
        data = json.loads(good)
        data["control_plane"]["operations"]["projects"]["demo"]["services"] = [
            {"id": "example", "runtime": "systemd", "actions": ["restart"]}]
        self.layout.config.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(ValueError):
            check(self.home, self.layout.config)
        self.layout.config.write_bytes(good)
        if os.name == "posix":
            self.layout.config.chmod(0o644)
            with self.assertRaises(ValueError):
                check(self.home, self.layout.config)
            self.layout.config.chmod(0o600)
            moved = self.layout.config.with_name("alternate.json")
            self.layout.config.rename(moved)
            self.layout.config.symlink_to(moved)
            with self.assertRaises(ValueError):
                check(self.home, self.layout.config)

    def test_bootstrap_upgrade_requires_known_bytes_and_preserves_prior_copy(self):
        self.run_install("--config", str(self.config))
        old = b"synthetic early release"
        self.layout.service.write_bytes(old)
        with self.assertRaisesRegex(ValueError, "bootstrap"):
            self.run_install("--upgrade")
        import hashlib
        checksum = hashlib.sha256(old).hexdigest()
        with patch.object(installer, "EARLY_SERVICE_SHA256", checksum):
            with self.assertRaisesRegex(ValueError, "bootstrap"):
                self.run_install("--verify")
            self.run_install("--upgrade")
        self.assertEqual(self.layout.service.read_bytes(), installer.SERVICE)
        self.assertEqual(self.layout.service.with_name("warden-service." + checksum + ".bak").read_bytes(), old)
        self.run_install("--verify")

    def test_worker_proxy_bootstrap_discards_credentials_before_reexec(self):
        path = self.home / "service"
        path.write_bytes(installer.SERVICE)
        clean = runpy.run_path(str(path))["isolated_proxy_env"]
        with patch.object(os, "environ", {"WARDEN_OPERATOR_TOKEN": "ignored",
                                         "HTTPS_PROXY": "http://localhost:1234"}):
            result = clean(self.home)
            self.assertEqual(result["HTTPS_PROXY"], "http://127.0.0.1:1234")
            self.assertEqual(result["WARDEN_USE_SYSTEM_PROXY"], "1")
            self.assertNotIn("WARDEN_OPERATOR_TOKEN", result)
        errors = io.StringIO()
        with patch.object(os, "environ", {"HTTP_PROXY": "http://test:synthetic@127.0.0.1:1234",
                                         "HTTPS_PROXY": "http://localhost:1234"}), contextlib.redirect_stderr(errors):
            result = clean(self.home)
            self.assertNotIn("HTTPS_PROXY", result)
            self.assertNotIn("HTTP_PROXY", result)
            self.assertEqual(result["WARDEN_USE_SYSTEM_PROXY"], "1")
            self.assertNotIn("synthetic", errors.getvalue())

    def test_wait_for_legacy_listener_only_retries_address_in_use_and_stays_bounded(self):
        busy = OSError(errno.EADDRINUSE, "in use")
        with patch.object(installer, "check_port", side_effect=[busy, busy, None]) as check, \
             patch.object(installer.time, "sleep") as delay:
            installer.wait_for_release(57831)
            self.assertEqual(check.call_count, 3)
            self.assertEqual(delay.call_count, 2)
            check.side_effect = PermissionError("not allowed")
            with self.assertRaises(PermissionError):
                installer.wait_for_release(57831)
            self.assertEqual(delay.call_count, 2)
            check.side_effect = busy
            with self.assertRaises(OSError):
                installer.wait_for_release(57831)
            self.assertEqual(delay.call_count, 72)
        with patch.object(installer.socket, "socket") as sock:
            installer.wait_for_release(57831, exclusive=True)
            sock.return_value.__enter__.return_value.setsockopt.assert_not_called()
            sock.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 57831))

    def test_activation_rejects_unknown_units_and_stops_on_failed_readiness(self):
        web, worker = installer.UNITS

        def show(*args):
            if args[0] == "show" and "FragmentPath" in args[1]:
                return str(self.layout.units / args[-1])
            return ""

        with patch.object(installer, "systemctl", return_value="wrong source") as systemd:
            with self.assertRaisesRegex(ValueError, "Unexpected systemd"):
                installer.activate(self.layout, 57831)
            self.assertFalse(any(c.args[0] in ("start", "stop", "enable") for c in systemd.mock_calls))
        with patch.object(installer, "systemctl", side_effect=show) as systemd, \
             patch.object(installer.socket, "socket") as sock, patch.object(installer.time, "sleep"), \
             patch.object(installer, "wait_web") as health:
            health.side_effect = ValueError("not ready")
            with self.assertRaisesRegex(ValueError, "not ready"):
                installer.activate(self.layout, 57831)
            self.assertEqual(systemd.call_args, call("stop", worker, web))
            self.assertNotIn(call("start", worker), systemd.mock_calls)
            self.assertNotIn(call("enable", web, worker), systemd.mock_calls)
            sock.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 57831))
            health.side_effect = None
            installer.activate(self.layout, 57831)
            self.assertEqual(systemd.call_args, call("enable", web, worker))
            self.assertIn(call("is-active", worker), systemd.mock_calls)

    def test_startup_needs_new_scheduler_and_worker_heartbeats(self):
        alive = {"alive": True, "at": "2026-01-02T00:00:00+00:00"}
        stale = {"alive": True, "at": "2023-12-31T00:00:00+00:00"}
        with patch.object(installer.http.client, "HTTPConnection") as http, patch.object(installer.time, "sleep"):
            response = http.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps({"processes": {"scheduler": alive, "worker": stale}})
            with self.assertRaisesRegex(ValueError, "health check"):
                installer.wait_web(57831, since=1740000000)
            response.read.return_value = json.dumps({"processes": {"scheduler": alive, "worker": alive}})
            installer.wait_web(57831, since=1740000000)
            http.assert_called_with("127.0.0.1", 57831, timeout=1)
            http.return_value.request.assert_called_with("GET", "/api/ops/agents?limit=1")


if __name__ == "__main__":
    unittest.main()
