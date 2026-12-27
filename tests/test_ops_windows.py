"""Offline Windows node checks. Never query the operator's Internet Settings."""
from __future__ import annotations

import json
from contextlib import nullcontext, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import windows_node as node
from warden.server import WardenHTTPServer


class WindowsNode(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.config = self.root / "观察 node.json"
        self.config.write_text(json.dumps({
            "schema_version": 1,
            "targets": [{"id": "example"}],
            "control_plane": {"state_dir": "local state", "bind_port": 0, "operations": {
                "enabled": True, "projects": {"example": {"mode": "observe", "daily": False}},
            }},
        }), encoding="utf-8")

    def test_proxy_is_opt_in_canonical_and_worker_only(self):
        values = {"ProxyEnable": (1, 4), "ProxyServer": ("LOCALHOST:8080", 1)}
        winreg = SimpleNamespace(HKEY_CURRENT_USER=0, REG_DWORD=4, REG_SZ=1,
                                 OpenKey=lambda hive, name: nullcontext(),
                                 QueryValueEx=lambda key, name: values[name])
        base = {"PATH": "fake", "http_proxy": "fake", "HTTPS_PROXY": "fake",
                "ALL_PROXY": "fake", "No_Proxy": "*", "WARDEN_USE_SYSTEM_PROXY": "1"}
        with patch.object(node, "os", SimpleNamespace(environ=base.copy())), \
                patch.dict(sys.modules, winreg=winreg):
            with patch.object(winreg, "OpenKey", side_effect=OSError):
                self.assertEqual(node._worker_env(False), {"PATH": "fake"})
                with self.assertRaises(node.NodeError):
                    node._worker_env(True)
            url = "http://127.0.0.1:8080"
            expected = {"PATH": "fake", "WARDEN_USE_SYSTEM_PROXY": "1", "HTTP_PROXY": url, "HTTPS_PROXY": url}
            self.assertEqual(node._worker_env(True), expected)
            values["ProxyServer"] = ("127.0.0.1:8080", 1)
            self.assertEqual(node._worker_env(True), expected)
            values["ProxyEnable"] = (0, 4)
            with self.assertRaises(node.NodeError):
                node._worker_env(True)
            values["ProxyEnable"] = (1, 4)
            for bad in ["remote:8080", "localhost:0", "localhost:65536", "localhost:80\n",
                        "http://localhost:80", "user:private@localhost:80", "localhost:80/abc",
                        "http=localhost:80;https=localhost:80", "localhost:８０"]:
                values["ProxyServer"] = (bad, 1)
                with self.subTest(bad=bad), self.assertRaises(node.NodeError) as exc:
                    node._worker_env(True)
                self.assertNotIn(bad, str(exc.exception))
            self.assertEqual(node.os.environ, base)

    def occupied_port(self):
        listener = self.enterContext(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        return listener.getsockname()[1]

    def test_worker_inherits_only_registered_credentials(self):
        projects = [
            {"mode": "observe", "github": {"token_env": "WARDEN_GITHUB_EXAMPLE"},
             "engineering": {"api_key_env": "WARDEN_OBSERVE_KEY"}},
            {"mode": "diagnose", "engineering": {"claude_api_key_env": "WARDEN_AGENT_KEY"}},
        ]
        wanted = {"PATH": "path", "WARDEN_GITHUB_EXAMPLE": "read", "WARDEN_AGENT_KEY": "agent"}
        omit = ("WARDEN_OPERATOR_TOKEN", "WARDEN_AVALON_TOKEN", "AWS_SECRET_ACCESS_KEY", "WARDEN_OTHER_KEY",
                "WARDEN_GITHUB_OTHER", "WARDEN_OBSERVE_KEY", "PYTHONPATH", "NODE_OPTIONS", "GIT_ASKPASS")
        with patch.object(node, "os", SimpleNamespace(environ=wanted | dict.fromkeys(omit, "fake"))):
            self.assertEqual(node._worker_env(False, projects), wanted)

    def test_bind_failure_precedes_proxy_and_worker(self):
        port = self.occupied_port()
        with patch.object(node, "_worker_env") as env, patch.object(node, "_worker") as worker:
            with self.assertRaisesRegex(node.NodeError, "Cannot bind"):
                node.serve(self.config, port, True)
            env.assert_not_called()
            worker.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "requires Windows PowerShell")
    def test_powershell_paths_and_port_override(self):
        port = self.occupied_port()
        keep = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                "TEMP", "TMP", "PROGRAMFILES", "COMSPEC", "PSModulePath", "OS", "PATHEXT")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env["WARDEN_PYTHON"] = sys.executable
        for exe in ("powershell.exe", "pwsh.exe"):
            with self.subTest(exe=exe):
                shell = shutil.which(exe)
                if not shell:
                    self.skipTest(f"{exe} unavailable")
                for path in (self.config.name, str(self.config)):
                    with self.subTest(path=path):
                        run = subprocess.run(
                            [shell, "-NoProfile", "-NonInteractive", "-File", str(node.ROOT / "scripts/windows_node.ps1"),
                             "-Config", path, "-Port", str(port)],
                            cwd=self.root, env=env, capture_output=True, timeout=20,
                            creationflags=subprocess.CREATE_NO_WINDOW,
                        )
                        if b"AuthorizationManager" in run.stderr and b"UnauthorizedAccess" in run.stderr:
                            self.skipTest("PowerShell cannot check execution policy in this environment")
                        self.assertEqual(run.returncode, 2, run.stderr)
                        self.assertIn(b"Cannot bind", run.stderr)

    @unittest.skipUnless(os.name == "nt", "requires Windows job objects")
    def test_real_worker_and_scheduler_stop_on_interrupt(self):
        def interrupt(server):
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertGreater(server.server_port, 0)
            queue = server.control_plane.ops.queue
            for _ in range(50):
                processes = queue.dashboard()["processes"]
                if all(processes.get(role, {}).get("alive") for role in ("scheduler", "worker")):
                    raise KeyboardInterrupt
                time.sleep(.1)
            self.fail("Missing heartbeat")

        with patch.object(WardenHTTPServer, "handle_request", interrupt), self.assertRaises(KeyboardInterrupt), \
                redirect_stdout(StringIO()):
            node.serve(self.config, None, False)
        processes = node.WardenControlPlane.from_config_path(self.config).ops.queue.dashboard()["processes"]
        for role in ("scheduler", "worker"):
            self.assertEqual(processes[role]["state"], "stopped")
