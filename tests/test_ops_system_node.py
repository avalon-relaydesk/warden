"""System templates are checked without creating users or contacting a service manager."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import system_node
from warden.config import load_warden_config


class RoleIsolation(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.config = root / "test.json"
        self.enterContext(patch.object(system_node, "CONFIG", self.config))
        self.enterContext(patch.object(system_node, "STATE", root / "state"))
        self.demo = dict(mode="diagnose", engineering=dict(api_key_env="WARDEN_DEMO_KEY"),
                         github=dict(token_env="WARDEN_GITHUB_READER"))
        self.raw = dict(schema_version=1, control_plane=dict(state_dir="state", operations=dict(
            enabled=True, projects={"demo": self.demo}, avalon=dict(enabled=True, thread_id=42,
                                                                   base_url="https://relay.invalid"))),
            targets=[dict(id="demo", repo_slug="example/demo")])
        self.cfg = self.load()

    def load(self):
        self.config.write_text(json.dumps(self.raw), encoding="utf-8")
        return load_warden_config(self.config)

    def test_role_unit_templates_pin_independent_users_and_minimal_permissions(self):
        for role, user in system_node.USERS.items():
            unit = (system_node.ROOT / f"deploy/systemd/warden-{role}.service").read_text("utf-8")
            for directive in (f"User={user}", "Group=warden-queue", "ProtectHome=true", "ProtectSystem=strict",
                              "NoNewPrivileges=yes", "PrivateTmp=true", "CapabilityBoundingSet=",
                              f"LoadCredential=role.json:/etc/warden/{role}.secrets.json",
                              "ExecStartPre=/usr/bin/python3 -I -S -B scripts/build_release.py --verify-tree",
                              f"ExecStart=/usr/bin/python3 -I -S -B -u scripts/system_node.py {role}"):
                self.assertIn(directive, unit.splitlines())
            self.assertNotIn("sudo", unit)
            access = "InaccessiblePaths" if role == "worker" else "ReadOnlyPaths"
            self.assertIn(access + "=/var/lib/warden/queue/operator.key", unit.splitlines())

    def test_only_registered_credentials_for_role_reach_local_process(self):
        for role, allowed, excluded, name in [
            ("web", "WARDEN_AVALON_TOKEN", "WARDEN_DEMO_KEY", "serve"),
            ("worker", "WARDEN_DEMO_KEY", "WARDEN_AVALON_TOKEN", "worker"),
        ]:
            secrets = {allowed: "synthetic", "WARDEN_GITHUB_READER": "reader"}
            env, command = system_node.prepare(self.cfg, role, json.dumps(secrets).encode())
            self.assertIn(name, command)
            self.assertEqual(env[allowed], "synthetic")
            self.assertEqual(set(env), {"HOME", "LANG", "PATH", *secrets})
            self.assertEqual(env["HOME"], "/var/lib/" + system_node.USERS[role])
            for key in (excluded, "WARDEN_OPERATOR_TOKEN", "WARDEN_UNKNOWN_KEY", "HTTP_PROXY", "SSH_AUTH_SOCK"):
                with self.assertRaises(ValueError):
                    system_node.prepare(self.cfg, role, json.dumps({key: "forbidden"}).encode())

    def test_missing_or_changed_configuration_and_invalid_credentials_are_rejected(self):
        for payload in (b"[]", b'{"WARDEN_DEMO_KEY":"test","WARDEN_DEMO_KEY":"again"}', b"x" * 131073,
                        b'{"WARDEN_DEMO_KEY":null}', b'{"WARDEN_DEMO_KEY":"a\\u0000b"}'):
            with self.assertRaises(ValueError):
                system_node.prepare(self.cfg, "worker", payload)
        self.config.write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            system_node.prepare(self.cfg, "worker", b"{}")
        self.demo["services"] = [dict(id="demo-api", runtime="systemd", actions=["restart"])]
        with self.assertRaises(ValueError):
            system_node.prepare(self.load(), "web", b"{}")

    def test_mismatched_state_paths_and_unbound_ports_are_rejected(self):
        for mutation in (dict(state_dir="other"), dict(bind_port=0)):
            with patch.dict(self.raw["control_plane"], mutation), self.assertRaises(ValueError):
                system_node.prepare(self.load(), "web", b"{}")


if __name__ == "__main__":
    unittest.main()
