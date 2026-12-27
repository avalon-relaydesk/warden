"""Integration tests for Warden Control Plane and REST API using synthetic registrations."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib import request

from warden.config import parse_yaml_subset
from warden.engine.revocation import crypto_backend_name
from warden.control_plane import WardenControlPlane
from warden.server import create_server


REPO_ROOT = Path(__file__).resolve().parents[1]


class ControlPlaneAndApiTests(unittest.TestCase):
    def _make_isolated_control_plane(self, tmp_dir: str) -> WardenControlPlane:
        raw = parse_yaml_subset((REPO_ROOT / "examples/warden.example.yaml").read_text(encoding="utf-8"))
        raw["control_plane"] = {"state_dir": "state"}
        raw["targets"][0].update(enabled=True, ai_ops_mode="ACTIVE")
        raw["targets"][0]["local_path"] = "fixture"
        path = Path(tmp_dir) / "test.json"
        path.write_text(json.dumps(raw), encoding="utf-8")
        return WardenControlPlane.from_config_path(path)

    def test_http_api_strict_csp_and_interactive_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp = self._make_isolated_control_plane(tmp)
            srv = create_server(cp, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"

                # 1. Index HTML + Strict CSP header check
                with request.urlopen(f"{base}/") as resp:
                    self.assertEqual(resp.status, 200)
                    csp = resp.headers.get("Content-Security-Policy", "")
                    self.assertIn("default-src 'self'", csp)
                    self.assertIn("script-src 'self'", csp)
                    self.assertIn("frame-ancestors 'none'", csp)
                    html = resp.read().decode("utf-8")
                    self.assertIn("Warden", html)

                # 2. Targets list
                with request.urlopen(f"{base}/api/targets") as resp:
                    targets = json.loads(resp.read().decode("utf-8"))["targets"]
                    self.assertEqual(targets[0]["id"], "example-notes")

                # 3. Overview (honest unconnected GitHub telemetry)
                with request.urlopen(f"{base}/api/targets/example-notes/overview") as resp:
                    ov = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(ov["local_audit"]["data_source"], "not_scanned")
                    self.assertEqual(ov["github_telemetry"]["data_source"], "unconnected_local_only")
                    self.assertFalse(ov["github_telemetry"]["connected"])
                    self.assertEqual(ov["snapshot_history"], [])

                # 4. Policy lab POST
                req_pol = request.Request(
                    f"{base}/api/targets/example-notes/simulate-policy",
                    data=json.dumps({
                        "paths": [".github/workflows/ci.yml", "web/locales/zh-CN.json"],
                        "rfc_approved": True,
                        "python_path": "tests/test_bad.py",
                        "python_source": "import subprocess\n",
                        "js_source": "const k='inner'+'HTML'; el[k]=x;",
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with request.urlopen(req_pol) as resp:
                    pol = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(pol["path_results"][0]["allowed"])
                    self.assertTrue(pol["path_results"][1]["allowed"])
                    self.assertFalse(pol["python_ast"]["ok"])
                    self.assertFalse(pol["js_security"]["ok"])

                # 5. Ledger 6h sub-bucket fill (must NOT cascade into Tier 2A)
                req_led = request.Request(
                    f"{base}/api/targets/example-notes/ledger-action",
                    data=json.dumps({"action": "fill_current_6h_bucket"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with request.urlopen(req_led) as resp:
                    led = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(led["outcome"]["tier1_next_decision"]["allowed"])
                    self.assertTrue(led["outcome"]["tier2a_immunity_check"]["allowed"])
                    self.assertEqual(led["ledger"]["effective_mode"], "ACTIVE")

                # 6. Offline Ed25519 selfcheck endpoint
                if crypto_backend_name() == "unavailable":
                    return  # the dedicated backend test reports the skip
                req_rev = request.Request(
                    f"{base}/api/targets/example-notes/revocation-selfcheck",
                    data=json.dumps({"seq": 2, "ttl_days": 30}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with request.urlopen(req_rev) as resp:
                    rev = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(rev["verify_valid"]["verified"])
                    self.assertTrue(rev["rollback_guard"]["blocked"])
                    self.assertTrue(rev["tamper_guard"]["blocked"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
