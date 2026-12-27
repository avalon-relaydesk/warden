"""All HTTP, Linux helper and host service interactions are in-memory doubles."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
import stat
import unittest
from unittest.mock import MagicMock, patch

from warden.ops import notify, services as svc


NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
WEB = {"id": "api", "health_url": "http://127.0.0.1:8080/health"}
SYSTEM = {"id": "api", "runtime": "systemd", "log_lines": 2, "actions": ["restart"]}
RULE = {"runtime": "systemd", "unit": "api.service", "log_lines": 2, "actions": {"restart": True}}
STATUS = (b"Id=api.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"
          b"InvocationID=abc\nMainPID=42\nStateChangeTimestampMonotonic=1234\n")
CID = "a" * 64
CONTAINER = f"{CID} /demo-api-1 running 2026-12-19T12:00:00Z 0 sha256:{'b' * 64} healthy"
AVALON = {"base_url": "http://127.0.0.1:54321/", "thread_id": 123, "enabled": True}
EVENT = {"job_id": "1" * 32, "key": "2" * 64, "target_id": "demo", "service_id": "api",
         "kind": "action", "status": "approved"}


class Offline(unittest.TestCase):
    def setUp(self):
        self.socket = self.enterContext(patch.object(svc.socket, "socket"))
        self.dns = self.enterContext(patch.object(svc.socket, "getaddrinfo"))
        self.child = self.enterContext(patch.object(svc.subprocess, "Popen"))
        for mock in (self.socket, self.dns, self.child):
            mock.side_effect = AssertionError("Unexpected transport")

    def wire(self, code=200):
        self.socket.side_effect = None
        sock = self.socket.return_value
        sock.makefile.return_value = io.BytesIO(
            f"HTTP/1.1 {code} private\r\nLocation: https://private.invalid\r\n\r\nprivate-data".encode()
        )
        return sock


class ServiceProbeTests(Offline):
    def test_defaults_and_strict_service_schema(self):
        spec = svc.validate_service(WEB)
        self.assertEqual((spec["actions"], spec["log_lines"], spec["poll_seconds"]), ([], 0, 60))
        for item in ({"id": "api"}, WEB | {"id": "bad id"}, WEB | {"poll_seconds": 1},
                     WEB | {"timeout_seconds": True}, WEB | {"actions": ["restart"]},
                     WEB | {"runtime": "shell"}, WEB | {"log_lines": 1}, SYSTEM | {"log_lines": 41},
                     SYSTEM | {"actions": ["restart", "restart"]}, SYSTEM | {"actions": ["exec"]},
                     SYSTEM | {"argv": ["systemctl"]}, SYSTEM | {"name": "bad\nlabel"}):
            with self.subTest(item=item), self.assertRaises(ValueError):
                svc.validate_service(item)

    def test_endpoint_validation_without_dns(self):
        invalid = (
            "file:///etc/passwd", "https://api.invalid?key=abc", "https://api.invalid/..",
            "http://api.invalid#fragment", "https://foo:secret@api.invalid", "http://foo\\@api.invalid",
            "https://127.1", "http://2130706433/", "http://0x7f000001", "http://169.254.169.254/",
            "http://[::ffff:127.0.0.1]", "http://[fe80::123]", "http://[::1]foo",
            "http://foo.invalid/%2e%2e", "http://x.invalid:65536", "https://x.invalid:0",
            "https://x.invalid\r\nAuthorization:secret", "https://x.invalid//extra", "https://0.0.0.0",
        )
        for url in invalid:
            with self.subTest(url=url), self.assertRaises(ValueError):
                svc.validate_service(WEB | {"health_url": url})
        for url in ("http://[::1]:8123/health", "https://demo.example.org", "http://localhost/status"):
            self.assertEqual(svc.validate_service(WEB | {"health_url": url})["health_url"], url)
        self.dns.assert_not_called()

    def test_single_get_never_forwards_redirects_credentials_or_response(self):
        sock = self.wire(302)
        with patch.dict(os.environ, {"HTTP_PROXY": "http://private.invalid", "WARDEN_AVALON_TOKEN": "private"}):
            result = svc.probe(WEB, {}, now=NOW)
        self.assertEqual(result["evidence"]["http_status"], 302)
        self.assertEqual(result["evidence"]["http_result"], "redirect_blocked")
        self.assertGreaterEqual(result["evidence"]["latency_ms"], 0)
        self.assertNotIn("private", json.dumps(result))
        self.socket.assert_called_once()
        sock.connect.assert_called_once_with(("127.0.0.1", 8080))
        headers = sock.sendall.call_args.args[0]
        self.assertIn(b"GET /health HTTP/1.1", headers)
        self.assertNotIn(b"Authorization", headers)

    def test_dns_rebinding_guard_and_tls_name(self):
        web = WEB | {"health_url": "https://api.example.org/alive"}
        answer = (svc.socket.AF_INET, 1, 6, "", ("1.1.1.1", 443))
        self.dns.side_effect = None
        self.dns.return_value = [answer, (*answer[:4], ("127.0.0.1", 443))]
        self.assertEqual(svc.probe(web, {}, now=NOW)["status"], "suspect")
        self.socket.assert_not_called()
        self.dns.reset_mock()
        self.dns.return_value = [answer]
        sock = self.wire(204)
        with patch.object(svc.ssl, "SSLContext") as tls:
            tls.return_value.wrap_socket.return_value = sock
            self.assertEqual(svc.probe(web, {}, now=NOW)["status"], "healthy")
            tls.assert_called_once_with(svc.ssl.PROTOCOL_TLS_CLIENT)
            tls.return_value.load_default_certs.assert_called_once()
            tls.return_value.wrap_socket.assert_called_once_with(sock, server_hostname="api.example.org")
        sock.connect.assert_called_once_with(("1.1.1.1", 443))
        self.dns.assert_called_once()

    def test_three_failures_two_successes_with_only_one_transition_each(self):
        samples = []
        with patch.object(svc, "request_status", side_effect=[503, 503, TimeoutError("private"), 503, 200, 204, 204]):
            previous = {}
            for index in range(7):
                item = svc.probe(WEB, previous, now=NOW + timedelta(minutes=index))
                samples.append(item)
                previous = item["state"]
        self.assertEqual([s["status"] for s in samples],
                         ["suspect", "suspect", "incident", "incident", "recovering", "healthy", "healthy"])
        self.assertEqual([s["transition"] for s in samples],
                         ["none", "none", "opened", "none", "none", "recovered", "none"])
        self.assertNotIn("private", json.dumps(samples))
        self.assertEqual(samples[0]["fingerprint"], samples[1]["fingerprint"])
        self.assertNotEqual(samples[0]["fingerprint"], samples[2]["fingerprint"])

    def test_missing_runtime_never_recovers_incident(self):
        with patch.object(svc, "_run", side_effect=OSError("private")), patch.object(svc, "request_status", return_value=200):
            data = svc.probe(WEB | SYSTEM, {"incident": True, "successes": 1}, now=NOW)
        self.assertEqual((data["status"], data["transition"]), ("unknown", "none"))
        self.assertTrue(data["state"]["incident"])
        self.assertEqual(data["state"]["successes"], 0)
        self.assertNotIn("private", json.dumps(data))

    def test_subprocess_cap_and_fixed_environment_without_launching_a_process(self):
        self.child.side_effect = None
        child = self.child.return_value
        child.poll.return_value = None
        with (patch.object(svc.sys, "platform", "linux"), patch.object(svc.selectors, "DefaultSelector") as selector,
              patch.object(svc.os, "killpg", create=True) as stop, patch.object(svc.os, "read") as read):
            selector.return_value.__enter__.return_value.select.return_value = [object()]
            read.return_value = b"x" * 4096
            with self.assertRaises(ValueError):
                svc._run(("/fixture",), payload=b"{}")
            self.assertEqual(read.call_count, 17)
            self.assertFalse(self.child.call_args.kwargs["shell"])
            self.assertEqual(self.child.call_args.kwargs["cwd"], "/")
            self.assertEqual(set(self.child.call_args.kwargs["env"]), {"LANG", "PATH", "HOME", "SYSTEMD_PAGER"})
            stop.assert_called_once_with(child.pid, 9)

    def test_operator_reply_cannot_smuggle_raw_logs(self):
        reply = dict(runtime_fingerprint=CID, running=True, runtime_status="active",
                     logs_status="ok", logs=["ERROR · private"])
        with patch.object(svc, "_run", return_value=json.dumps(reply).encode()):
            result = svc.probe(SYSTEM, {}, now=NOW)
        self.assertEqual(result["status"], "unknown")
        self.assertNotIn("private", json.dumps(result))


class OperatorTests(Offline):
    def setUp(self):
        super().setUp()
        self.policy = {"api": RULE}
        self.commands, self.requests = [], []
        self.responses = []

        def run(argv, *, payload=None, **kwargs):
            if payload:
                self.assertEqual(argv[:-1], ("/usr/bin/sudo", "-n", "--", "/usr/bin/python3",
                                             "-I", "-S", svc._HELPER))
                self.assertIn(argv[-1], ("--observe", "--apply"))
                self.requests.append((argv[-1], payload))
                reply = svc._operator(self.policy, svc._json(payload), apply=argv[-1] == "--apply")
                return json.dumps(reply).encode()
            self.commands.append(argv)
            result = self.responses.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

        self.enterContext(patch.object(svc, "_run", side_effect=run))

    def test_logs_are_bounded_diagnostic_labels_only(self):
        self.responses = [STATUS, b"first\nERROR connection refused password=private\nBearer private\n"]
        result = svc.probe(SYSTEM, {}, now=NOW)
        self.assertEqual(result["evidence"]["logs"], ["ERROR · 连接被拒绝", "LOG · 内容已隐藏"])
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(self.commands[1][-4:], ("--lines", "2", "--unit", "api.service"))
        self.assertNotIn("service", self.requests[0][1].decode())
        self.responses = [STATUS, TimeoutError()]
        sample = svc.probe(SYSTEM, {}, now=NOW)
        self.assertEqual(sample["evidence"]["logs_status"], "unavailable")
        self.assertEqual(sample["status"], "healthy")

    def test_denied_or_invalid_requests_never_invoke_service(self):
        with self.assertRaises(ValueError):
            svc.propose_action(SYSTEM, "rm")
        with self.assertRaises(ValueError):
            svc.execute_action(SYSTEM, "restart", "")
        for rule in (RULE | {"unit": "*.service"}, RULE | {"unit": "--all.service"},
                     RULE | {"actions": {"restart": "yes"}}, RULE | {"actions": {}},
                     RULE | {"command": "run"}, RULE | {"runtime": "docker"}):
            self.policy = {"api": rule}
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                svc.propose_action(SYSTEM, "restart")
        self.assertEqual(self.commands, [])
        request = svc._json(self.requests[0][1])
        with self.assertRaises(ValueError):
            svc._operator({"api": RULE}, request | {"args": []}, apply=False)
        with self.assertRaises(ValueError):
            svc._operator({"api": RULE}, request | {"fingerprint": CID}, apply=False)
        with self.assertRaises(ValueError):
            svc._operator({"api": RULE}, request, apply=True)
        with self.assertRaises(ValueError):
            svc._json(b'{"api":{}, "api":{}}')

    def test_unchanged_restart_and_new_instance_or_scope_refused(self):
        self.responses = [STATUS, STATUS.replace(b"MainPID=42", b"MainPID=43"), STATUS, STATUS, b""]
        proposal = svc.propose_action(SYSTEM, "restart")
        self.assertEqual(self.requests[0][0], "--observe")
        self.assertFalse(svc.execute_action(SYSTEM, "restart", proposal["fingerprint"])["ok"])
        self.assertFalse(svc.execute_action(SYSTEM | {"name": "different"}, "restart", proposal["fingerprint"])["ok"])
        self.assertTrue(svc.execute_action(SYSTEM, "restart", proposal["fingerprint"])["ok"])
        self.assertEqual([argv for argv in self.commands if "restart" in argv],
                         [("/usr/bin/systemctl", "restart", "--", "api.service")])

    def test_preset_only_when_file_digest_matches_and_never_with_arguments(self):
        spec = SYSTEM | {"actions": ["deploy", "rollback"]}
        preset = hashlib.sha256(b"reviewed").hexdigest()
        self.policy = {"api": RULE | {"actions": {"deploy": preset, "rollback": preset}}}
        self.responses = [STATUS, STATUS, STATUS, STATUS, b""]
        with patch.object(svc, "_trusted_file") as trusted:
            path = trusted.return_value
            path.stat.return_value.st_mode = 0o700
            path.stat.return_value.st_size = 8
            path.read_bytes.side_effect = [b"reviewed", b"changed", b"reviewed", b"reviewed"]
            proposal = svc.propose_action(spec, "deploy")
            trusted.assert_called_once_with(svc._PRESETS + "/api.deploy")
            fingerprint = proposal["fingerprint"]
            self.assertFalse(svc.execute_action(spec, "deploy", fingerprint)["ok"])
            self.assertFalse(svc.execute_action(spec, "rollback", fingerprint)["ok"])
            self.assertTrue(svc.execute_action(spec, "deploy", fingerprint)["ok"])
            self.assertEqual(self.commands[-1], (str(path),))

    def test_compose_uses_exact_labels_and_container_id_without_loading_project(self):
        spec = SYSTEM | {"runtime": "compose"}
        self.policy = {"api": {"runtime": "compose", "project": "demo", "service": "api", "log_lines": 2}}
        self.responses = [CID.encode(), f"{CONTAINER} demo api".encode(), b"INFO started"]
        result = svc.probe(spec, {}, now=NOW)
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(self.commands[-1][-4:], ("logs", "--tail", "2", CID))
        self.assertIn("label=com.docker.compose.project=demo", self.commands[0])
        self.assertIn("label=com.docker.compose.service=api", self.commands[0])
        self.assertNotIn("compose", self.commands[0])
        for replies in ([f"{CID}\n{CID}".encode()], [CID.encode(), f"{CONTAINER} demo other".encode()]):
            self.responses = replies
            self.assertEqual(svc.probe(spec, {}, now=NOW)["status"], "unknown")

    def test_docker_health_and_unconfirmed_action(self):
        spec = SYSTEM | {"runtime": "docker", "log_lines": 0}
        self.policy = {"api": {"runtime": "docker", "container": "demo-api-1", "actions": {"restart": True}}}
        unhealthy = CONTAINER.replace("healthy", "unhealthy").encode()
        self.responses = [unhealthy, unhealthy, unhealthy, TimeoutError("private")]
        self.assertEqual(svc.probe(spec, {}, now=NOW)["status"], "suspect")
        proposal = svc.propose_action(spec, "restart")
        result = svc.execute_action(spec, "restart", proposal["fingerprint"])
        self.assertTrue(result["uncertain"])
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(self.commands[-1], (*svc._DOCKER, "container", "restart", CID))

    def test_symlink_or_writable_ancestor_denied(self):
        with patch.object(svc, "Path") as make:
            path, parent = make.return_value, MagicMock()
            path.parts = ("/", "etc", "fixture")
            path.parents = [parent]
            for item in (parent, path):
                item.lstat.return_value.st_uid = 0
            parent.lstat.return_value.st_mode = stat.S_IFDIR | 0o755
            path.lstat.return_value.st_mode = stat.S_IFREG | 0o600
            self.assertIs(svc._trusted_file("fixture"), path)
            for item, mode in ((path, stat.S_IFLNK | 0o600), (parent, stat.S_IFDIR | 0o777)):
                with patch.object(item.lstat.return_value, "st_mode", mode), self.assertRaises(ValueError):
                    svc._trusted_file("fixture")


class NoticeTests(Offline):
    def test_status_is_specific_and_failed_request_never_leaks_the_bearer(self):
        data = json.loads(notify._payload(EVENT))
        self.assertIn("demo / api", data["text"])
        self.assertIn("已批准", data["text"])
        with (patch.dict(os.environ, {"WARDEN_AVALON_TOKEN": "dedicated-secret"}),
              patch.object(notify, "request_status", side_effect=OSError("dedicated-secret")) as post):
            result = notify.send_notice(AVALON, EVENT)
        self.assertFalse(result["ok"])
        self.assertNotIn("dedicated-secret", json.dumps(result))
        self.assertEqual(post.call_count, 1)

    def test_invalid_or_disabled_notification_and_missing_dedicated_token(self):
        for item in (AVALON | {"thread_id": "../x"}, AVALON | {"token": "secret"},
                     AVALON | {"base_url": "http://example.org"}, AVALON | {"enabled": 1},
                     AVALON | {"base_url": "https://example.org/other"}, AVALON | {"thread_id": True}):
            with self.assertRaises(ValueError):
                notify.validate_avalon(item)
        with patch.dict(os.environ, {"AVALON_TOKEN": "private"}, clear=True):
            self.assertFalse(notify.send_notice({}, EVENT)["ok"])
            self.assertFalse(notify.send_notice(AVALON, EVENT)["ok"])
            os.environ["WARDEN_AVALON_TOKEN"] = "invalid\nheader"
            self.assertFalse(notify.send_notice(AVALON, EVENT)["ok"])
            os.environ["WARDEN_AVALON_TOKEN"] = "valid"
            self.assertFalse(notify.send_notice(AVALON, EVENT | {"job_id": "raw text"})["ok"])
        self.socket.assert_not_called()

    def test_idempotent_minimal_payload_ack_and_no_redirect_or_retry(self):
        event = EVENT | {"status": "private", "kind": "private", "body": "private", "logs": "private"}
        payloads = []
        with patch.dict(os.environ, {"WARDEN_AVALON_TOKEN": "dedicated-secret"}):
            for code in (200, 201, 302, 401, 403, 409, 429, 500):
                sock = self.wire(code)
                sock.reset_mock()
                result = notify.send_notice(AVALON, event)
                self.assertEqual(result["ok"], code == 200)
                self.assertNotIn("dedicated-secret", json.dumps(result))
                sock.connect.assert_called_once_with(("127.0.0.1", 54321))
                headers, body = [call.args[0] for call in sock.sendall.call_args_list]
                self.assertIn(b"POST /api/threads/123/messages HTTP/1.1", headers)
                self.assertIn(b"Authorization: Bearer dedicated-secret", headers)
                payloads.append(body)
        self.assertEqual(len(set(payloads)), 1)
        data = json.loads(payloads[0])
        self.assertEqual(set(data), {"text", "key"})
        self.assertEqual(data["key"], EVENT["key"])
        self.assertNotIn("private", data["text"])
        self.assertNotIn("dedicated-secret", data["text"])


if __name__ == "__main__":
    unittest.main()
