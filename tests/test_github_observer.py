"""Synthetic GitHub responses only. No environment tokens or network connections."""
from dataclasses import replace
from email.message import Message
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib import error, request, response

from warden.config import load_warden_config
from warden.observer import github_observer as gh


def _http_error(status, headers=None):
    return error.HTTPError("https://invalid.example/private", status, "private-message",
                           headers or {}, io.BytesIO(b"private-body"))


class GitHubObserverTests(unittest.TestCase):
    def setUp(self):
        cfg = Path(self.enterContext(tempfile.TemporaryDirectory())) / "fixture.json"
        cfg.write_text(json.dumps({
            "schema_version": 1,
            "targets": [{
                "id": "sample", "repo_slug": "org/sample",
                "maturity": {"tiers": [{"id": "stage_0", "stars": 0}, {"id": "tier_1", "stars": 10}]},
            }],
        }), encoding="utf-8")
        self.target = load_warden_config(cfg).get_target("sample")
        self.meta = {
            "full_name": "Org/Sample", "stargazers_count": 112, "forks_count": 4,
            "open_issues_count": 4, "pushed_at": "2024-01-02T03:04:05Z",
        }
        self.env = self.enterContext(patch.object(gh, "os")).environ
        self.env.get.side_effect = AssertionError("Unexpected environment access")
        self.build = self.enterContext(patch.object(gh.request, "build_opener"))
        self.build.side_effect = AssertionError("Unexpected network transport")

    def collect(self, *responses):
        with patch.object(gh, "_gh_get", side_effect=responses) as get:
            result = gh.collect_github_telemetry(self.target, token="fixture")
            self.assertEqual(get.call_count, len(responses))
            return result

    def test_offline_is_pure_even_for_a_configured_repository(self):
        with patch.object(gh, "datetime") as clock:
            a = gh.offline_telemetry(self.target)
            b = gh.offline_telemetry(self.target)
            clock.now.assert_not_called()
        self.assertEqual(a, b)
        self.assertIsNone(a["checked_at"])
        self.assertEqual(a["status"], "offline")
        self.assertFalse(a["connected"])
        self.assertIsNone(a["queues"])
        self.assertFalse(a["maturity"]["telemetry_connected"])
        self.env.get.assert_not_called()
        self.build.assert_not_called()

    def test_disabled_unregistered_or_invalid_target_stops_before_token_lookup(self):
        for target, expected in (
            (replace(self.target, enabled=False), "disabled"),
            (replace(self.target, repo_slug=""), "missing_repo_slug"),
            (replace(self.target, repo_slug="not-a-slug"), "invalid_repo_slug"),
        ):
            with self.subTest(expected=expected):
                result = gh.collect_github_telemetry(target)
                self.assertFalse(result["connected"])
                self.assertEqual(result["status"], expected)
                self.assertIsNone(result["checked_at"])
        self.env.get.assert_not_called()
        self.build.assert_not_called()

    def test_no_fallback_to_general_purpose_credentials(self):
        self.env.get.side_effect = lambda name, default: "fixture" if name == "GITHUB_TOKEN" else default
        result = gh.collect_github_telemetry(self.target)
        self.assertEqual(result["status"], "missing_token")
        self.env.get.assert_called_once_with("WARDEN_GITHUB_TOKEN", "")
        self.assertEqual(gh.collect_github_telemetry(self.target, token="bad\nvalue")["status"], "invalid_token")
        self.assertEqual(gh.collect_github_telemetry(self.target, token="")["status"], "missing_token")
        self.build.assert_not_called()

    def test_manual_sample_counts_only_observed_fields(self):
        sample = self.collect(
            self.meta,
            [{"number": 1}],
            [
                {"number": 1, "pull_request": {}, "labels": ["triage:new"]},
                {"number": 2, "labels": [{"name": "triage:new"}, {"name": "size:rfc-required"}]},
                {"number": 3, "labels": ["size:rfc-required", "rfc:backlog"]},
                {"number": 4, "labels": []},
            ],
            {"total_count": 3},
        )
        self.assertTrue(sample["complete"])
        self.assertEqual(sample["status"], "ok")
        self.assertEqual(sample["queues"]["open_prs"], 1)
        self.assertEqual(sample["queues"]["open_issues"], 3)
        self.assertEqual(sample["queues"]["active_rfcs"], 1)
        self.assertEqual(sample["queues"]["triage_new_backlog"], 1)
        self.assertIsNone(sample["queues"]["weekly_active_feature_prs"])
        self.assertIsNone(sample["queues"]["overdue_claims"])
        self.assertEqual(sample["actions_health"]["in_progress_runs"], 3)
        self.assertIsNone(sample["actions_health"]["available_slots"])
        self.assertIsNone(sample["actions_health"]["free_tier_concurrency_slots"])
        self.assertIsNone(sample["repo"]["cron_disable_countdown_days"])
        maturity = sample["maturity"]
        self.assertEqual(maturity["observed"]["stars"], 112)
        self.assertTrue(all(v is None for k, v in maturity["observed"].items() if k != "stars"))
        for tier in maturity["tiers"]:
            self.assertTrue(all(signal is None for signal in tier["signals"].values()))
            self.assertEqual(tier["status"], "awaiting_remote_telemetry")

    def test_partial_counters_are_lower_bounds_not_queue_totals(self):
        result = self.collect(
            self.meta,
            [{"number": n + 1} for n in range(50)],
            gh._Page([{"number": 2, "labels": []}], has_next=True),
            {"total_count": 0},
        )
        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["complete"])
        self.assertEqual(result["queues"]["open_prs"], 50)
        self.assertEqual(result["queues"]["open_issues"], 1)
        for endpoint, size in (("pulls", 50), ("issues", 1)):
            info = result["coverage"][endpoint]
            self.assertTrue(info["lower_bound"])
            self.assertEqual(info["limit"], 50)
            self.assertEqual(info["returned"], size)
        self.assertEqual(result["actions_health"]["in_progress_runs"], 0)
        self.assertIn("下限", result["reason"])

    def test_missing_fields_remain_unknown_but_available_evidence_is_preserved(self):
        bad = self.meta | {"stargazers_count": True, "forks_count": -1, "pushed_at": "private-message"}
        result = self.collect(bad, [], [{"number": 1}], {"total_count": "unknown"})
        self.assertTrue(result["partial"])
        self.assertFalse(result["complete"])
        self.assertIsNone(result["repo"]["stars"])
        self.assertIsNone(result["repo"]["forks"])
        self.assertIsNone(result["repo"]["inactive_days"])
        self.assertIsNone(result["actions_health"]["in_progress_runs"])
        self.assertEqual(result["queues"]["open_prs"], 0)
        self.assertEqual(result["queues"]["open_issues"], 1)
        self.assertIsNone(result["queues"]["triage_new_backlog"])
        self.assertIsNone(result["queues"]["active_rfcs"])
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual([e["endpoint"] for e in result["errors"]], ["repo", "issues", "actions"])

    def test_failures_are_classified_without_echoing_url_body_token_or_exception(self):
        for exc, status in (
            (_http_error(401), "unauthorized"),
            (_http_error(403), "forbidden"),
            (_http_error(404), "not_found"),
            (_http_error(429), "rate_limited"),
            (TimeoutError("private-timeout"), "timeout"),
            (error.URLError(TimeoutError("private-timeout")), "timeout"),
            (error.URLError("private-network"), "remote_unreachable"),
            (ValueError("private-message"), "invalid_response"),
            ({"full_name": "other/private"}, "invalid_response"),
        ):
            with self.subTest(status=status):
                result = self.collect(exc)
                self.assertEqual(result["status"], status)
                self.assertFalse(result["connected"])
                self.assertFalse(result["complete"])
                self.assertNotIn("private", json.dumps(result))
                self.assertNotIn("fixture", json.dumps(result))

    def test_rate_limit_stops_subsequent_requests_and_preserves_earlier_counts(self):
        limited = _http_error(403, {"X-RateLimit-Remaining": "0", "Retry-After": "30",
                                    "X-RateLimit-Reset": "private-message"})
        result = self.collect(self.meta, [{"number": 7}], limited)
        self.assertTrue(result["connected"])
        self.assertTrue(result["partial"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["errors"][0]["code"], "rate_limited")
        self.assertEqual(result["errors"][0]["retry_after_seconds"], 30)
        self.assertEqual(result["queues"]["open_prs"], 1)
        self.assertIsNone(result["queues"]["open_issues"])
        self.assertEqual(result["coverage"]["actions"]["status"], "not_requested")
        self.assertNotIn("private", json.dumps(result))

    def test_insufficient_endpoint_permission_is_not_complete(self):
        result = self.collect(self.meta, _http_error(403), [], {"total_count": 2})
        self.assertTrue(result["partial"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["coverage"]["pulls"]["status"], "forbidden")
        self.assertIsNone(result["queues"]["open_prs"])
        self.assertEqual(result["queues"]["open_issues"], 0)
        self.assertEqual(result["actions_health"]["in_progress_runs"], 2)

    def test_secondary_limit_with_no_retry_header_never_discloses_body(self):
        limited = error.HTTPError(
            "https://api.github.com/repos/org/sample", 403, "private-message",
            {"X-RateLimit-Remaining": "1500"},
            io.BytesIO(b'{"message":"You have exceeded a secondary rate limit. private-message"}'),
        )
        result = self.collect(self.meta, limited)
        self.assertFalse(result["complete"])
        self.assertEqual(result["errors"][0]["code"], "rate_limited")
        self.assertEqual(result["coverage"]["issues"]["status"], "not_requested")
        self.assertNotIn("private", json.dumps(result))

    def install_transport(self, replies):
        # This opener has no sockets, proxy, redirect follower or default URL transport.
        requests = []

        class Stub(request.BaseHandler):
            def https_open(self, req):
                requests.append(req)
                code, headers, data = replies.pop(0)
                message = Message()
                for k, v in headers.items():
                    message[k] = v
                resp = response.addinfourl(io.BytesIO(json.dumps(data).encode()), message, req.full_url, code)
                resp.msg = "private-message"
                return resp

        def build(handler):
            opener = request.OpenerDirector()
            for item in (handler, Stub(), request.HTTPErrorProcessor(), request.HTTPDefaultErrorHandler()):
                opener.add_handler(item)
            return opener

        self.build.side_effect = build
        return requests

    def test_redirect_is_rejected_by_transport_without_forwarding_credentials(self):
        calls = self.install_transport([(302, {"Location": "https://private.invalid/other"}, {})])
        result = gh.collect_github_telemetry(self.target, token="fixture")
        self.assertEqual(result["status"], "redirect_blocked")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].full_url, "https://api.github.com/repos/org/sample")
        self.assertNotIn("private", json.dumps(result))

    def test_explicit_token_transport_is_only_four_gets_and_ignores_page_urls(self):
        calls = self.install_transport([
            (200, {}, self.meta),
            (200, {"Link": '<https://private.invalid/next>; rel="next"'}, [{"number": 12}]),
            (200, {}, []),
            (200, {}, {"total_count": 0}),
        ])
        self.env.get.side_effect = None
        self.env.get.return_value = "fixture"
        result = gh.collect_github_telemetry(self.target)
        self.env.get.assert_called_once_with("WARDEN_GITHUB_TOKEN", "")
        self.assertEqual(len(calls), 4)
        for req in calls:
            self.assertEqual(req.get_method(), "GET")
            self.assertEqual(req.host, "api.github.com")
            self.assertEqual(req.get_header("Authorization"), "Bearer fixture")
        self.assertTrue(result["coverage"]["pulls"]["lower_bound"])
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("fixture", json.dumps(result))
