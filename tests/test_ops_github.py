"""No GitHub access. All HTTP exchanges, credentials and events are synthetic."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from warden.config import load_warden_config
from warden.ops import git_source, github as gh


SAMPLE = "test-scoped-token"
NOW = datetime(2026, 1, 4, 12, 0, 0, tzinfo=UTC)
OLD = (NOW - timedelta(days=1)).isoformat()
NEW = (NOW + timedelta(minutes=2)).isoformat()
HEAD = "a" * 40
REPO = {"id": 11, "full_name": "Org/Repo", "visibility": "private", "default_branch": "main"}
REF = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": HEAD}}
LINK = {"Link": '<https://elsewhere.invalid/secret>; rel="next"'}


def issue(number, stamp=NEW, **extra):
    return {"number": number, "title": "Bug", "state": "open", "created_at": stamp, "updated_at": stamp, **extra}


def run(number, stamp=NEW, **extra):
    return {
        "id": number, "name": "Tests", "status": "completed", "conclusion": "failure",
        "event": "push", "head_sha": HEAD, "head_branch": "main", "head_repository": {"id": REPO["id"]},
        "updated_at": stamp, "workflow_id": 21, "run_number": number, "run_attempt": 1, **extra,
    }


class Response(io.BytesIO):
    def __init__(self, data, status=200, headers=None):
        self.status = status
        self.headers = headers or {}
        super().__init__(data if isinstance(data, bytes) else json.dumps(data).encode())

    def getheader(self, key):
        return self.headers.get(key)


class FakeAPI:
    """A new connection object is unnecessary. The tested client is sequential."""

    def __init__(self):
        self.requests = []
        self.errors = {}
        self.headers = {}
        self.data = {
            "": REPO, "git/ref/heads/main": REF, "issues": [], "pulls": [],
            "actions/runs": {"workflow_runs": []}, "releases": [],
        }

    def connect(self, host, timeout):
        assert host == "api.github.com" and 0 < timeout <= 15
        return self

    def request(self, method, path, body, headers):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        method, path, body, headers = self.requests[-1]
        if method == "POST":
            assert path == "/app/installations/99/access_tokens"
            return Response({"token": SAMPLE}, 201)
        assert method == "GET" and path.startswith("/repos/org/repo") and body is None
        assert headers["Authorization"] == "Bearer " + SAMPLE
        url = urlsplit(path)
        page = int(parse_qs(url.query).get("page", ["1"])[0])
        key = url.path.removeprefix("/repos/org/repo").strip("/")
        if page != 1:
            key += "/" + str(page)
        if key in self.errors:
            error = self.errors[key]
            if isinstance(error, BaseException):
                raise error
            return Response(*error)
        reply_headers = self.headers.get(key, {})
        if headers.get("If-None-Match") and headers["If-None-Match"] == reply_headers.get("ETag"):
            return Response(b"", 304)
        return Response(self.data[key], headers=reply_headers)

    def close(self):
        pass


def fixture(path):
    config = path / "fixture.json"
    config.write_text(json.dumps({
        "schema_version": 1,
        "targets": [{"id": "sample", "repo_slug": "org/repo", "local_path": str(path / "live")}],
    }), encoding="utf-8")
    return load_warden_config(config).get_target("sample")


class GitHubTests(unittest.TestCase):
    def setUp(self):
        self.target = fixture(Path(self.enterContext(tempfile.TemporaryDirectory())))
        self.enterContext(patch.dict(os.environ, {"WARDEN_GITHUB_TOKEN": SAMPLE}))
        self.api = FakeAPI()
        self.enterContext(patch.object(gh, "HTTPSConnection", self.api.connect))

    def poll(self, previous=None, **settings):
        state = json.loads(json.dumps(previous["state"], sort_keys=True)) if previous else {}
        original = json.dumps(state)
        result = gh.poll(self.target, settings, state, now=NOW)
        self.assertEqual(json.dumps(state), original)
        self.assertNotIn(SAMPLE, json.dumps(result))
        return result

    def test_validation_and_no_ambient_credentials(self):
        self.assertEqual(gh.validate_github({}, self.target), {
            "token_env": "WARDEN_GITHUB_TOKEN", "poll_seconds": 300, "sync_source": False,
        })
        for raw in [
            {"token": SAMPLE}, {"token_env": "GITHUB_TOKEN"}, {"token_env": "OTHER_API_KEY"},
            {"sync_source": 1}, {"poll_seconds": 5}, {"poll_seconds": True},
            {"app_id": True, "installation_id": 123}, {"installation_id": 123},
            {"app_id": 55, "installation_id": 123, "token_env": "WARDEN_GITHUB_TOKEN"},
        ]:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gh.validate_github(raw, self.target)
        for branch in ["-f", "../main", "foo.lock", "refs/pull/*", "a:b", "a%2fb"]:
            with self.assertRaises(ValueError):
                gh.validate_github({}, replace(self.target, default_branch=branch))
        with patch.dict(os.environ, {"GITHUB_TOKEN": SAMPLE}, clear=True):
            self.assertEqual(self.poll()["status"], "unconfigured")
        self.target = replace(self.target, enabled=False)
        self.assertEqual(self.poll()["status"], "unconfigured")
        self.assertFalse(self.api.requests)

    def test_baseline_dedup_recovery_and_content_boundaries(self):
        self.api.data.update(issues=[issue(1, OLD)], pulls=[issue(2, OLD)])
        self.api.data["actions/runs"] = {"workflow_runs": [run(20, OLD)]}
        self.api.data["releases"] = [{"id": 7, "published_at": OLD, "tag_name": "v1.0"}]
        baseline = self.poll()
        self.assertEqual(baseline["status"], "ok")
        self.assertEqual(baseline["visibility"], "private")
        self.assertEqual(baseline["head_sha"], HEAD)
        self.assertFalse(baseline["events"])
        self.api.data["issues"] = [
            issue(4, title="secret=" + SAMPLE, body="NEVER-SAVE-THIS", html_url="https://wrong.invalid"),
            issue(1, created_at=OLD), issue(3, pull_request={}),
        ]
        self.api.data["pulls"] = [issue(3, title="Bearer thisMustNeverAppear", head={"sha": "d" * 40})]
        self.api.data["actions/runs"] = {"workflow_runs": [
            run(23, head_repository={"id": 33}), run(22, event="pull_request_target"),
            run(21), run(20, conclusion="success", run_attempt=2),
        ]}
        self.api.data["releases"][0]["body"] = "NEVER-SAVE-THIS"
        self.api.data["releases"].append({"id": 8, "published_at": NEW, "draft": True})
        update = self.poll(baseline)
        self.assertEqual(update["status"], "ok")
        for private in ("NEVER-SAVE-THIS", "thisMustNeverAppear", "wrong.invalid", "d" * 40):
            self.assertNotIn(private, json.dumps(update))
        events = update["events"]
        self.assertEqual([e["kind"] for e in events],
                         ["issue", "issue", "pr", "ci_recovered", "ci_failed", "ci_failed", "ci_failed", "release"])
        self.assertIn("既有", events[0]["title"])
        self.assertIn("新建", events[1]["title"])
        self.assertIn("隐藏", events[1]["title"])
        self.assertEqual([e["base_sha"] for e in events], [HEAD, HEAD, "", HEAD, HEAD, "", "", HEAD])
        self.assertFalse(self.poll(update)["events"])
        self.api.data["git/ref/heads/main"] = REF | {"object": {"type": "commit", "sha": "b" * 40}}
        newer = self.poll(update)
        self.assertEqual([e["kind"] for e in newer["events"]], ["commit"])
        self.assertEqual(newer["head_sha"], "b" * 40)
        self.assertEqual(self.poll(update)["events"], newer["events"])

    def test_pagination_rate_limit_and_etag_resume(self):
        baseline = self.poll()
        self.api.headers["issues"] = LINK | {"ETag": 'W/"1234abcd"'}
        self.api.data["issues"] = [issue(3)]
        self.api.errors["issues/2"] = (SAMPLE.encode(), 403, {"X-RateLimit-Remaining": "0",
                                             "X-RateLimit-Reset": str(int(NOW.timestamp()) + 90)})
        limited = self.poll(baseline)
        self.assertEqual(limited["retry_seconds"], 90)
        self.assertEqual(limited["status"], "rate_limited")
        self.assertEqual(len(limited["events"]), 1)
        self.assertIn("page=2", self.api.requests[-1][1])
        self.api.errors.clear()
        self.api.data["issues/2"] = [issue(2)]
        self.api.headers["issues/2"] = LINK
        self.api.data["issues/3"] = [issue(1)]
        partial = self.poll(limited)
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(len(partial["events"]), 1)
        self.assertEqual(partial["state"]["issue"]["cursor"], 3)
        final = self.poll(partial)
        self.assertEqual(final["status"], "ok")
        self.assertEqual(len(final["events"]), 1)
        self.assertFalse(self.poll(final)["events"])
        self.assertTrue(any("If-None-Match" in req[3] for req in self.api.requests))
        self.assertFalse(any("elsewhere.invalid" in req[1] for req in self.api.requests))

    def test_etag_preserves_head_and_failure_keeps_cursor_without_replaying(self):
        self.api.headers = {k: {"ETag": '"0123456789abcdef"'} for k in self.api.data}
        baseline = self.poll()
        self.assertEqual(self.poll(baseline), baseline | {"summary": "新增或变化 0 项"})
        self.api.errors["pulls"] = (b"secret", 403)
        self.api.headers["issues"] = {"ETag": "malicious\r\n" + SAMPLE}
        self.api.data["issues"] = [issue(1)]
        partial = self.poll(baseline)
        self.assertEqual(partial["status"], "partial")
        self.assertEqual(len(partial["events"]), 1)
        self.api.errors.clear()
        self.assertFalse(self.poll(partial)["events"])

    def test_known_identity_and_visibility_must_still_match_at_approval(self):
        pinned = {"expected_repo_id": 11, "expected_visibility": "private"}
        self.assertIsNone(gh.verify_head(self.target, {}, HEAD, **pinned))
        for changed, error in [
            ({"id": 12}, "repository_mismatch"), ({"visibility": "public"}, "visibility_changed"),
            ({"default_branch": "other"}, "default_branch_mismatch"),
        ]:
            self.api.data[""] = REPO | changed
            with self.assertRaisesRegex(gh.GitHubError, error):
                gh.verify_head(self.target, {}, HEAD, **pinned)
        self.api.data[""] = REPO
        with self.assertRaisesRegex(gh.GitHubError, "head_changed"):
            gh.verify_head(self.target, {}, "b" * 40, **pinned)

    def test_initial_backlog_and_late_completion_beyond_first_page(self):
        self.api.headers["actions/runs"] = LINK | {"ETag": '"1234abcd"'}
        self.api.data["actions/runs"] = {"workflow_runs": [run(15, OLD)]}
        self.api.data["actions/runs/2"] = {"workflow_runs": [
            run(14, NOW.isoformat()), run(13, OLD, status="in_progress", conclusion=None),
        ]}
        initial = self.poll()
        self.assertFalse(initial["events"])
        self.api.data["actions/runs/2"]["workflow_runs"][1] = run(13, NEW)
        result = self.poll(initial)
        self.assertEqual([e["kind"] for e in result["events"]], ["ci_failed"])
        self.assertFalse(self.poll(result)["events"])

    def test_ci_failure_older_than_success_and_unidentified_runs_cannot_trigger_repairs(self):
        self.api.headers["actions/runs"] = LINK
        self.api.data["actions/runs"] = {"workflow_runs": [run(47, OLD, conclusion="success")]}
        self.api.data["actions/runs/2"] = {"workflow_runs": [run(46, OLD, status="in_progress", conclusion=None)]}
        baseline = self.poll()
        self.api.data["actions/runs/2"] = {"workflow_runs": [run(46), run(48, workflow_id=None)]}
        result = self.poll(baseline)
        self.assertTrue(result["events"])
        self.assertFalse(any(e["base_sha"] for e in result["events"]))
        self.assertNotIn("#46", str(result["events"]))

    def test_broken_page_does_not_acknowledge_valid_rows(self):
        baseline = self.poll()
        self.api.data["issues"] = [issue(-1), issue(1)]
        partial = self.poll(baseline)
        self.assertEqual(partial["status"], "partial")
        self.assertFalse(partial["events"])
        self.assertEqual(partial["state"]["issue"], baseline["state"]["issue"])
        self.api.data["issues"] = [issue(1)]
        self.assertEqual(len(self.poll(partial)["events"]), 1)

    def test_redacted_errors_and_no_sensitive_fallback(self):
        for returned, expected in [
            ((b"", 302, {"Location": "https://elsewhere.invalid"}), "redirect_blocked"),
            ((SAMPLE.encode(), 401), "unauthorized"), ((b"?", 200), "invalid_response"),
            ((b"secondary rate limit", 403), "rate_limited"),
            ((b"", 429, {"Retry-After": "42"}), "rate_limited"),
            ((b"X" * (gh._MAX_BYTES + 1), 200), "response_too_large"),
            (TimeoutError(SAMPLE), "timeout"), (OSError(SAMPLE), "unreachable"),
        ]:
            with self.subTest(expected=expected):
                self.api.errors[""] = returned
                self.api.requests.clear()
                result = self.poll()
                self.assertIn(expected, result["summary"])
                self.assertEqual(len(self.api.requests), 1)
                self.assertEqual(result["head_sha"], "")
        self.api.errors.clear()
        previous = self.poll()
        for changed in [dict(id=9), dict(full_name="other/repo"), dict(default_branch="other"),
                        dict(visibility="public", private=True)]:
            self.api.data[""] = REPO | changed
            result = self.poll(previous)
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["visibility"], "unknown")
            self.assertEqual(result["head_sha"], "")

    @unittest.skipUnless(shutil.which("node"), "Node used only to make and verify a disposable test key")
    def test_installation_scope_and_real_rs256(self):
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
        pem = subprocess.check_output([
            "node", "-e",
            "process.stdout.write(require('node:crypto').generateKeyPairSync('rsa', {modulusLength:2048})"
            ".privateKey.export({format:'pem',type:'pkcs8'}))",
        ], env=env, timeout=15).decode("ascii")
        with patch.dict(os.environ, {"WARDEN_GITHUB_APP_KEY": pem}):
            result = self.poll(app_id=42, installation_id=99)
        self.assertEqual(result["status"], "ok", result["summary"])
        self.assertNotIn("PRIVATE KEY", json.dumps(result))
        method, _, body, headers = self.api.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(json.loads(body), {
            "repositories": ["repo"], "permissions": {
                "issues": "read", "pull_requests": "read", "contents": "read", "actions": "read",
            },
        })
        token = headers["Authorization"].removeprefix("Bearer ")
        self.assertNotIn(token, json.dumps(result))
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        self.assertEqual(claims["iss"], "42")
        self.assertLessEqual(claims["exp"] - claims["iat"], 600)
        subprocess.run([
            "node", "-e",
            "const [pem, jwt] = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));"
            "const [h,p,s] = jwt.split('.'); const c = require('node:crypto');"
            "if (!c.verify('sha256', Buffer.from(h+'.'+p), c.createPublicKey(pem),"
            "Buffer.from(s,'base64url'))) process.exit(1)",
        ], input=json.dumps([pem, token]).encode(), env=env, timeout=10, check=True)


@unittest.skipUnless(shutil.which("git"), "Git is required for the isolated source fixture")
class GitSourceTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.target = fixture(self.parent)
        self.remote = self.parent / "fixture origin"
        self.root = self.parent / "job"
        self.root.mkdir()
        self.settings = {"sync_source": True}
        self.api = FakeAPI()
        self.enterContext(patch.object(gh, "HTTPSConnection", self.api.connect))
        self.enterContext(patch.dict(os.environ, {
            "WARDEN_GITHUB_TOKEN": SAMPLE, "GIT_TRACE": "1", "GIT_DIR": str(self.parent / "never-use"),
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "protocol.https.allow", "GIT_CONFIG_VALUE_0": "never",
        }))
        self.env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="")
        self.real_run = subprocess.run
        self.fetches = 0
        self.enterContext(patch.object(git_source.subprocess, "run", self.local_only))

    def local_only(self, args, **kwargs):
        """Run real Git with only a local file fixture. No credential reaches the process."""
        env = kwargs["env"]
        self.assertNotIn("GIT_TRACE", env)
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("WARDEN_GITHUB_TOKEN", env)
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertIn("core.hooksPath=" + os.devnull, args)
        self.assertNotIn(SAMPLE, " ".join(args))
        if "fetch" in args:
            self.fetches += 1
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "https")
            self.assertIn("http.followRedirects=false", args)
            self.assertIn("--no-recurse-submodules", args)
            self.assertEqual(args[-2:], ["https://github.com/org/repo.git", "refs/heads/main:refs/heads/source"])
            self.assertEqual(env["GIT_CONFIG_KEY_0"], "http.https://github.com/.extraHeader")
            self.assertEqual(base64.b64decode(env["GIT_CONFIG_VALUE_0"].split()[-1]), b"x-access-token:" + SAMPLE.encode())
            # Git bundle avoids invoking Git for Windows' POSIX shell to run
            # git-upload-pack. The fixture has exactly one commit.
            self.assertIn("--depth=1", args)
            args = [*(a for a in args[:-2] if a != "--depth=1"), str(self.remote / "test.bundle"), args[-1]]
            kwargs["env"] = {k: v for k, v in env.items() if not k.startswith("GIT_CONFIG_")
                             or k in {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"}}
            kwargs["env"]["GIT_ALLOW_PROTOCOL"] = "file"
        else:
            self.assertNotIn("GIT_CONFIG_COUNT", env)
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
        kwargs["stderr"] = subprocess.PIPE
        proc = self.real_run(args, **kwargs)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    def make_remote(self):
        self.remote.mkdir()

        def git(*args):
            return self.real_run(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
                input=b"", env=self.env, cwd=self.remote, timeout=10,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            ).stdout.decode().strip()

        git("init", "--quiet", "--template=", "-b", "main", ".")
        tree = git("mktree")
        sha = git("commit-tree", tree, "-m", "fixture")
        git("update-ref", "refs/heads/main", sha)
        git("bundle", "create", "test.bundle", "refs/heads/main")
        return sha

    def test_bare_detached_source_no_token_or_live_tree_changes(self):
        sha = self.make_remote()
        self.api.data["git/ref/heads/main"] = REF | {"object": {"type": "commit", "sha": sha}}
        live = self.target.local_path
        live.mkdir()
        (live / "note.txt").write_bytes(b"preserve")
        path = git_source.prepare_source(self.target, self.settings, sha, self.root)
        self.assertEqual(path.parent, self.root)
        self.assertEqual(self.fetches, 1)
        self.assertEqual((path / "HEAD").read_text().strip(), sha)
        self.assertTrue((path / "objects").is_dir())
        self.assertFalse((path / "FETCH_HEAD").exists())
        self.assertFalse((path / "hooks").exists())
        self.assertFalse((path / ".git").exists())
        for filename in path.rglob("*"):
            if filename.is_file():
                data = filename.read_bytes()
                self.assertNotIn(SAMPLE.encode(), data)
                self.assertNotIn(base64.b64encode(("x-access-token:" + SAMPLE).encode()), data)
                self.assertNotIn(b"github.com", data)
        self.assertEqual([p.read_bytes() for p in live.iterdir()], [b"preserve"])
        with self.assertRaisesRegex(gh.GitHubError, "source_parent_not_empty"):
            git_source.prepare_source(self.target, self.settings, sha, self.root)
        self.assertEqual((path / "HEAD").read_text().strip(), sha)

    def test_ref_moves_before_or_during_fetch(self):
        self.make_remote()
        with self.assertRaisesRegex(gh.GitHubError, "head_changed"):
            git_source.prepare_source(self.target, self.settings, "b" * 40, self.root)
        self.assertEqual(self.fetches, 0)
        with self.assertRaisesRegex(gh.GitHubError, "head_changed"):
            git_source.prepare_source(self.target, self.settings, HEAD, self.root)
        self.assertEqual(self.fetches, 1)

    def test_fail_closed_before_network_or_git(self):
        self.target.local_path.mkdir()
        for root, settings, sha in [
            (self.root, {}, HEAD), (self.root, self.settings, "main"),
            (self.target.local_path, self.settings, HEAD),
        ]:
            with self.subTest(sha=sha), self.assertRaises(gh.GitHubError):
                git_source.prepare_source(self.target, settings, sha, root)
        self.assertFalse(self.api.requests)
        self.assertEqual(self.fetches, 0)
        self.assertFalse(list(self.root.iterdir()))
