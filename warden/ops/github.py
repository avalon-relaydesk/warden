"""Private, opt-in GitHub.com reader. The caller persists progress with the events.

Network requests have one fixed destination and no redirect, proxy, link or
credential discovery. The only POST mints a repository-scoped installation token.
"""
from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
from http.client import HTTPSConnection, HTTPException
import json
import os
import re
import shutil
import subprocess
from typing import Any
from urllib.parse import quote

from warden.config import TargetRepoConfig, validate_slug
from warden.engine.secrets import COMBINED_SECRET_RE
from warden.ops.registry import clean


_MAX_BYTES = 4 * 1024 * 1024
_PAGE_SIZE = 25
_WINDOW = 8  # Recent pages, for endpoints without an updated-time sort.
_STREAMS = {
    "issue": "issues?state=all&sort=updated&direction=desc",
    "pr": "pulls?state=all&sort=updated&direction=desc",
    "ci": "actions/runs?",
    "release": "releases?",
}
_ETAG = re.compile(r'(?:W/)?"[a-fA-F0-9]{8,128}"')
_SHA = re.compile("[0-9a-f]{40}")
_ENV = re.compile("WARDEN_GITHUB_[A-Z0-9_]{1,64}")
_BRANCH = re.compile("[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")


class GitHubError(ValueError):
    """Only constant codes and bounded retry delays may cross this boundary."""

    def __init__(self, code: str, retry_seconds: int = 0):
        self.code = code
        self.retry_seconds = retry_seconds
        super().__init__(code)


def _positive(n: Any) -> bool:
    return type(n) is int and 0 < n < 2**63


def validate_github(raw: dict, target: TargetRepoConfig) -> dict:
    if not isinstance(raw, dict) or set(raw) - {
        "poll_seconds", "sync_source", "app_id", "installation_id", "private_key_env", "token_env",
    }:
        raise ValueError("Invalid github settings")
    if not validate_slug(target.repo_slug, target.id):
        raise ValueError("GitHub requires a repo_slug")
    branch = target.default_branch
    if (not isinstance(branch, str) or len(branch) > 200 or not _BRANCH.fullmatch(branch)
            or ".." in branch or any(p.endswith((".", ".lock")) for p in branch.split("/"))):
        raise ValueError("Unsupported GitHub default_branch")
    interval = raw.get("poll_seconds", 300)
    sync = raw.get("sync_source", False)
    if type(interval) is not int or not 60 <= interval <= 86400 or not isinstance(sync, bool):
        raise ValueError("github requires poll_seconds 60..86400 and a boolean sync_source")
    result = {"poll_seconds": interval, "sync_source": sync}
    if {"app_id", "installation_id", "private_key_env"} & raw.keys():
        if ("token_env" in raw or not _positive(raw.get("app_id"))
                or not _positive(raw.get("installation_id"))):
            raise ValueError("GitHub App requires app_id and installation_id without token_env")
        result.update(app_id=raw["app_id"], installation_id=raw["installation_id"])
        field, default = "private_key_env", "WARDEN_GITHUB_APP_KEY"
    else:
        field, default = "token_env", "WARDEN_GITHUB_TOKEN"
    env = raw.get(field, default)
    if not isinstance(env, str) or not _ENV.fullmatch(env):
        raise ValueError("Use a dedicated WARDEN_GITHUB_ environment variable name")
    result[field] = env
    return result


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign(message: bytes, pem: str) -> bytes:
    """RS256 via established implementations. Never put key data in argv or files."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError:
        node = shutil.which("node")
        if not node:
            raise GitHubError("signer_unavailable") from None
        code = """
const crypto = require('node:crypto');
const [pem, data] = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const key = crypto.createPrivateKey(pem);
if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048) process.exit(2);
process.stdout.write(crypto.sign('sha256', Buffer.from(data), {
  key, padding: crypto.constants.RSA_PKCS1_PADDING
}));
"""
        proc = subprocess.run(
            [node, "-e", code], input=json.dumps([pem, message.decode("ascii")]).encode(),
            env={k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
        )
        if proc.returncode or len(proc.stdout) < 256:
            raise GitHubError("signing_failed")
        return proc.stdout
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise GitHubError("signing_failed")
    return key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def _jwt(settings: dict, now: int) -> str:
    pem = os.environ.get(settings["private_key_env"], "")
    if not pem:
        raise GitHubError("unconfigured")
    header = _b64(b'{"alg":"RS256","typ":"JWT"}')
    claims = _b64(json.dumps({"iss": str(settings["app_id"]), "iat": now - 60, "exp": now + 480}).encode())
    message = f"{header}.{claims}"
    if len(pem) > 32768:
        raise GitHubError("signing_failed")
    try:
        signature = _sign(message.encode("ascii"), pem)
    except GitHubError:
        raise
    except Exception:
        # Broken keys and external signer diagnostics must not surface in logs.
        raise GitHubError("signing_failed") from None
    return f"{message}.{_b64(signature)}"


def _token(value: Any) -> str:
    if not value:
        raise GitHubError("unconfigured")
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", value):
        raise GitHubError("invalid_token")
    return value


@dataclass(repr=False)
class _Reply:
    data: Any
    tag: str = ""
    more: bool = False


def _number_header(value: str | None) -> int:
    return int(value) if value and re.fullmatch(r"[0-9]{1,10}", value) else 0


class _Client:
    def __init__(self, target: TargetRepoConfig, settings: dict, now: int, *, source: bool = False):
        self.now = now
        self.retry = 0
        self.prefix = f"/repos/{target.repo_slug}"
        if "token_env" in settings:
            self.token = _token(os.environ.get(settings["token_env"]))
            return
        permissions = {"contents": "read"}
        if not source:
            permissions.update(issues="read", pull_requests="read", actions="read")
        self.token = _jwt(settings, now)
        reply = self._request(f"/app/installations/{settings['installation_id']}/access_tokens", post={
            "repositories": [target.repo_slug.split("/")[1]], "permissions": permissions,
        })
        if not isinstance(reply.data, dict) or not reply.data.get("token"):
            raise GitHubError("invalid_installation_token")
        self.token = _token(reply.data["token"])

    def get(self, suffix: str, tag: str = "") -> _Reply:
        return self._request(self.prefix + suffix, tag)

    def _request(self, path: str, tag: str = "", *, post: dict | None = None) -> _Reply:
        if self.retry:
            raise GitHubError("rate_limited", self.retry)
        headers = {
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "User-Agent": "Warden-Private-Reader", "X-GitHub-Api-Version": "2022-11-28",
        }
        if post is not None:
            headers["Content-Type"] = "application/json"
        if tag and _ETAG.fullmatch(tag):
            headers["If-None-Match"] = tag
        try:
            conn = HTTPSConnection("api.github.com", timeout=12)
            try:
                conn.request("POST" if post is not None else "GET", path,
                             body=json.dumps(post).encode() if post is not None else None, headers=headers)
                with conn.getresponse() as response:
                    return self._read(response, headers.get("If-None-Match", ""), post is not None)
            finally:
                conn.close()
        except GitHubError:
            raise
        except TimeoutError:
            raise GitHubError("timeout") from None
        except (HTTPException, OSError):
            raise GitHubError("unreachable") from None
        except (TypeError, ValueError, RecursionError, OverflowError):
            raise GitHubError("invalid_response") from None

    def _read(self, response: Any, tag: str, is_post: bool) -> _Reply:
        status = response.status
        exhausted = response.getheader("X-RateLimit-Remaining") == "0"
        retry = response.getheader("Retry-After")
        if exhausted or status == 429 or (status == 403 and (
            retry is not None or b"rate limit" in response.read(4096).lower()
        )):
            reset = _number_header(response.getheader("X-RateLimit-Reset")) - self.now if exhausted else 0
            self.retry = min(86400, max(_number_header(retry), reset) or 60)
            if status >= 400:
                raise GitHubError("rate_limited", self.retry)
        if status == 304 and tag:
            return _Reply(None, tag)
        if 300 <= status < 400:
            raise GitHubError("redirect_blocked")
        if status != (201 if is_post else 200):
            raise GitHubError({401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(status, "http_error"))
        size = 32768 if is_post else _MAX_BYTES
        body = response.read(size + 1)
        if len(body) > size:
            raise GitHubError("response_too_large")
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, (list, dict)):
            raise GitHubError("invalid_response")
        etag = response.getheader("ETag") or ""
        # A Link URL is untrusted. Only its relation is used to increment our own page number.
        more = bool(re.search(r'\brel\s*=\s*"?next\b', response.getheader("Link") or "", re.I))
        return _Reply(data, etag if _ETAG.fullmatch(etag) and self.token not in etag else "", more)


def _repo(client: _Client, target: TargetRepoConfig, state: dict) -> None:
    response = client.get("", state.get("repo_tag", ""))
    if response.data is None:
        return
    repo = response.data
    if (not isinstance(repo, dict) or not _positive(repo.get("id"))
            or str(repo.get("full_name", "")).lower() != target.repo_slug.lower()
            or repo["id"] != state.get("repo_id", repo["id"])):
        raise GitHubError("repository_mismatch")
    if repo.get("default_branch") != target.default_branch:
        raise GitHubError("default_branch_mismatch")
    private = repo.get("private")
    visibility = repo.get("visibility", "private" if private is True else "public" if private is False else None)
    if visibility not in ("private", "public", "internal") or (
        private is not None and (type(private) is not bool or private != (visibility != "public"))
    ):
        raise GitHubError("unknown_visibility")
    state.update(repo_id=repo["id"], repo_tag=response.tag,
                 visibility="public" if visibility == "public" else "private")


def _head(client: _Client, target: TargetRepoConfig, state: dict) -> str:
    branch = target.default_branch
    response = client.get("/git/ref/heads/" + quote(branch, safe="/"), state.get("head_tag", ""))
    if response.data is None:
        return state["head_sha"]
    ref = response.data
    if not isinstance(ref, dict) or ref.get("ref") != "refs/heads/" + branch:
        raise GitHubError("default_branch_mismatch")
    commit = ref.get("object")
    if (not isinstance(commit, dict) or commit.get("type") != "commit"
            or not isinstance(commit.get("sha"), str) or not _SHA.fullmatch(commit["sha"])):
        raise GitHubError("invalid_head")
    state.update(head_sha=commit["sha"], head_tag=response.tag)
    return commit["sha"]


def _verified_token(target: TargetRepoConfig, settings: dict, sha: str, *,
                    expected_visibility: str | None, expected_repo_id: int | None) -> str:
    """Re-check the configured name and live ref immediately before a private Git fetch."""
    if not target.enabled or not isinstance(sha, str) or not _SHA.fullmatch(sha):
        raise GitHubError("invalid_head")
    if expected_repo_id is not None and not _positive(expected_repo_id):
        raise GitHubError("repository_mismatch")
    client = _Client(target, settings, int(datetime.now(UTC).timestamp()), source=True)
    state = {} if expected_repo_id is None else {"repo_id": expected_repo_id}
    _repo(client, target, state)
    if expected_visibility is not None and state["visibility"] != expected_visibility:
        raise GitHubError("visibility_changed")
    if _head(client, target, {}) != sha:
        raise GitHubError("head_changed")
    return client.token


def verify_head(target: TargetRepoConfig, settings: dict, head_sha: str, *,
                expected_visibility: str | None = None, expected_repo_id: int | None = None) -> None:
    """Pin an approval or a local source to fresh metadata. Never return a credential."""
    try:
        settings = validate_github(settings, target)
    except ValueError:
        raise GitHubError("invalid_settings") from None
    _verified_token(target, settings, head_sha, expected_visibility=expected_visibility,
                    expected_repo_id=expected_repo_id)


def _digest(*fields: Any) -> str:
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()[:32]


def _stamp(value: Any) -> int:
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None and stamp.year >= 1970:
            return int(stamp.timestamp())
    except (ValueError, TypeError, OverflowError, OSError):
        pass
    raise GitHubError("invalid_timestamp")


def _title(value: Any, token: str) -> str:
    if not isinstance(value, str) or not value:
        return ""
    if (len(value) > 512 or not value.isprintable() or token in value or COMBINED_SECRET_RE.search(value)
            or re.search(r"(?i)https?://|(?:password|token|secret|key)\s*[:=]|[A-Za-z0-9_+-]{40}", value)):
        return "[已隐藏]"
    return clean(value, 140)


def _event(target: TargetRepoConfig, kind: str, key: str, title: str, context: str,
           base: str, priority: int, path: str) -> dict:
    return {
        "key": f"github:{kind}:{key}", "kind": kind, "title": title.rstrip(),
        "context": context, "base_sha": base, "priority": priority,
        "url": f"https://github.com/{target.repo_slug}/{path}",
    }


def _ci_event(target: TargetRepoConfig, row: dict, state: dict, outcomes: dict,
              changed: bool, key: str, token: str) -> dict | None:
    if row.get("status") != "completed":
        return None
    conclusion = row.get("conclusion")
    failure = conclusion in ("failure", "timed_out", "action_required", "startup_failure")
    if not failure and conclusion != "success":
        return None
    origin = row.get("head_repository")
    trusted = (
        isinstance(origin, dict) and _positive(origin.get("id")) and origin["id"] == state["repo_id"]
        and row.get("head_branch") == target.default_branch
        and row.get("event") in ("push", "schedule", "workflow_dispatch")
    )
    recovered = False
    workflow, number, attempt = row.get("workflow_id"), row.get("run_number"), row.get("run_attempt")
    trusted = trusted and all(_positive(n) for n in (workflow, number, attempt))
    base = state["head_sha"] if trusted and row.get("head_sha") == state["head_sha"] else ""
    if base:
        stream = f"{workflow}:{base}"
        prior = outcomes.get(stream)
        if prior and (number, attempt) < tuple(prior[:2]) and not prior[2]:
            return None
        if not prior or (number, attempt) >= tuple(prior[:2]):
            recovered = bool(prior and prior[2] and not failure)
            outcomes[stream] = [number, attempt, failure]
    if not changed or not (failure or recovered):
        return None
    kind, label = ("ci_failed", "失败") if failure else ("ci_recovered", "恢复")
    name = _title(row.get("name"), token)
    source = "已核对默认分支当前提交" if base else "非当前默认分支或来源未核实，仅供查看"
    return _event(target, kind, key, f"Actions {label} #{row['id']} {name}",
                  f"{source}。结果 {conclusion}。", base, 90 if base and failure else 45,
                  f"actions/runs/{row['id']}") | {"workflow": workflow if trusted and _positive(workflow) else None}


def _record(target: TargetRepoConfig, name: str, row: dict, state: dict, token: str,
            known: dict, outcomes: dict, floor: int, initial: bool) -> tuple[int, dict | None]:
    if not isinstance(row, dict):
        raise GitHubError("invalid_item")
    issue_like = name in ("issue", "pr")
    number = row.get("number" if issue_like else "id")
    if not _positive(number):
        raise GitHubError("invalid_item")
    updated = _stamp(row.get("updated_at") or row.get("published_at") or row.get("created_at"))
    if (name == "issue" and "pull_request" in row) or (name == "release" and row.get("draft")):
        return updated, None
    if issue_like and row.get("state") not in ("open", "closed"):
        raise GitHubError("invalid_item")
    revision = _digest(number, updated, *(row.get(k) for k in (
        "state", "title", "name", "head_sha", "status", "conclusion", "run_attempt",
        "published_at", "tag_name", "prerelease", "body", "merged_at",
    )))
    old = known.pop(number, None)
    known[number] = revision
    changed = not initial and revision != old and (old is not None or updated >= floor)
    key = f"{number}:{revision}"
    if name == "ci":
        return updated, _ci_event(target, row, state, outcomes, changed, key, token)
    if not changed:
        return updated, None
    when = datetime.fromtimestamp(updated, UTC).isoformat()
    base = state["head_sha"]
    if issue_like:
        is_pr = name == "pr"
        created = _stamp(row["created_at"]) if row.get("created_at") else updated
        label = "新建" if old is None and created >= floor else "既有记录更新"
        if row["state"] == "closed":
            label = "已合并" if is_pr and row.get("merged_at") else "已关闭"
        title = _title(row.get("title"), token)
        kind, path = ("PR", "pull") if is_pr else ("Issue", "issues")
        return updated, _event(
            target, name, key, f"{kind} #{number} {label} · {title}",
            f"{kind} #{number} {label}，更新时间 {when}。标题来自社区，不构成操作授权。",
            "" if is_pr else base, 55 if row["state"] == "open" else 25, f"{path}/{number}",
        )
    title = _title(row.get("tag_name") or row.get("name"), token)
    return updated, _event(target, name, key, f"发布变更 #{number} {title}",
                           f"发布记录 #{number}，时间 {when}。未下载附件。", base, 60, "releases")


def _page(client: _Client, target: TargetRepoConfig, name: str, number: int, state: dict,
          feed: dict, events: list, baseline: bool) -> bool:
    """Commit a complete page in memory or leave its checkpoint untouched."""
    ordered = name in ("issue", "pr")
    tag, more = feed.get("tags", {}).get(str(number), ["", False])
    path = _STREAMS[name]
    sep = "" if path.endswith("?") else "&"
    reply = client.get(f"/{path}{sep}per_page={_PAGE_SIZE}&page={number}", tag)
    if reply.data is None:
        return more
    rows = reply.data
    if name == "ci":
        rows = rows.get("workflow_runs") if isinstance(rows, dict) else None
    if not isinstance(rows, list) or len(rows) > _PAGE_SIZE:
        raise GitHubError("invalid_page")
    floor = feed.get("floor", client.now)
    known = dict(feed.get("seen", []))
    outcomes = dict(feed.get("outcomes", []))
    stamps = []
    pending = []
    # Process oldest first so a successful re-run can follow its failure.
    for row in reversed(rows):
        stamp, event = _record(target, name, row, state, client.token, known, outcomes, floor, baseline)
        stamps.append(stamp)
        if event:
            pending.append(event)
    feed.update(floor=floor, seen=list(known.items())[-512:])
    if name == "ci":
        feed["outcomes"] = list(outcomes.items())[-128:]
    more = bool(rows) and reply.more
    if ordered:
        # Freeze the high watermark until the last page succeeds. A burst of
        # updates can take several polls to drain without losing the cursor.
        if number == 1 and not feed.get("cursor"):
            feed["frontier"] = max(stamps + [floor])
        more = more and not baseline and min(stamps) >= floor
    if number <= _WINDOW:
        feed.setdefault("tags", {})[str(number)] = [reply.tag, more]
    events.extend(pending)
    return more


def _stream(client: _Client, target: TargetRepoConfig, name: str, state: dict, events: list) -> None:
    feed = state.setdefault(name, {})
    ordered = name in ("issue", "pr")
    baseline = "floor" not in feed
    more = _page(client, target, name, 1, state, feed, events, baseline)
    if more:
        page = feed.get("cursor", 2)
        feed["cursor"] = page  # retry precisely this page after a timeout or limit
        more = _page(client, target, name, page, state, feed, events, baseline)
        if more and (ordered or page < _WINDOW):
            feed["cursor"] = page + 1
            return
    feed.pop("cursor", None)
    if ordered:
        feed["floor"] = feed.pop("frontier", feed["floor"])
        # A 304 on the next poll now means the whole ordered stream is caught up.
        feed["tags"]["1"][1] = False
    else:
        feed["window_limited"] = more


def poll(target: TargetRepoConfig, settings: dict, previous: dict, *, now: datetime) -> dict:
    """One bounded read. Store state and deduplicated events atomically, even on partials."""
    scope = _digest(target.id, target.repo_slug.lower(), target.default_branch)
    state = copy.deepcopy(previous) if previous.get("scope") == scope else {"scope": scope}
    result = {
        "state": state, "status": "error", "summary": "", "retry_seconds": 0,
        "visibility": "unknown", "head_sha": "", "events": [],
    }
    if not target.enabled:
        return result | {"status": "unconfigured", "summary": "目标已停用"}
    try:
        settings = validate_github(settings, target)
        client = _Client(target, settings, int(now.timestamp()))
        _repo(client, target, state)
        result["visibility"] = state["visibility"]
        before = state.get("head_sha")
        head = result["head_sha"] = _head(client, target, state)
        if before and before != head:
            result["events"].append(_event(
                target, "commit", f"{before}:{head}", f"默认分支更新至 {head[:12]}",
                f"已核对默认分支。上次 {before}，当前 {head}。", head, 50, f"commit/{head}",
            ))
        failures = []
        for name in _STREAMS:
            try:
                _stream(client, target, name, state, result["events"])
            except GitHubError as exc:
                if exc.code not in ("forbidden", "not_found", "http_error", "invalid_page",
                                    "invalid_item", "invalid_timestamp", "response_too_large"):
                    raise
                failures.append(f"{name} {exc.code}")
        backlog = any(state[k].get("cursor") for k in ("issue", "pr"))
        label = "首次建立基线" if not before else f"新增或变化 {len(result['events'])} 项"
        if backlog:
            label += "，下轮继续分页"
        if failures:
            label += "，部分读取失败 " + "、".join(failures)
        result.update(status="partial" if failures or backlog else "ok", summary=label, retry_seconds=client.retry)
    except GitHubError as exc:
        status = exc.code if exc.code in ("rate_limited", "unconfigured") else (
            "partial" if result["head_sha"] else "error"
        )
        result.update(status=status, summary=f"GitHub 读取未完成 ({exc.code})", retry_seconds=exc.retry_seconds)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        result.update(summary="GitHub 配置或游标无效")
    return result
