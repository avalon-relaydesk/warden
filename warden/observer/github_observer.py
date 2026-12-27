"""Explicit read-only GitHub samples, separate from deterministic offline summaries."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
import json
import os
import re
from typing import Any
from urllib import error, request

from warden.config import TargetRepoConfig, validate_slug


_PAGE_SIZE = 50
_MAX_RESPONSE = 8 * 1024 * 1024
_REASON = {
    "disabled": "项目已停用，未请求 GitHub。",
    "missing_repo_slug": "项目未登记 GitHub 仓库，仅提供本地观测。",
    "invalid_repo_slug": "仓库名称无效，未请求 GitHub。",
    "offline": "当前为本地视图，尚未手动读取 GitHub。",
    "missing_token": "未配置专用只读 WARDEN_GITHUB_TOKEN，未发出请求。",
    "invalid_token": "专用令牌格式无效，未发出请求。",
    "unauthorized": "GitHub 身份验证失败。",
    "forbidden": "GitHub 拒绝读取，请核对仓库授权。",
    "not_found": "仓库或资源不存在，或当前授权不可见。",
    "rate_limited": "GitHub 限流，本轮已停止请求。",
    "timeout": "读取 GitHub 超时，本轮已停止请求。",
    "redirect_blocked": "GitHub 返回重定向，已停止请求。请核对仓库名称。",
    "remote_unreachable": "无法连接 GitHub。",
    "http_error": "GitHub 接口暂不可用。",
    "invalid_response": "GitHub 返回的数据格式异常。",
    "missing_fields": "观测字段缺失或无效。",
    "partial": "部分指标不可用，请查看各项采集状态。",
    "ok": "已手动读取仓库、开放队列与运行中的工作流。",
}


class _NoRedirect(request.HTTPRedirectHandler):
    """A repository move must be reviewed before credentials are sent again."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class _Page:
    items: list[Any]
    has_next: bool


def _gh_get(path: str, token: str, *, timeout: float = 8.0) -> Any:
    req = request.Request(
        f"https://api.github.com{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Warden-ControlPlane/0.2",
        },
        method="GET",
    )
    with request.build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
        raw = resp.read(_MAX_RESPONSE + 1)
        if len(raw) > _MAX_RESPONSE:
            raise ValueError("Response too large")
        data = json.loads(raw)
        if isinstance(data, list):
            # Inspect the relation only. Do not follow or expose the returned URL.
            return _Page(data, 'rel="next"' in resp.headers.get("Link", ""))
        return data


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def evaluate_maturity_progress(
    target: TargetRepoConfig,
    *,
    stars: int | None,
    cla_contributors: int | None,
    active_participants_90d: int | None,
    self_funded_months: int | None,
) -> dict[str, Any]:
    """A single star count cannot establish retention or an active licensing stage."""
    policy = target.maturity
    tiers = policy.get("tiers")
    thresholds = ("stars", "cla_contributors", "active_aged_participants_90d", "self_funded_months")
    evaluated = []
    for tier in tiers if isinstance(tiers, list) else []:
        if not isinstance(tier, dict):
            continue
        evaluated.append({
            "id": tier.get("id"),
            "label": tier.get("label"),
            "scope": tier.get("scope"),
            "thresholds": {key: _count(tier.get(key)) for key in thresholds},
            "signals": {"A_stars": None, "B_adoption_or_cla": None, "C_sustainability": None},
            "status": "awaiting_remote_telemetry",
        })
    return {
        "end_state_license": policy.get("end_state_license"),
        "declined_licenses": policy.get("declined_licenses", []),
        "single_trunk_only": policy.get("single_trunk_only"),
        "telemetry_connected": False,
        "observed": {
            "stars": stars,
            "star_retention_30d": None,
            "cla_contributors": cla_contributors,
            "active_participants_90d": active_participants_90d,
            "self_funded_months": self_funded_months,
        },
        "tiers": evaluated,
    }


def offline_telemetry(target: TargetRepoConfig) -> dict[str, Any]:
    """Return policy and unknown metrics without reading time, environment or network."""
    status = "offline"
    if not target.enabled:
        status = "disabled"
    elif not target.repo_slug:
        status = "missing_repo_slug"
    else:
        try:
            validate_slug(target.repo_slug, target.id)
        except ValueError:
            status = "invalid_repo_slug"
    return {
        "target_id": target.id, "repo_slug": target.repo_slug,
        "checked_at": None, "data_source": "unconnected_local_only",
        "status": status, "reason": _REASON[status],
        "connected": False, "complete": False, "partial": False,
        "required_permissions": ["metadata:read", "issues:read", "pull_requests:read", "actions:read"],
        "coverage": {}, "errors": [],
        "repo": None, "queues": None, "actions_health": None,
        "maturity": evaluate_maturity_progress(
            target, stars=None, cla_contributors=None, active_participants_90d=None,
            self_funded_months=None,
        ),
    }


def _secondary_limit(exc: error.HTTPError) -> bool:
    # A secondary limit can be a 403 without Retry-After or depleted primary quota.
    try:
        payload = json.loads(exc.read(4096))
    except (ValueError, OSError, HTTPException, RecursionError):
        return False
    message = payload.get("message") if isinstance(payload, dict) else None
    return isinstance(message, str) and "rate limit" in message.casefold()


def _failure(exc: Exception) -> dict[str, Any]:
    """Only report fixed categories and validated numeric metadata to the UI."""
    if isinstance(exc, error.HTTPError):
        try:
            status = exc.code
            headers = {k.lower(): str(v) for k, v in (exc.headers or {}).items()}
            if 300 <= status < 400:
                code = "redirect_blocked"
            elif status == 429 or (status == 403 and (
                headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers or _secondary_limit(exc)
            )):
                code = "rate_limited"
            else:
                code = {401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(status, "http_error")
            result = {"code": code, "http_status": status}
            if code == "rate_limited":
                for header, key in (("retry-after", "retry_after_seconds"), ("x-ratelimit-reset", "reset_epoch")):
                    value = headers.get(header, "")
                    if re.fullmatch(r"[0-9]{1,10}", value):
                        result[key] = int(value)
            return result
        finally:
            exc.close()
    if isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
        return {"code": "timeout"}
    if isinstance(exc, (OSError, HTTPException)):
        return {"code": "remote_unreachable"}
    return {"code": "invalid_response"}


def _repo_fields(raw: Any, slug: str, now: datetime) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(raw, dict) or str(raw.get("full_name", slug)).casefold() != slug.casefold():
        raise ValueError("Unexpected repository response")
    repo = {
        "stars": _count(raw.get("stargazers_count")),
        "forks": _count(raw.get("forks_count")),
        "open_issues_and_prs": _count(raw.get("open_issues_count")),
        "pushed_at": None, "inactive_days": None, "cron_disable_countdown_days": None,
    }
    try:
        stamp = datetime.fromisoformat(str(raw.get("pushed_at")))
        if stamp.tzinfo is not None and stamp <= now:
            repo["pushed_at"] = stamp.astimezone(timezone.utc).isoformat()
            repo["inactive_days"] = (now - stamp).days
    except (ValueError, OverflowError):
        pass
    missing = [field for field in ("stars", "forks", "open_issues_and_prs", "pushed_at") if repo[field] is None]
    return repo, missing


def _queue_fields(endpoint: str, raw: Any, coverage: dict[str, Any]) -> tuple[dict[str, int], list[str]]:
    page = raw if isinstance(raw, _Page) else _Page(raw, False)
    items = page.items
    if not isinstance(items, list) or len(items) > _PAGE_SIZE:
        raise ValueError("Unexpected list response")
    coverage.update(limit=_PAGE_SIZE, returned=len(items), lower_bound=page.has_next or len(items) == _PAGE_SIZE)
    if not all(isinstance(item, dict) and _count(item.get("number")) and item.get("state", "open") == "open"
               for item in items):
        raise ValueError("Missing issue or pull request identifier")
    if endpoint == "pulls":
        return {"open_prs": len(items)}, []
    # GitHub issues include pull requests. Only count issue labels on this page.
    issues = [item for item in items if "pull_request" not in item]
    counts = {"open_issues": len(issues)}
    triage = rfcs = 0
    for issue in issues:
        labels = issue.get("labels")
        if not isinstance(labels, list):
            return counts, ["labels"]
        names = [label.get("name") if isinstance(label, dict) else label for label in labels]
        if not all(isinstance(name, str) and name for name in names):
            return counts, ["labels"]
        triage += "triage:new" in names
        rfcs += "size:rfc-required" in names and "rfc:backlog" not in names
    counts.update(triage_new_backlog=triage, active_rfcs=rfcs)
    return counts, []


def collect_github_telemetry(
    target: TargetRepoConfig, *, token: str | None = None,
) -> dict[str, Any]:
    """Only for an explicit manual refresh. No background retries or automatic pagination."""
    result = offline_telemetry(target)
    if result["status"] != "offline":
        return result
    token = (os.environ.get("WARDEN_GITHUB_TOKEN", "") if token is None else token).strip()
    if not token or not re.fullmatch(r"[!-~]+", token):
        status = "invalid_token" if token else "missing_token"
        return result | {"status": status, "reason": _REASON[status]}

    now = datetime.now(timezone.utc)
    result["checked_at"] = now.isoformat()
    queues = {
        "open_prs": None, "open_issues": None, "active_rfcs": None, "triage_new_backlog": None,
        "weekly_active_feature_prs": None, "overdue_claims": None,
        "weekly_feature_pr_cap": _count(target.governance.get("weekly_feature_pr_cap")),
        "active_rfc_cap": _count(target.governance.get("active_rfc_cap")),
    }
    actions = {"in_progress_runs": None, "free_tier_concurrency_slots": None, "available_slots": None}
    paths = {
        "repo": "",
        "pulls": f"/pulls?state=open&per_page={_PAGE_SIZE}",
        "issues": f"/issues?state=open&per_page={_PAGE_SIZE}",
        "actions": "/actions/runs?status=in_progress&per_page=1",
    }
    coverage = result["coverage"] = {name: {"status": "not_requested"} for name in paths}
    errors = result["errors"]
    for name, path in paths.items():
        entry = coverage[name]
        missing: list[str] = []
        try:
            raw = _gh_get(f"/repos/{target.repo_slug}{path}", token)
            if name == "repo":
                repo, missing = _repo_fields(raw, target.repo_slug, now)
                result["repo"] = repo
                result["maturity"]["observed"]["stars"] = repo["stars"]
            elif name in ("pulls", "issues"):
                counts, missing = _queue_fields(name, raw, entry)
                queues.update(counts)
            else:
                active = _count(raw.get("total_count")) if isinstance(raw, dict) else None
                if active is None:
                    missing = ["total_count"]
                actions["in_progress_runs"] = active
        except (OSError, HTTPException, ValueError, RecursionError) as exc:
            failure = _failure(exc)
            entry["status"] = failure["code"]
            errors.append({"endpoint": name, **failure})
            if name == "repo" or failure["code"] in {
                "unauthorized", "rate_limited", "timeout", "redirect_blocked", "remote_unreachable",
            }:
                break
            continue
        if missing:
            entry.update(status="missing_fields", missing_fields=missing)
            errors.append({"endpoint": name, "code": "missing_fields", "fields": missing})
        else:
            entry["status"] = "sampled" if entry.get("lower_bound") else "ok"

    sampled = any(entry.get("lower_bound") for entry in coverage.values())
    measured = (
        any(value is not None for value in (result["repo"] or {}).values())
        or queues["open_prs"] is not None or queues["open_issues"] is not None
        or actions["in_progress_runs"] is not None
    )
    if not measured:
        status = errors[0]["code"] if errors else "invalid_response"
        return result | {"status": status, "reason": _REASON[status], "data_source": "remote_unreachable"}

    partial = bool(errors or sampled)
    status = "partial" if partial else "ok"
    reason = "".join(dict.fromkeys(_REASON[item["code"]] for item in errors)) or _REASON[status]
    if sampled:
        reason += f" 队列仅取首批至多 {_PAGE_SIZE} 条，可能截断的计数只代表下限。"
    return result | {
        "status": status, "reason": reason, "connected": True, "partial": partial,
        "complete": not partial, "data_source": "partial_github_api" if partial else "live_github_api",
        "queues": queues, "actions_health": actions,
    }
