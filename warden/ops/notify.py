"""Opt-in, idempotent Avalon message adapter. No jobs, approvals or free-form input."""
from __future__ import annotations

import http.client
import json
import os
import re

from warden.engine.secrets import redact_secrets
from warden.ops.services import fixed_url, request_status


_KINDS = {"patch": "补丁", "diagnose": "诊断", "plan": "计划", "action": "服务操作"}
_STATUSES = {
    "queued": "已排队", "running": "执行中", "waiting": "等待中", "ready": "已就绪",
    "needs_review": "待复核", "diagnosed": "已诊断", "failed": "失败", "cancelled": "已取消",
    "archived": "已归档", "incident": "发生故障", "recovered": "已恢复", "approved": "已批准",
    "declined": "已拒绝", "unknown": "结果未知", "succeeded": "成功", "stale": "证据已变化",
    "rejected": "已拒绝", "expired": "已过期", "pending_approval": "待批准",
}


def validate_avalon(raw: dict) -> dict:
    if not isinstance(raw, dict) or raw.keys() - {"enabled", "base_url", "thread_id"}:
        raise ValueError("Avalon 只接受开关、中继地址和帖子 ID。")
    enabled = raw.get("enabled", False)
    base = raw.get("base_url", "")
    thread = raw.get("thread_id", "")
    if type(thread) is int and thread > 0:
        thread = str(thread)
    if (type(enabled) is not bool or not isinstance(base, str) or not isinstance(thread, str)
            or enabled and not (base and thread)
            or thread and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", thread)):
        raise ValueError("Avalon 通知配置无效。")
    if base:
        fixed_url(base, origin_only=True)
    return {"enabled": enabled, "base_url": base.rstrip("/"), "thread_id": thread}


def _payload(event: dict) -> bytes:
    # IDs are operator-defined aliases. Only allow these and fixed words into the message.
    for field, pattern in (("key", r"[0-9a-f]{64}"), ("job_id", r"[0-9a-f]{24,32}"),
                           ("target_id", r"[a-z0-9][a-z0-9_-]{1,63}"),
                           ("service_id", r"(?:[a-z0-9][a-z0-9_-]{1,63})?")):
        if not isinstance(event.get(field), str) or not re.fullmatch(pattern, event[field]):
            raise ValueError("通知事件标识无效。")
    kind = _KINDS.get(event.get("kind"), "任务")
    status = _STATUSES.get(event.get("status"), "状态更新")
    service = f" / {event['service_id']}" if event["service_id"] else ""
    text = redact_secrets(f"Warden · {event['target_id']}{service} · {kind} · {status} · {event['job_id']}")
    return json.dumps({"text": text, "key": event["key"]}, ensure_ascii=False).encode("utf-8")


def send_notice(settings: dict, event: dict) -> dict:
    """The caller owns the durable outbox and must reuse the same event on retry."""
    spec = validate_avalon(settings)
    if not spec["enabled"]:
        return {"ok": False, "summary": "Avalon 通知未启用。"}
    try:
        body = _payload(event)
    except (ValueError, TypeError, AttributeError):
        return {"ok": False, "summary": "通知事件无效，未发送。"}
    token = os.environ.get("WARDEN_AVALON_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9._~+/-]{1,4096}={0,2}", token):
        return {"ok": False, "summary": "缺少或无效的专用 Avalon 令牌，未发送。"}
    url = f"{spec['base_url']}/api/threads/{spec['thread_id']}/messages"
    try:
        status = request_status(url, 5, body=body, token=token)
    except (OSError, http.client.HTTPException, ValueError):
        return {"ok": False, "summary": "未取得 Avalon 回执，投递结果未知。"}
    summary = {
        200: "Avalon 中继已确认。", 401: "Avalon 身份验证失败。", 403: "Avalon 拒绝访问。",
        409: "Avalon 幂等键冲突，请核对原事件。", 429: "Avalon 限流。",
    }.get(status, "Avalon 中继未确认投递。")
    return {"ok": status == 200, "summary": summary, "http_status": status}
