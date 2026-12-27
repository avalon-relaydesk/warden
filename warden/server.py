"""Strict-CSP local-only HTTP REST API & Web Console server for Warden Control Plane."""
from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import re
import secrets
import socket
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib import parse

from warden import __version__
from warden.config import _strict_json
from warden.control_plane import WardenControlPlane
from warden.observer.snapshot_store import InspectionBusy, LeaseLost
from warden.observer.worker import ConfigChanged
from warden.report import render_report


WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY_BYTES = 256 * 1024

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class WardenHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Linux the old listener also needs this flag for a restart with TIME_WAIT connections.
    # Keep a single listener. Windows uses its exclusive bind option instead.
    allow_reuse_address = os.name == "posix"
    allow_reuse_port = False

    def server_bind(self) -> None:
        # Windows SO_REUSEADDR can make two servers appear to own the same listener.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, server_address: tuple[str, int], control_plane: WardenControlPlane) -> None:
        if server_address[0] != "127.0.0.1":
            raise ValueError("Only 127.0.0.1 is supported")
        self.promotion = None
        self.control_plane = control_plane
        self.instance = secrets.token_hex(16)
        cfg = control_plane.config
        in_source = Path.cwd().resolve() == WEB_DIR.parents[1] and (WEB_DIR.parents[1] / "warden.ps1").is_file()
        self.launch_context = {
            "use_script": os.name == "nt" and in_source,
            "windows": os.name == "nt",
            "user_service": (os.name == "posix" and cfg.config_path == Path.home() / ".config/warden/warden.json"
                             and WEB_DIR.parents[2] == Path.home() / ".local/share/warden/releases"),
            "registry": (cfg.config_path.name if cfg.root_dir == Path.cwd().resolve()
                         and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", cfg.config_path.name) else None),
        }
        super().__init__(server_address, WardenRequestHandler)

    def service_actions(self) -> None:
        if getattr(self, "promotion", None) and self.promotion.direct.target and time.monotonic() >= self.next_promo_check:
            self.next_promo_check=time.monotonic()+3
            try:
                self.promotion.tick()
            except (OSError, ValueError, KeyError, ConfigChanged, sqlite3.Error):
                pass
        if "ops" in vars(self.control_plane):
            pump = self.control_plane.ops.pump
            if (pump.thread and not pump.stop.is_set() and not pump.thread.is_alive()
                    and not self.control_plane.fleet.restart_required()):
                # Let the service manager recover a dead scheduler instead of advertising health.
                raise RuntimeError("Warden scheduler exited unexpectedly")

    def server_close(self) -> None:
        if "ops" in vars(self.control_plane):
            self.control_plane.ops.pump.close()
        self.control_plane.watch.stop()
        super().server_close()


def _strings(body: dict, field: str) -> list[str]:
    value = body.get(field, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{field} must be a list of strings")
    return value


def _boolean(body: dict, field: str, default: bool) -> bool:
    value = body.get(field, default)
    if type(value) is not bool:
        raise ValueError(f"{field} must be boolean")
    return value


class WardenRequestHandler(BaseHTTPRequestHandler):
    timeout = 15
    server_version = "Warden/" + __version__
    sys_version = ""
    server: WardenHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        # Keep stdout clean for structured CLI usage
        pass

    def _send_headers(self, status: int, content_type: str, length: int, extra=None) -> None:
        self.send_response(status)
        self.send_header("X-Warden-Instance", self.server.instance)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k,v)
        self.end_headers()

    def _send_json(self, status: int, payload: Any) -> None:
        raw = (json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        self._send_headers(status, "application/json; charset=utf-8", len(raw))
        self.wfile.write(raw)

    def _allowed(self, *, post: bool = False) -> bool:
        port = self.server.server_port
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            hosts.update({"127.0.0.1", "localhost"})
        host = self.headers.get("Host", "").lower()
        origins = self.headers.get_all("Origin", [])
        if (len(self.headers.get_all("Host", [])) != 1 or host not in hosts
                or (origins and origins != [f"http://{host}"])
                or (post and self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"))):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "仅允许本机同源请求。"})
            return False
        if post:
            supplied = self.headers.get_all("X-Warden-Instance", [])
            if ((supplied or origins or self.headers.get("Sec-Fetch-Site"))
                    and supplied != [self.server.instance]):
                self._send_json(HTTPStatus.CONFLICT, {"error": "服务实例已变更。请重新加载页面后核对项目。"})
                return False
            upload = self.server.promotion and parse.urlsplit(self.path).path == "/api/promo/asset"
            if self.headers.get_content_type() != ("application/octet-stream" if upload else "application/json"):
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Expected application/json"})
                return False
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                self._send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Expected one Content-Length"})
                return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            raise ValueError("Expected a JSON object")
        if length > MAX_BODY_BYTES:
            raise ValueError(f"Request body exceeds {MAX_BODY_BYTES} byte limit")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete JSON body")
        parsed = _strict_json(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "index.html"
        if clean not in {"index.html", "app.js", "ui.js", "details.js", "app.css", "favicon.svg", "ops.js", "ops.css", "promotion.js", "promotion.css"}:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
            return
        target = (WEB_DIR / clean).resolve()
        if target != WEB_DIR.resolve() and WEB_DIR.resolve() not in target.parents:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
            return
        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        data = target.read_bytes()
        ctype, _ = mimetypes.guess_type(target.name)
        if target.suffix == ".js":
            ctype = "text/javascript"
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in {"application/javascript", "application/json"}:
            ctype = f"{ctype}; charset=utf-8"
        self._send_headers(HTTPStatus.OK, ctype, len(data))
        self.wfile.write(data)

    def _operator(self) -> bool:
        from warden.ops.approvals import authorized
        supplied = self.headers.get_all("X-Warden-Operator", [])
        return len(supplied) == 1 and authorized(self.server.control_plane.config, supplied[0])

    def do_GET(self) -> None:
        if not self._allowed():
            return
        parsed = parse.urlsplit(self.path)
        path = parsed.path
        qs = parse.parse_qs(parsed.query, keep_blank_values=True)
        cp = self.server.control_plane

        try:
            if self.server.promotion and path.startswith(("/oauth/warden/", "/api/promo/file/")):
                from warden.promotion import promo_get
                if promo_get(self,path,qs):
                    return
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {
                    "ok": True, "service": "warden", "version": __version__, "targets": len(cp.config.targets),
                    "restart_required": cp.fleet.restart_required(), "watch": cp.watch.status(),
                })
                return
            if path == "/api/fleet":
                self._send_json(HTTPStatus.OK, cp.get_fleet() | {
                    "server_instance": self.server.instance, "launch": self.server.launch_context,
                    "operations_supported": True,
                    "promotion_supported": self.server.promotion is not None,
                })
                return
            if path == "/api/ops" or path.startswith("/api/ops/"):
                from warden.ops.api import read
                self._send_json(HTTPStatus.OK, read(cp.ops, path, qs, operator=self._operator()))
                return
            if path == "/api/report":
                self._send_json(HTTPStatus.OK, {"markdown": render_report(cp.fleet.summary())})
                return
            if path == "/api/targets":
                self._send_json(HTTPStatus.OK, {"targets": cp.list_targets()})
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "targets":
                target_id, action = parse.unquote(parts[2]), parts[3]
                if action == "overview":
                    if "refresh" in qs:
                        raise ValueError("GET is cache-only. POST to the audit endpoint to refresh.")
                    self._send_json(HTTPStatus.OK, cp.get_target_overview(target_id))
                    return
                if action == "thin-preview":
                    self._send_json(HTTPStatus.OK, cp.get_thin_preview(target_id))
                    return

            if path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
                return

            self._serve_static("index.html" if path == "/" else path)
        except PermissionError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "请输入有效的本机操作员密钥。"})
        except ConfigChanged:
            self._send_json(HTTPStatus.CONFLICT, {"error": "配置已变更，请重新载入服务。"})
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "无法读取控制面状态。"})

    def do_POST(self) -> None:
        if not self._allowed(post=True):
            return
        cp = self.server.control_plane
        try:
            parsed = parse.urlsplit(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if self.server.promotion and parsed.path.startswith("/api/promo/"):
                from warden.promotion import promo_post
                cp.fleet.require_current()
                reply=promo_post(self,parsed.path,parse.parse_qs(parsed.query,keep_blank_values=True))
                self._send_json(HTTPStatus.OK,reply)
                return
            body = self._read_json_body()
            cp.fleet.require_current()
            if parsed.query:
                raise ValueError("Use the JSON body for POST parameters")
            if parsed.path.startswith("/api/ops/"):
                from warden.ops.api import write
                if self.headers.get_all("X-Warden-Instance", []) != [self.server.instance] or not self._operator():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "请核对当前服务与本机操作员密钥。"})
                    return
                self._send_json(HTTPStatus.OK, write(cp.ops, parsed.path, body))
                return
            if parsed.path == "/api/maintain":
                if body.keys() - {"due_only", "target_ids"}:
                    raise ValueError("Unknown field. Expected due_only or target_ids")
                ids = _strings(body, "target_ids") if "target_ids" in body else None
                if ids is not None and (not ids or len(ids) != len(set(ids))):
                    raise ValueError("Expected non-empty, unique target_ids")
                res = cp.fleet.maintain(due_only=_boolean(body, "due_only", True), target_ids=ids)
                self._send_json(HTTPStatus.OK, res)
                return
            if len(parts) != 4 or parts[:2] != ["api", "targets"]:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})
                return
            target_id, action = parse.unquote(parts[2]), parts[3]
            fields = {
                "github": set(), "audit": set(),
                "simulate-policy": {"paths", "diff_text", "python_source", "python_path", "js_source",
                                    "js_path", "explicit_allow", "rfc_approved"},
                "sanitize": {"title", "raw_markdown", "issue_ref", "suspected_files"},
                "ledger-action": {"action", "user_id", "thread_id", "cost_usd", "mode"},
                "revocation-selfcheck": {"revoked_ids", "seq", "ttl_days"},
            }
            if action in fields and body.keys() - fields[action]:
                raise ValueError("Unexpected field for target action")
            for key in body.keys() - {"paths", "explicit_allow", "rfc_approved", "suspected_files",
                                      "revoked_ids", "seq", "ttl_days", "cost_usd"}:
                if not isinstance(body[key], str):
                    raise ValueError(f"{key} must be a string")
            if action == "github":
                self._send_json(HTTPStatus.OK, cp.read_github(target_id))
                return
            if action == "audit":
                audit = cp.run_audit(target_id)
                self._send_json(HTTPStatus.OK, cp.get_target_overview(target_id) | {"fresh_audit": audit})
                return
            if action == "simulate-policy":
                res = cp.simulate_policy(
                    target_id,
                    paths=_strings(body, "paths"),
                    diff_text=str(body.get("diff_text") or ""),
                    python_source=str(body.get("python_source") or ""),
                    python_path=str(body.get("python_path") or "tests/test_sample.py"),
                    js_source=str(body.get("js_source") or ""),
                    js_path=str(body.get("js_path") or "web/command-palette.js"),
                    explicit_allow=_strings(body, "explicit_allow"),
                    rfc_approved=_boolean(body, "rfc_approved", False),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if action == "sanitize":
                res = cp.sanitize_preview(
                    target_id,
                    title=str(body.get("title") or ""),
                    raw_markdown=str(body.get("raw_markdown") or ""),
                    issue_ref=str(body.get("issue_ref") or "#demo"),
                    suspected_files=_strings(body, "suspected_files"),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if action == "ledger-action":
                res = cp.run_ledger_action(
                    target_id,
                    action=str(body.get("action") or ""),
                    user_id=str(body.get("user_id") or "demo-user-1"),
                    thread_id=str(body.get("thread_id") or "issue-101"),
                    cost_usd=body.get("cost_usd", 0.005),
                    mode=body.get("mode"),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            if action == "revocation-selfcheck":
                if any(type(body[k]) is not int for k in ("seq", "ttl_days") if k in body):
                    raise ValueError("seq and ttl_days must be integers")
                res = cp.run_revocation_selfcheck(
                    target_id,
                    revoked_ids=_strings(body, "revoked_ids"),
                    seq=int(body.get("seq", 2)),
                    ttl_days=body.get("ttl_days"),
                )
                self._send_json(HTTPStatus.OK, res)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown target action: {action}"})
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except (ConfigChanged, InspectionBusy, LeaseLost) as exc:
            message = str(exc) if isinstance(exc, ConfigChanged) else "项目正在巡检或本次结果已过期，请刷新。"
            self._send_json(HTTPStatus.CONFLICT, {"error": message})
        except PermissionError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "请核对本机服务、来源及操作员密钥。"})
        except (RecursionError, OverflowError, TypeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "请求参数的类型或范围无效。"})
        except Exception:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "操作未完成，请检查本机配置与状态库。"})


def create_server(
    control_plane: WardenControlPlane,
    *,
    host: str | None = None,
    port: int | None = None,
) -> WardenHTTPServer:
    bind_host = control_plane.config.bind_host if host is None else host
    if bind_host != "127.0.0.1":
        raise ValueError("Only 127.0.0.1 is supported")
    bind_port = control_plane.config.bind_port if port is None else int(port)
    if not 0 <= bind_port <= 65535:
        raise ValueError("Port must be in 0..65535")
    return WardenHTTPServer((bind_host, bind_port), control_plane)
