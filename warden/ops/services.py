"""Opt-in HTTP observations and a fixed Linux operator protocol.

An installed, independently reviewed copy also runs as the restricted helper.
Keep this module stdlib-only. Never import code from Warden or a target here.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import stat
import subprocess
import sys
from threading import BoundedSemaphore, Event, Thread, Timer
import time
from typing import Any
from urllib.parse import urlsplit, SplitResult


_ID = re.compile(r"[a-z0-9][a-z0-9_-]{1,63}")
_HASH = re.compile(r"[0-9a-f]{64}")
_RUNTIMES = ("systemd", "docker", "compose")
_ACTIONS = {"restart": "重启", "deploy": "部署", "rollback": "回滚"}
_RESOLVERS = BoundedSemaphore(8)
_HELPER = "/usr/local/libexec/warden-operator.py"
_POLICY = "/etc/warden/services.json"
_PRESETS = "/usr/local/libexec/warden-presets"
_ENV = {"PATH": "/usr/sbin:/usr/bin", "LANG": "C", "HOME": "/", "SYSTEMD_PAGER": "cat"}
_DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("服务配置、授权或运行证据无效。")


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _match(pattern: re.Pattern, value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _number(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    _require(not (address.is_link_local or address.is_unspecified or address.is_multicast
                  or (address.is_reserved and not address.is_loopback) or getattr(address, "ipv4_mapped", None)
                  or str(address) in {"100.100.100.200", "168.63.129.16", "fd00:ec2::254"}))
    return address


def fixed_url(url: str, *, origin_only: bool = False) -> SplitResult:
    """Validate without DNS. An authenticated origin permits cleartext only on numeric loopback."""
    _require(isinstance(url, str) and 1 <= len(url) <= 1024 and url.isascii()
             and url.isprintable() and not any(c in url for c in " @?#%\\"))
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("服务地址无效。") from None
    _require(parts.scheme in ("https", "http") and bool(host) and port != 0
             and not parts.netloc.endswith(":") and len(host) <= 253
             and re.fullmatch(r"[/A-Za-z0-9._~-]*", parts.path)
             and not any(p in (".", "..") for p in parts.path.split("/"))
             and "//" not in parts.path)
    address = _address(host)
    if address is None:
        _require(re.fullmatch(r"[a-z0-9.-]+", host) and "[" not in parts.netloc
                 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                         for label in host.split("."))
                 and not re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", host))
    elif address.version == 6:
        _require(re.fullmatch(r"\[[a-fA-F0-9:.]+\](?::[0-9]+)?", parts.netloc))
    if origin_only:
        _require(parts.path in ("", "/") and (
            parts.scheme == "https" or address is not None and address.is_loopback
        ))
    return parts


def validate_service(raw: dict) -> dict:
    allowed = {"id", "name", "health_url", "runtime", "log_lines", "poll_seconds",
               "timeout_seconds", "actions"}
    _require(isinstance(raw, dict) and raw.keys() <= allowed and _match(_ID, raw.get("id")))
    spec = {"name": raw["id"], "health_url": "", "runtime": "none", "log_lines": 0,
            "poll_seconds": 60, "timeout_seconds": 5, "actions": [], **raw}
    name, runtime, actions = spec["name"], spec["runtime"], spec["actions"]
    _require(isinstance(name, str) and 1 <= len(name) <= 80 and name.isprintable() and name.strip()
             and runtime in ("none", *_RUNTIMES) and _number(spec["poll_seconds"], 15, 3600)
             and _number(spec["timeout_seconds"], 1, 10) and _number(spec["log_lines"], 0, 40))
    _require(isinstance(actions, list) and len(actions) <= len(_ACTIONS)
             and all(isinstance(a, str) and a in _ACTIONS for a in actions)
             and len(actions) == len(set(actions)))
    spec["actions"] = list(actions)
    if spec["health_url"] != "":
        fixed_url(spec["health_url"])
    _require(runtime != "none" or (spec["health_url"] and not actions and not spec["log_lines"]))
    return spec


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _resolve(host: str, port: int, deadline: float) -> tuple:
    literal = _address(host)
    if literal:
        return (socket.AF_INET if literal.version == 4 else socket.AF_INET6, (host, port))
    # getaddrinfo has no portable deadline. Bound even the number of abandoned lookups.
    answers, done = [], Event()

    def lookup() -> None:
        try:
            answers.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError:
            pass
        finally:
            _RESOLVERS.release()
            done.set()

    if not _RESOLVERS.acquire(blocking=False):
        raise TimeoutError
    try:
        Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _RESOLVERS.release()
        raise OSError from None
    if not done.wait(_remaining(deadline)):
        raise TimeoutError
    if not answers:
        raise OSError
    for family, _, _, _, peer in answers:
        addr = _address(peer[0])
        _require(family in (socket.AF_INET, socket.AF_INET6) and addr is not None
                 and (addr.is_loopback if host == "localhost" else addr.is_global))
    family, _, _, _, peer = answers[0]
    return family, peer


def request_status(url: str, timeout: int, *, body: bytes | None = None,
                   token: str | None = None) -> int:
    """One pinned connection, no proxy, redirects, retries, body reads or default credentials."""
    parts = fixed_url(url)
    host = parts.hostname
    tls = parts.scheme == "https"
    port = parts.port or (443 if tls else 80)
    headers = {"Connection": "close", "User-Agent": "Warden/0.3"}
    if token is not None:
        fixed_url(f"{parts.scheme}://{parts.netloc}", origin_only=True)
        _require(body is not None and re.fullmatch(r"/api/threads/[A-Za-z0-9_-]{1,128}/messages", parts.path))
        headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    else:
        _require(body is None)
    deadline = time.monotonic() + timeout
    family, peer = _resolve(host, port, deadline)
    client = http.client.HTTPConnection(host, port, timeout=timeout)
    sock = socket.socket(family, socket.SOCK_STREAM)

    def interrupt() -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    try:
        sock.settimeout(_remaining(deadline))
        sock.connect(peer)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            sock.settimeout(_remaining(deadline))
            sock = context.wrap_socket(sock, server_hostname=host)
        client.sock = sock
        sock.settimeout(_remaining(deadline))
        # An inactivity timeout alone lets slow headers monopolize the service worker.
        timer = Timer(_remaining(deadline), interrupt)
        timer.daemon = True
        timer.start()
        try:
            headers["Host"] = parts.netloc
            client.request("GET" if body is None else "POST", parts.path or "/", body, headers)
            with client.getresponse() as response:
                _remaining(deadline)
                return response.status
        finally:
            timer.cancel()
    finally:
        client.close()
        sock.close()


def _health(spec: dict) -> dict:
    start = time.monotonic()
    status = None
    try:
        status = request_status(spec["health_url"], spec["timeout_seconds"])
        result = "ok" if 200 <= status < 300 else "redirect_blocked" if 300 <= status < 400 else "http_error"
    except TimeoutError:
        result = "timeout"
    except ssl.SSLError:
        result = "tls_error"
    except (OSError, http.client.HTTPException, ValueError):
        result = "unreachable"
    return {"http_status": status, "latency_ms": round((time.monotonic() - start) * 1000),
            "http_result": result}


def _decision(previous: dict, healthy: bool | None) -> tuple[dict, str, str]:
    incident = previous.get("incident") is True
    failures = previous.get("failures", 0)
    successes = previous.get("successes", 0)
    failures = min(3, failures + 1 if _number(failures, 0, 3) else 1) if healthy is False else 0
    successes = min(2, successes + 1 if _number(successes, 0, 2) else 1) if healthy is True else 0
    transition = "none"
    if healthy is None:
        status = "unknown"
    elif not healthy:
        if not incident and failures == 3:
            incident, transition = True, "opened"
        status = "incident" if incident else "suspect"
    else:
        if incident and successes == 2:
            incident, transition = False, "recovered"
        status = "recovering" if incident else "healthy"
    return {"incident": incident, "failures": failures, "successes": successes}, status, transition


def probe(service: dict, previous: dict, *, now: datetime) -> dict:
    spec = validate_service(service)
    _require(now.utcoffset() is not None)
    evidence, signals = {}, []
    if spec["health_url"]:
        evidence.update(_health(spec))
        signals.append(evidence["http_result"] == "ok")
    if spec["runtime"] != "none":
        try:
            runtime = _call(spec)
            signals.append(runtime["running"])
            evidence.update(runtime)
        except (OSError, ValueError):
            signals.append(None)
            evidence["runtime_status"] = "unavailable"
    healthy = False if False in signals else None if None in signals else True
    state, status, transition = _decision(previous, healthy)
    state["observed_at"] = now.astimezone(timezone.utc).isoformat()
    summary = {"unknown": "缺少运行证据，请核对助手与权限。", "healthy": "服务正常。",
               "suspect": f"连续失败 {state['failures']}/3 次，等待复查。",
               "incident": "服务故障尚未恢复。", "recovering": "首次通过，等待再次确认。"}[status]
    fingerprint = _digest([spec, evidence.get("http_status"), evidence.get("http_result"),
                           evidence.get("runtime_status"), evidence.get("runtime_fingerprint")])
    return {"state": state, "status": status, "summary": summary, "transition": transition,
            "evidence": evidence, "fingerprint": fingerprint}


# Only retain fixed vocabulary. Even an unrecognized credential split across lines
# must never leave the operator process in a raw excerpt or exception.
_SEVERITY = re.compile(r"\b(DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL|PANIC)\b", re.I | re.ASCII)
_DIAGNOSTICS = {
    "connection refused": "连接被拒绝", "connection reset": "连接重置", "timeout": "超时",
    "timed out": "超时", "permission denied": "权限不足", "out of memory": "内存不足",
    "oom-kill": "内存不足", "no space left": "存储空间不足", "address already in use": "端口占用",
    "unhealthy": "健康检查失败", "bad gateway": "上游网关异常", "exception": "程序异常",
    "started": "启动", "stopped": "停止", "restarting": "重启", "failed": "失败",
}
_RUNTIME_STATES = {
    "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance",
    "running", "created", "paused", "exited", "restarting", "removing", "dead", "unhealthy", "starting",
}


def _scrub(raw: bytes, limit: int) -> list[str]:
    lines = []
    for text in raw.decode("utf-8", "replace").splitlines()[-limit:] if limit else ():
        level = _SEVERITY.search(text)
        folded = text.lower()
        label = next((v for k, v in _DIAGNOSTICS.items() if k in folded), "内容已隐藏")
        lines.append(f"{level[1].upper() if level else 'LOG'} · {label}")
    return lines


def _json(raw: bytes) -> dict:
    def unique(pairs: list) -> dict:
        obj = dict(pairs)
        _require(len(pairs) == len(obj))
        return obj
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (RecursionError, ValueError):
        raise ValueError("助手数据格式无效。") from None
    _require(isinstance(obj, dict))
    return obj


def _run(argv: tuple[str, ...], *, timeout: int = 3, payload: bytes = b"",
         include_stderr: bool = False) -> bytes:
    """Bound the actual pipe read, not just a slice of captured output. Linux only."""
    _require(sys.platform == "linux" and len(payload) <= 1024)
    deadline = time.monotonic() + timeout
    child = subprocess.Popen(
        argv, shell=False, cwd="/", env=_ENV, start_new_session=True, close_fds=True,
        stdin=subprocess.PIPE if payload else subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if include_stderr else subprocess.DEVNULL,
    )
    buf = bytearray()
    try:
        if payload:
            with child.stdin:
                child.stdin.write(payload)
        with child.stdout, selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while selector.select(_remaining(deadline)):
                chunk = os.read(child.stdout.fileno(), 4096)
                if not chunk:
                    break
                buf.extend(chunk)
                _require(len(buf) <= 65536)
            else:
                raise TimeoutError
        _require(child.wait(timeout=_remaining(deadline)) == 0)
        return bytes(buf)
    except subprocess.TimeoutExpired:
        raise TimeoutError from None
    finally:
        child.stdout.close()
        if child.poll() is None:
            try:
                os.killpg(child.pid, 9)
                child.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass


def _call(spec: dict, action: str = "", fingerprint: str = "") -> dict:
    request = {"id": spec["id"], "runtime": spec["runtime"], "scope": _digest(spec),
               "log_lines": 0 if action else spec["log_lines"], "action": action,
               "fingerprint": fingerprint}
    mode = "--apply" if fingerprint else "--observe"
    argv = ("/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", "-S", _HELPER, mode)
    reply = _json(_run(argv, timeout=75 if fingerprint else 12, payload=json.dumps(request).encode()))
    if fingerprint:
        _require(reply.get("result") in ("completed", "stale"))
        return {"result": reply["result"]}
    if action:
        _require(all(_match(_HASH, reply.get(k)) for k in ("fingerprint", "preset", "runtime_fingerprint")))
        return {k: reply[k] for k in ("fingerprint", "preset", "runtime_fingerprint")}
    lines = reply.get("logs")
    _require(_match(_HASH, reply.get("runtime_fingerprint")) and type(reply.get("running")) is bool
             and isinstance(reply.get("runtime_status"), str) and reply["runtime_status"] in _RUNTIME_STATES
             and reply.get("logs_status") in ("disabled", "ok", "unavailable")
             and isinstance(lines, list) and len(lines) <= spec["log_lines"]
             and all(isinstance(line, str) and len(line) <= 64 and _valid_log(line) for line in lines))
    return {k: reply[k] for k in ("running", "runtime_status", "runtime_fingerprint", "logs_status", "logs")}


def _valid_log(line: str) -> bool:
    level, _, label = line.partition(" · ")
    return (level == "LOG" or bool(_SEVERITY.fullmatch(level))) and (
        label == "内容已隐藏" or label in _DIAGNOSTICS.values()
    )


def propose_action(service: dict, action: str) -> dict:
    """Read-only. The returned fingerprint is evidence, never a bearer permission."""
    spec = validate_service(service)
    _require(action in spec["actions"])
    try:
        proposal = _call(spec, action)
    except (OSError, ValueError):
        raise ValueError("无法核对运行状态或固定操作预设，禁止提交。") from None
    return {**proposal, "summary": f"申请对 {spec['id']}（{spec['runtime']}）执行{_ACTIONS[action]}，"
            f"操作指纹 {proposal['fingerprint'][:12]}，预设摘要 {proposal['preset'][:12]}，须人工批准。"}


def execute_action(service: dict, action: str, fingerprint: str) -> dict:
    """Only called by the trusted core *after* consuming a matching operator approval."""
    spec = validate_service(service)
    _require(action in spec["actions"] and _match(_HASH, fingerprint))
    try:
        reply = _call(spec, action, fingerprint)
    except (OSError, ValueError):
        return {"ok": False, "uncertain": True, "summary": "未取得操作确认，请人工核对，禁止自动重试。"}
    if reply["result"] == "stale":
        return {"ok": False, "summary": "服务状态或预设已变化，未执行。"}
    return {"ok": True, "summary": "助手已执行固定操作，仍须复查服务。"}


# Privileged side. The only authority is the root-owned, separately installed policy.
_RESOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,119}\.service")


def _trusted_file(name: str) -> Path:
    path = Path(name)
    _require(path.is_absolute() and ".." not in path.parts)
    for parent in reversed(path.parents):
        st = parent.lstat()
        _require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    st = path.lstat()
    _require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    return path


def _rule(policy: dict, service_id: str, runtime: str) -> dict:
    _require(_match(_ID, service_id) and runtime in _RUNTIMES)
    rule = policy.get(service_id)
    fields = {"systemd": {"unit": _UNIT}, "docker": {"container": _RESOURCE},
              "compose": {"project": _RESOURCE, "service": _RESOURCE}}[runtime]
    _require(isinstance(rule, dict) and rule.get("runtime") == runtime
             and rule.keys() <= {"runtime", "log_lines", "actions", *fields}
             and all(_match(p, rule.get(k)) for k, p in fields.items())
             and _number(rule.get("log_lines", 0), 0, 40))
    actions = rule.get("actions", {})
    _require(isinstance(actions, dict) and actions.keys() <= _ACTIONS.keys()
             and all(v is True if k == "restart" else _match(_HASH, v) for k, v in actions.items()))
    return rule


def _systemd(unit: str) -> tuple[str, bool, str, str]:
    fields = ("Id", "LoadState", "ActiveState", "SubState", "InvocationID",
              "MainPID", "StateChangeTimestampMonotonic")
    output = _run(("/usr/bin/systemctl", "show", "--all", "--no-pager", "--property=" + ",".join(fields),
                   "--", unit)).decode("ascii")
    data = dict(line.split("=", 1) for line in output.splitlines())
    _require(data.keys() == set(fields) and data["Id"] == unit and data["LoadState"] == "loaded"
             and data["ActiveState"] in _RUNTIME_STATES and data["StateChangeTimestampMonotonic"].isdigit())
    state = data["ActiveState"]
    return state, state == "active", unit, _digest(data)


def _container(rule: dict) -> tuple[str, bool, str, str]:
    if rule["runtime"] == "compose":
        # Compose files and .env are untrusted. Resolve an unambiguous existing instance by label.
        target = _run((*_DOCKER, "container", "ls", "--all", "--quiet", "--no-trunc",
                       "--filter", "label=com.docker.compose.project=" + rule["project"],
                       "--filter", "label=com.docker.compose.service=" + rule["service"])).decode().strip()
        _require(_match(_HASH, target))
    else:
        target = rule["container"]
    template = ("{{.Id}} {{.Name}} {{.State.Status}} {{.State.StartedAt}} {{.RestartCount}} "
                "{{.Image}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}")
    if rule["runtime"] == "compose":
        template += (' {{index .Config.Labels "com.docker.compose.project"}}'
                     ' {{index .Config.Labels "com.docker.compose.service"}}')
    output = _run((*_DOCKER, "container", "inspect", "--format", template, target)).decode().strip()
    cid, name, state, _, _, _, health, *labels = output.split()
    _require(_match(_HASH, cid) and state in _RUNTIME_STATES
             and health in ("healthy", "unhealthy", "starting", "none"))
    if rule["runtime"] == "compose":
        _require(cid == target and labels == [rule["project"], rule["service"]])
    else:
        _require(name == "/" + target and not labels)
    if state == "running" and health in ("unhealthy", "starting"):
        state = health
    return state, state == "running", cid, _digest(output)


def _observe(rule: dict, resource: str, lines: int) -> tuple[list[str], str]:
    if not lines:
        return [], "disabled"
    systemd = rule["runtime"] == "systemd"
    argv = (("/usr/bin/journalctl", "--no-pager", "--output=cat", "--lines", str(lines),
             "--unit", resource) if systemd else (*_DOCKER, "logs", "--tail", str(lines), resource))
    try:
        return _scrub(_run(argv, include_stderr=not systemd), lines), "ok"
    except (OSError, ValueError):
        return [], "unavailable"


def _preset(service_id: str, rule: dict, resource: str, action: str) -> tuple[tuple, str]:
    actions = rule.get("actions", {})
    _require(action in actions)
    if action == "restart":
        argv = (("/usr/bin/systemctl", "restart", "--", resource) if rule["runtime"] == "systemd"
                else (*_DOCKER, "container", "restart", resource))
        return argv, _digest(argv)
    path = _trusted_file(f"{_PRESETS}/{service_id}.{action}")
    _require(path.stat().st_mode & 0o100 and path.stat().st_size <= 16 * 1024 * 1024)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    _require(actions[action] == digest)
    return (str(path),), digest


def _operator(policy: dict, request: dict, *, apply: bool) -> dict:
    _require(request.keys() == {"id", "runtime", "scope", "log_lines", "action", "fingerprint"})
    service_id, runtime = request["id"], request["runtime"]
    rule = _rule(policy, service_id, runtime)
    action, expected, lines = request["action"], request["fingerprint"], request["log_lines"]
    _require(_match(_HASH, request["scope"]) and _number(lines, 0, rule.get("log_lines", 0))
             and isinstance(action, str) and (action == "" or action in rule.get("actions", {}))
             and (not action or not lines))
    _require((action and _match(_HASH, expected)) if apply else expected == "")
    state, running, resource, version = _systemd(rule["unit"]) if runtime == "systemd" else _container(rule)
    runtime_key = _digest([service_id, rule, version])
    if not action:
        logs, log_status = _observe(rule, resource, lines)
        return {"running": running, "runtime_status": state, "runtime_fingerprint": runtime_key,
                "logs": logs, "logs_status": log_status}
    argv, preset = _preset(service_id, rule, resource, action)
    fingerprint = _digest(["operator/v1", request["scope"], runtime_key, action, preset])
    if not apply:
        return {"fingerprint": fingerprint, "preset": preset, "runtime_fingerprint": runtime_key}
    if fingerprint != expected:
        return {"result": "stale"}
    _run(argv, timeout=60)
    return {"result": "completed"}


def _main() -> None:
    _require(sys.platform == "linux" and os.geteuid() == 0 and sys.flags.isolated and sys.flags.no_site
             and sys.argv in ([_HELPER, "--observe"], [_HELPER, "--apply"]))
    import fcntl
    import signal

    signal.alarm(72)
    os.chdir("/")
    os.umask(0o077)
    _trusted_file(_HELPER)
    raw = sys.stdin.buffer.read(1025)
    _require(len(raw) <= 1024)
    apply = sys.argv[1] == "--apply"
    with _trusted_file(_POLICY).open("rb") as stream:
        if apply:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        data = stream.read(65537)
        _require(len(data) <= 65536)
        print(json.dumps(_operator(_json(data), _json(raw), apply=apply)))


if __name__ == "__main__":
    try:
        _main()
    except Exception:
        sys.exit(1)
