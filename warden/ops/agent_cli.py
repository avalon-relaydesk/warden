"""Single-turn, text-only provider adapters. No shell, sessions or provider fallback."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
from typing import Any
from urllib.parse import urlsplit

from warden.ops import agy_cli
from warden.repo_io import checked_root
from warden.ops.isolation import RunnerError, check_stop, clean_env, run_bounded


_EXECUTABLES = {"codex": "codex", "claude": "claude", "antigravity": "agy"}
_DISABLED = (
    "hooks", "shell_tool", "shell_snapshot", "unified_exec", "apps", "plugins",
    "browser_use", "computer_use", "multi_agent", "multi_agent_v2", "image_generation",
    "view_image", "memories", "code_mode", "code_mode_host", "daemon_auto_start",
    "skill_search", "workspace_dependencies",
)


def _executable(agent: str) -> list[str] | None:
    found = shutil.which(_EXECUTABLES[agent])
    if not found or not Path(found).is_absolute():
        return None
    if os.name != "nt" or found.lower().endswith(".exe"):
        return [found]
    # Never let CreateProcess dispatch a batch file through cmd.exe. Resolve
    # the official npm entrypoint relative to a trusted PATH installation.
    if agent in {"codex", "claude"}:
        package = ("@openai/codex/bin/codex.js" if agent == "codex"
                   else "@anthropic-ai/claude-code/cli.js")
        script = Path(found).parent / "node_modules" / package
        node = shutil.which("node.exe")
        if node and Path(node).is_absolute() and script.is_file():
            return [node, str(script)]
    return None


def doctor() -> dict[str, dict]:
    """Pure local discovery. Never start a daemon, touch login data or run a CLI."""
    result = {}
    for agent in _EXECUTABLES:
        command = _executable(agent)
        # Report an npm version only where it can be read without executing
        # the package. A desktop app's version is not its embedded CLI version.
        version = None
        if command:
            path = Path(command[-1]).resolve()
            package = path.parent.parent if path.name == "codex.js" else path.parent
            if path.name in {"codex.js", "cli.js"}:
                try:
                    with (package / "package.json").open("rb") as stream:
                        value = json.loads(stream.read(64 * 1024)).get("version")
                    if isinstance(value, str) and re.fullmatch(r"\d[\da-zA-Z.+-]{0,63}", value):
                        version = value
                except (ValueError, OSError, AttributeError, RecursionError):
                    pass
        result[agent] = {
            "available": bool(command), "version": version,
            "text_only": bool(command and (agent != "antigravity" or agy_cli.available(command))),
        }
    return result


def strict_json(text: str) -> Any:
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate key")
            obj[key] = value
        return obj

    def invalid(_):
        raise ValueError("non-finite number")

    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid)


def _operator_proxy(env: dict[str, str]) -> None:
    """Opt in per Warden process. Never carry credentials, destinations or bypass lists."""
    if os.environ.get("WARDEN_USE_SYSTEM_PROXY") != "1":
        return
    for name in ("HTTP_PROXY", "HTTPS_PROXY"):
        value = os.environ.get(name) or os.environ.get(name.lower())
        if not value:
            continue
        try:
            url = urlsplit(value)
            if (url.scheme not in ("http", "https") or url.username is not None or url.password is not None
                    or url.hostname not in ("localhost", "127.0.0.1", "::1") or not url.port
                    or url.path not in ("", "/") or url.query or url.fragment):
                raise ValueError
            host = "[::1]" if url.hostname == "::1" else "127.0.0.1"
            env[name] = f"{url.scheme}://{host}:{url.port}"
        except ValueError:
            raise RunnerError("invalid_cli_proxy", "unavailable") from None
    if not any(k in env for k in ("HTTP_PROXY", "HTTPS_PROXY")):
        raise RunnerError("cli_proxy_unavailable", "unavailable")


def _codex(home: Path, settings: dict, model: str, schema: dict, env: dict) -> list[str]:
    private = settings["visibility"] == "private"
    if private:
        # Only Codex accesses the trusted CLI login. Do not copy auth.json or
        # expose login material to an isolated checkout, another CLI, or a test.
        trusted = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
        if not trusted.is_absolute() or not trusted.is_dir():
            raise RunnerError("codex_login_unavailable", "unavailable")
        env["CODEX_HOME"] = str(trusted)
    else:
        env["CODEX_HOME"] = str(home)
        env["CODEX_API_KEY"] = _key(settings["api_key_env"])
    schema_file = home / "response.json"
    schema_file.write_text(json.dumps(schema), encoding="utf-8")
    args = [
        "--no-daemon", "-a", "never", "exec", "--skip-git-repo-check", "--ephemeral",
        "--ignore-user-config", "--ignore-rules", "--sandbox", "read-only", "--color", "never",
        "--json", "--output-schema", str(schema_file),
        "-c", 'web_search="disabled"', "-c", "mcp_servers={}", "-c", "project_doc_max_bytes=0",
        "-c", 'shell_environment_policy.inherit="none"',
        "-c", 'forced_login_method="chatgpt"' if private else 'forced_login_method="api"',
        "-c", 'model_reasoning_effort="' + settings["effort"] + '"',
    ]
    if not private:
        args.extend(["-c", 'cli_auth_credentials_store="file"'])
    if "HTTP_PROXY" in env or "HTTPS_PROXY" in env:
        args.extend(["--enable", "respect_system_proxy"])
    for feature in _DISABLED:
        args.extend(["--disable", feature])
    if model:
        args.extend(["--model", model])
    return args + ["-"]


def _key(name: str) -> str:
    value = os.environ.get(name, "") if name else ""
    if not re.fullmatch(r"[\x21-\x7e]{8,1024}", value):
        raise RunnerError("provider_key_unavailable", "unavailable")
    return value


def _claude(home: Path, settings: dict, model: str, env: dict) -> list[str]:
    env.update(ANTHROPIC_API_KEY=_key(settings["claude_api_key_env"]),
               CLAUDE_CONFIG_DIR=str(home), DISABLE_AUTOUPDATER="1",
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    args = [
        "--bare", "--print", "--input-format", "text", "--output-format", "json",
        "--no-session-persistence", "--tools", "", "--disable-slash-commands",
        "--strict-mcp-config", "--permission-mode", "dontAsk", "--no-chrome",
        "--setting-sources", "", "--effort", settings["effort"],
    ]
    return args + (["--model", model] if model else [])


def _record_usage(row: dict, value: dict, cost=None):
    for key in ("input_tokens", "output_tokens"):
        number = value.get(key)
        if type(number) is int and 0 <= number <= 1_000_000_000:
            row[key] = number
    if type(cost) in (float, int) and 0 <= cost <= 1_000_000 and math.isfinite(cost):
        row["cost_usd"] = float(cost)


def _codex_result(stdout: str, row: dict) -> dict:
    state, message = "initial", None
    for line in stdout.split("\n"):
        if not line.strip():
            continue
        event = strict_json(line)
        kind = event["type"]
        if kind == "thread.started" and state == "initial":
            state = "thread"
        elif (kind == "item.completed" and state == "thread" and event["item"]["type"] == "error"
              and event["item"].get("severity") == "warning"
              and event["item"].get("message", "").startswith(
                  "Code Mode is unavailable because code-mode host is disabled.")):
            continue
        elif kind == "turn.started" and state == "thread":
            state = "turn"
        elif kind in ("item.started", "item.completed") and state == "turn":
            item = event["item"]
            if item["type"] not in ("agent_message", "reasoning"):
                raise RunnerError("unexpected_agent_tool")
            if item["type"] == "agent_message" and kind == "item.completed":
                if message is not None:
                    raise RunnerError("multiple_agent_messages")
                message = item["text"]
        elif kind == "turn.completed" and state == "turn":
            _record_usage(row, event.get("usage") or {})
            state = "done"
        else:
            raise RunnerError("unexpected_agent_event")
    if state != "done" or not isinstance(message, str):
        raise RunnerError("incomplete_agent_result")
    return strict_json(message)


def _claude_result(stdout: str, row: dict) -> dict:
    obj = strict_json(stdout)
    _record_usage(row, obj.get("usage") or {}, obj.get("total_cost_usd"))
    if (obj.get("type") != "result" or obj.get("subtype") != "success"
            or obj.get("is_error") is not False or obj.get("num_turns", 1) != 1):
        raise RunnerError("incomplete_agent_result")
    return strict_json(obj["result"])


def invoke(
    settings: dict, stage: str, prompt: str, schema: dict, *, usage: list[dict],
    stop: threading.Event | None = None,
) -> dict:
    """Fresh process, fresh cwd, and an allowlisted environment for *every* call."""
    check_stop(stop)
    review = stage == "reviewing"
    agent = settings["reviewer" if review else "writer"]
    model = settings["review_model" if review else "model"]
    command = _executable(agent)
    if not command:
        raise RunnerError("agent_unavailable", "unavailable")
    row = {"agent": agent, "model": model or "cli-default", "stage": stage,
           "input_tokens": None, "output_tokens": None, "cost_usd": None}
    with tempfile.TemporaryDirectory(prefix="warden-cli-") as path:
        home = checked_root(Path(path))
        cwd = home / "empty"
        cwd.mkdir()
        env = clean_env(home)
        _operator_proxy(env)
        env.update(CI="true", NO_COLOR="1", GIT_TERMINAL_PROMPT="0",
                   GIT_CEILING_DIRECTORIES=str(home), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="")
        env["PATH"] = str(Path(command[0]).parent) + os.pathsep + env["PATH"]
        if agent == "codex":
            args = _codex(home, settings, model, schema, env)
        elif agent == "claude":
            args = _claude(home, settings, model, env)
        else:
            args = agy_cli.arguments(command, settings, model, schema, env, cwd, stop)
        data = agy_cli.input_data(prompt) if agent == "antigravity" else prompt.encode("utf-8")
        usage.append(row)
        code, result = run_bounded(
            command + args, cwd=cwd, env=env, data=data, reject_stderr=agent == "antigravity",
            timeout=settings["agent_timeout_seconds"], limit=512 * 1024, stop=stop,
        )
        if code:
            raise RunnerError("agent_exit", "unavailable")
        try:
            stdout = result.decode("utf-8")
            if agent == "codex":
                obj = _codex_result(stdout, row)
            elif agent == "claude":
                obj = _claude_result(stdout, row)
            else:
                obj = agy_cli.result(stdout, row, schema, cwd)
            if not isinstance(obj, dict):
                raise RunnerError("invalid_agent_result")
            rendered = json.dumps(obj, ensure_ascii=False)
            if any(env.get(key) and env[key] in rendered for key in ("CODEX_API_KEY", "ANTHROPIC_API_KEY")):
                raise RunnerError("agent_credential_echo")
            return obj
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            raise RunnerError("invalid_agent_result") from None
