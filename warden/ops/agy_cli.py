"""Private, single-turn Antigravity CLI for Linux. Never load the user's profile."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import threading

from warden.repo_io import checked_root
from warden.ops.isolation import RunnerError, check_stop, clean_env, run_bounded


_VERSION = "1.5.24"
_FLAGS = {
    "--disable-slash-commands", "--effort", "--input-format", "--json-schema",
    "--mode", "--model", "--output-format", "--print-timeout", "--sandbox", "--settings",
}
_POLICY = {
    "agentMode": "plan",
    "toolPermission": "strict",
    "enableTerminalSandbox": True,
    "allowNonWorkspaceAccess": False,
    "disableSlashCommands": True,
    "useG1Credits": False,
    "permissions": {
        "allow": [], "ask": [],
        "deny": ["command(*)", "read_file(*)", "write_file(*)", "read_url(*)",
                 "execute_url(*)", "mcp(*)"],
    },
}


def _user_bus(command: list[str] | None) -> str:
    if sys.platform != "linux" or not command or len(command) != 1:
        raise RunnerError("agy_platform_unavailable", "unavailable")
    import pwd

    uid = os.geteuid()
    if not uid or uid != os.getuid():
        raise RunnerError("agy_user_required", "unavailable")
    try:
        path = Path(command[0])
        home = Path(pwd.getpwuid(uid).pw_dir)
        if path not in (home / ".local/bin/agy", Path("/usr/local/bin/agy"), Path("/usr/bin/agy")):
            raise RunnerError("agy_untrusted_install", "unavailable")
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (uid, 0)
                or info.st_mode & 0o6022 or not os.access(path, os.X_OK)
                or path.resolve(strict=True) != path):
            raise RunnerError("agy_untrusted_install", "unavailable")
        private = False
        for parent in reversed(path.parents):
            info = parent.stat()
            if info.st_uid not in (uid, 0) or (not private and info.st_mode & 0o022):
                raise RunnerError("agy_untrusted_install", "unavailable")
            # A mode-0700 ancestor prevents other users entering a user-local bin.
            private |= info.st_uid == uid and not info.st_mode & 0o011
        # Only the CLI talks to Secret Service. Never inherit arbitrary bus
        # addresses or copy token files into the temporary profile.
        runtime = Path("/run/user") / str(uid)
        bus = runtime / "bus"
        directory, socket = runtime.lstat(), bus.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != uid
                or directory.st_mode & 0o077 or not stat.S_ISSOCK(socket.st_mode)
                or socket.st_uid != uid or bus.resolve(strict=True) != bus):
            raise RunnerError("agy_user_bus_unavailable", "unavailable")
        return "unix:path=" + bus.as_posix()
    except (OSError, KeyError, RuntimeError):
        raise RunnerError("agy_local_profile_unavailable", "unavailable") from None


def available(command: list[str] | None) -> bool:
    """Static doctor check only. No execution, account check or model request."""
    try:
        _user_bus(command)
        return True
    except RunnerError:
        return False


def _empty_workspace(cwd: Path) -> None:
    # Antigravity searches ancestor customizations within a Git or JJ repo.
    try:
        if cwd.resolve(strict=True) != cwd or any(cwd.iterdir()):
            raise RunnerError("agy_workspace_not_empty", "unavailable")
        for parent in cwd.parents:
            for entry in (".git", ".jj"):
                try:
                    (parent / entry).lstat()
                except FileNotFoundError:
                    continue
                raise RunnerError("agy_nested_workspace", "unavailable")
    except (OSError, RuntimeError):
        raise RunnerError("agy_workspace_unavailable", "unavailable") from None


def preflight(command: list[str], stop: threading.Event | None = None) -> str:
    """Verify the known CLI contract without sending any prompt or exposing the bus."""
    check_stop(stop)
    _user_bus(command)
    with tempfile.TemporaryDirectory(prefix="warden-agy-check-") as tmp:
        root = checked_root(Path(tmp))
        env = clean_env(root)
        env.update(CI="true", NO_COLOR="1")
        cwd = root / "empty"
        cwd.mkdir()
        _empty_workspace(cwd)
        for option in ("--version", "--help"):
            # The Linux build writes help to stderr. Only metadata probes
            # merge streams. A model run must reject any stderr notice.
            code, output = run_bounded(
                command + [option], cwd=cwd, env=env, timeout=5, limit=65536,
                merge_stderr=True, stop=stop,
            )
            if code:
                raise RunnerError("agy_probe_unavailable", "unavailable")
            if option == "--version" and output.strip() != _VERSION.encode():
                raise RunnerError("agy_version_unverified", "unavailable")
            if option == "--help":
                help_text = output.decode("utf-8", errors="replace")
                if not _FLAGS.issubset(re.findall(r"--[a-z-]+", help_text)) or "stream-json" not in help_text:
                    raise RunnerError("agy_flags_unavailable", "unavailable")
    return _VERSION


def input_data(prompt: str) -> bytes:
    """One text message, one LF, then EOF. Never place prompt content on argv."""
    line = json.dumps({"event": "user", "message": {"content": prompt}}, ensure_ascii=False)
    return (line + "\n").encode("utf-8")


def arguments(
    command: list[str], settings: dict, model: str, schema: dict, env: dict, cwd: Path,
    stop: threading.Event | None,
) -> list[str]:
    if settings.get("visibility") != "private":
        raise RunnerError("agy_private_only", "unavailable")
    if (settings.get("effort") != "high" or (model and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", model)) or "orchestrator" in model.lower()):
        raise RunnerError("agy_model_unavailable", "unavailable")
    home = Path(env["HOME"])
    if home != cwd.parent or set(home.iterdir()) != {cwd}:
        raise RunnerError("agy_unclean_profile", "unavailable")
    _empty_workspace(cwd)
    preflight(command, stop)
    env.update(PATH=os.defpath, DBUS_SESSION_BUS_ADDRESS=_user_bus(command))
    args = [
        "--input-format", "stream-json", "--output-format", "stream-json",
        "--disable-slash-commands", "--mode", "plan", "--sandbox", "--effort", "high",
        "--settings", json.dumps(_POLICY), "--print-timeout", f"{settings['agent_timeout_seconds']}s",
        "--json-schema", json.dumps(schema),
    ]
    return args + (["--model", model] if model else [])


def result(stdout: str, row: dict, schema: dict, cwd: Path) -> dict:
    """Accept exactly one tool-free, strict-mode exchange. Never log the stream."""
    from warden.ops.agent_cli import _record_usage, strict_json

    state = "initial"
    response_index = None
    for line in stdout.split("\n"):
        if not line.strip():
            continue
        event = strict_json(line)
        kind = event["event"]
        if kind not in ("init", "step_update", "result") or event.keys() - {
                "event", "conversation_id", kind}:
            raise RunnerError("unexpected_agent_event")
        payload = event[kind]
        if not isinstance(payload, dict) or payload.keys() & {
                "tool_name", "tool_info", "subagent_info", "agent", "error"}:
            raise RunnerError("unexpected_agent_tool")
        if kind == "init" and state == "initial":
            session = event["conversation_id"]
            model = payload.get("model", "cli-default")
            if (not isinstance(session, str) or not session or payload.get("permission_mode") != "strict"
                    or payload.get("cwd") != str(cwd) or payload.get("json_schema") != schema
                    or not isinstance(model, str) or "orchestrator" in model.lower()
                    or (row["model"] != "cli-default" and model != row["model"])):
                raise RunnerError("agy_session_unverified", "unavailable")
            tools = payload["tools"]
            if not isinstance(tools, list) or any(not isinstance(t, str) or "mcp" in t.lower() for t in tools):
                raise RunnerError("unexpected_agent_tool")
            state = "input"
            continue
        if (state in ("initial", "done") or payload.get("conversation_id") != session
                or event.get("conversation_id", session) != session):
            raise RunnerError("unexpected_agent_event")
        if kind == "step_update":
            step, status, index = payload["step_type"], payload["state"], payload["step_index"]
            if status not in ("ACTIVE", "DONE") or type(index) is not int or index < 0:
                raise RunnerError("unexpected_agent_event")
            if step == "user_input" and state == "input" and index == 0:
                if status == "DONE":
                    state = "answer"
            elif step == "agent_response" and state == "answer" and index > 0:
                if response_index not in (None, index):
                    raise RunnerError("multiple_agent_messages")
                response_index = index
                if status == "DONE":
                    state = "result"
            elif step != "checkpoint" or state != "result":
                raise RunnerError("unexpected_agent_event")
        elif kind == "result" and state == "result":
            if (payload["status"] != "SUCCESS" or type(payload["num_turns"]) is not int
                    or payload["num_turns"] != 1 or payload.get("json_schema") != schema):
                raise RunnerError("incomplete_agent_result")
            obj = strict_json(payload["response"])
            if not isinstance(obj, dict) or obj != payload["structured_output"]:
                raise RunnerError("invalid_agent_result")
            _record_usage(row, payload.get("usage") or {})
            state = "done"
        else:
            raise RunnerError("unexpected_agent_event")
    if state != "done":
        raise RunnerError("incomplete_agent_result")
    if any(cwd.iterdir()):
        raise RunnerError("agy_workspace_changed")
    return obj
