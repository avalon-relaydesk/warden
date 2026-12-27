"""Foreground Windows operations node. Run via windows_node.ps1 in a trusted tree."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from warden.control_plane import WardenControlPlane
from warden.config import load_warden_config
from warden.ops.isolation import _windows_job
from warden.ops.registry import role_keys
from warden.ops.worker import Worker
from warden.server import create_server


class NodeError(Exception):
    """Only fixed diagnostics may reach the console."""


def _system_proxy() -> str:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            enabled, kind = winreg.QueryValueEx(key, "ProxyEnable")
            if kind == winreg.REG_DWORD and enabled == 1:
                raw, kind = winreg.QueryValueEx(key, "ProxyServer")
                if kind == winreg.REG_SZ and isinstance(raw, str):
                    match = re.fullmatch(r"(?:127\.0\.0\.1|localhost):([0-9]{1,5})", raw, re.I | re.ASCII)
                    if match and 1 <= (port := int(match[1])) <= 65535:
                        return f"http://127.0.0.1:{port}"
    except OSError:
        pass
    raise NodeError("Expected an enabled, unauthenticated loopback proxy in Windows Internet Settings.")


def _worker_env(use_system_proxy: bool, projects=()) -> dict[str, str]:
    names = {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP",
             "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CODEX_HOME"}
    # Only active, validated projects can request a provider credential. Never inherit
    # the operator token, notification token or deployment credentials from the shell.
    names.update(role_keys(projects, "worker"))
    env = {k: os.environ[k] for k in names if k in os.environ}
    if use_system_proxy:
        proxy = _system_proxy()
        env.update(WARDEN_USE_SYSTEM_PROXY="1", HTTP_PROXY=proxy, HTTPS_PROXY=proxy)
    return env


def _run_worker(path: Path) -> None:
    # No work before the supervisor owns this process and sends its configuration digest.
    expected = sys.stdin.buffer.readline(66)
    if not expected:
        return
    config = load_warden_config(path)
    if expected != (config.config_digest + "\n").encode("ascii"):
        raise NodeError("Worker configuration changed.")
    cp = WardenControlPlane(config)
    if not cp.ops.keys:
        raise NodeError("Worker has no enabled projects.")
    worker = Worker(cp.ops)

    def watch_parent():
        try:
            os.read(sys.stdin.fileno(), 1)
        finally:
            worker.stop.set()

    # EOF requests a graceful stop even if the console disappeared unexpectedly.
    threading.Thread(target=watch_parent, daemon=True).start()
    worker.queue.beat("worker", worker.instance, "idle")
    sys.stdout.buffer.write(b"1")
    sys.stdout.buffer.flush()
    worker.run()


@contextmanager
def _worker(config, env):
    argv = [sys.executable, "-I", "-S", "-B", "-X", "utf8", str(Path(__file__).resolve()),
            "--config", str(config.config_path), "--worker"]
    close_job = None
    with subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, bufsize=0, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            close_job = _windows_job(proc)
            proc.stdin.write((config.config_digest + "\n").encode("ascii"))
            # A short private acknowledgement, independent of stale heartbeats or other nodes.
            done = threading.Event()
            ack = []

            def receive():
                try:
                    ack.append(proc.stdout.read(1))
                except OSError:
                    pass
                finally:
                    done.set()

            threading.Thread(target=receive, daemon=True).start()
            if not done.wait(20) or ack != [b"1"] or proc.poll() is not None:
                raise NodeError("Worker failed to start. Check the configuration and state directory.")
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            finally:
                if close_job:
                    close_job()


def serve(path: Path, port: int | None, use_system_proxy: bool) -> None:
    cp = WardenControlPlane.from_config_path(path)
    try:
        server = create_server(cp, host="127.0.0.1", port=port)
    except OSError:
        raise NodeError("Cannot bind the local port. Check for an existing node or use -Port 0.") from None
    with server:
        if not cp.ops.keys:
            raise NodeError("Enable control_plane.operations and register an enabled project first.")
        with _worker(cp.config, _worker_env(use_system_proxy, cp.ops.projects.values())) as worker:
            pump = cp.ops.pump
            pump.start()
            try:
                print(f"Warden http://127.0.0.1:{server.server_port}/ (ops + worker, Ctrl+C to stop)", flush=True)
                server.timeout = 0.25
                while worker.poll() is None and pump.thread.is_alive():
                    server.handle_request()
                raise NodeError("Worker or scheduler exited. Check the configuration before restarting.")
            finally:
                pump.stop.set()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--use-system-proxy", action="store_true")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if os.name != "nt" or sys.version_info < (3, 12):
            raise NodeError("Windows and Python 3.12+ are required.")
        os.chdir(ROOT)
        if args.worker:
            _run_worker(args.config)
        else:
            serve(args.config, args.port, args.use_system_proxy)
        return 0
    except KeyboardInterrupt:
        return 0
    except NodeError as exc:
        print(str(exc), file=sys.stderr)
    except Exception:
        print("Warden node failed. Check the configuration, state directory and process permissions.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
