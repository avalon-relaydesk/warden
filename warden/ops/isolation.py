"""Bounded child processes and a fail-closed, offline Linux unittest profile.

Running a process in a clean working directory is *not* an OS sandbox. Only
trusted executables belong in run_bounded. Project code requires run_unittest.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import threading
import time


class RunnerError(Exception):
    """Only constant, public diagnostic codes cross the process boundary."""

    def __init__(self, code: str, status: str = "failed"):
        self.code = code
        self.status = status
        super().__init__(code)


def check_stop(stop: threading.Event | None) -> None:
    if stop is not None and stop.is_set():
        raise RunnerError("cancelled", "cancelled")


def clean_env(home: Path) -> dict[str, str]:
    env = dict(HOME=str(home), TEMP=str(home), TMP=str(home), TMPDIR=str(home),
               PATH=os.defpath, LANG="C.UTF-8", LC_ALL="C.UTF-8")
    if os.name == "nt":
        system = Path(os.environ["SYSTEMROOT"])
        env.update(SYSTEMROOT=str(system), WINDIR=str(system), PATH=str(system / "System32"),
                   USERPROFILE=str(home), APPDATA=str(home), LOCALAPPDATA=str(home))
    return env


def _windows_job(child: subprocess.Popen):
    """Own descendants, including a CLI's native binary launched by a Node shim."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    if not job or not kernel.AssignProcessToJobObject(job, int(child._handle)):
        if job:
            kernel.CloseHandle(job)
        raise RunnerError("process_isolation_unavailable", "unavailable")

    def close():
        kernel.TerminateJobObject(job, 1)
        kernel.CloseHandle(job)

    return close


def run_bounded(
    argv: list[str], *, cwd: Path, env: dict[str, str], data: bytes = b"",
    timeout: float = 15, limit: int = 256 * 1024, stop: threading.Event | None = None,
    reject_stderr: bool = False, merge_stderr: bool = False,
) -> tuple[int, bytes]:
    """No command shell, inherited stdin, unbounded communicate(), or stderr logs."""
    check_stop(stop)
    if merge_stderr and reject_stderr:
        raise ValueError("Cannot reject and merge stderr together")
    if len(data) > 512 * 1024:
        raise RunnerError("input_limit")
    deadline = time.monotonic() + timeout
    try:
        child = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            bufsize=0, close_fds=True, shell=False,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError:
        raise RunnerError("process_unavailable", "unavailable") from None

    result = bytearray()
    overflow, io_failed, warning = threading.Event(), threading.Event(), threading.Event()

    def drain(stream, capture):
        remaining = limit if capture else 128 * 1024
        try:
            with stream:
                while chunk := stream.read(16384):
                    remaining -= len(chunk)
                    if remaining < 0:
                        overflow.set()
                        break
                    if capture:
                        result.extend(chunk)
                    elif reject_stderr:
                        warning.set()
        except OSError:
            io_failed.set()

    def feed():
        try:
            with child.stdin:
                view = memoryview(data)
                while view:
                    written = child.stdin.write(view)
                    if not written:
                        raise BrokenPipeError()
                    view = view[written:]
        except OSError:
            io_failed.set()

    threads = [
        threading.Thread(target=drain, args=(child.stdout, True), daemon=True),
        threading.Thread(target=feed, daemon=True),
    ]
    if child.stderr is not None:
        threads.append(threading.Thread(target=drain, args=(child.stderr, False), daemon=True))
    close_job = None
    try:
        if os.name == "nt":
            close_job = _windows_job(child)
        for thread in threads:
            thread.start()
        while True:
            check_stop(stop)
            if overflow.is_set():
                raise RunnerError("output_limit")
            if time.monotonic() >= deadline:
                raise RunnerError("process_timeout")
            if child.poll() is not None and not any(t.is_alive() for t in threads):
                if overflow.is_set():
                    raise RunnerError("output_limit")
                if io_failed.is_set():
                    raise RunnerError("process_io")
                if warning.is_set():
                    raise RunnerError("unexpected_process_warning")
                return child.returncode, bytes(result)
            try:
                child.wait(timeout=0.05)
                if any(t.is_alive() for t in threads):
                    time.sleep(0.005)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if close_job:
            close_job()
        elif os.name != "nt":
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if child.poll() is None:
            child.kill()
        child.wait(timeout=2)
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=0.2)
        for stream in (child.stdin, child.stdout, child.stderr):
            if stream is not None:
                stream.close()


@dataclass(frozen=True)
class Checks:
    profile: str
    cases: int
    failures: int
    suite: str


def run_unittest(tree: Path, timeout: int, stop: threading.Event | None) -> Checks:
    """Only the isolated Linux worker may import project modules, even for a baseline."""
    from .linux_sandbox import run_unittest as run_linux_unittest

    return run_linux_unittest(tree, timeout, stop)
