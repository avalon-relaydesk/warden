"""A fixed, single-process Linux unittest worker for small pure Python projects.

The parent only sends an explicit source snapshot. No project import, compilation
or test discovery occurs until *both* kernel policies have passed live checks.
Run this file as an isolated system-Python script, never as a project module.
"""
from __future__ import annotations

import errno
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import unittest

if __name__ != "__main__":
    from .isolation import Checks, RunnerError, check_stop, run_bounded


_PYTHON = "/usr/bin/python3"
_LIMIT = 512 * 1024
_STAGES = {
    80: "sandbox_unavailable",
    81: "sandbox_limits_unavailable",
    82: "sandbox_landlock_unavailable",
    83: "sandbox_seccomp_unavailable",
    84: "sandbox_self_check_failed",
    85: "unittest_suite_invalid",
}


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError


def _snapshot(tree: Path) -> bytes:
    """Only Source.materialize's private, fresh a/b trees are valid inputs."""
    _require(tree.name in ("a", "b") and tree.parent.name.startswith("warden-job-")
             and tree.is_absolute() and tree.resolve(strict=True) == tree and tree.is_dir())
    if sys.platform == "linux":
        private = tree.parent.stat()
        _require(private.st_uid == os.getuid() and not private.st_mode & 0o077)
    files = {}
    total = 0
    for path in tree.rglob("*"):
        info = path.lstat()
        _require(not path.is_symlink() and not path.is_junction())
        if stat.S_ISDIR(info.st_mode):
            continue
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and path.suffix == ".py" and info.st_size <= 32768 and len(files) < 37)
        name = path.relative_to(tree).as_posix()
        _require(len(name) <= 180 and all(part.isidentifier() for part in name[:-3].split("/")))
        total += info.st_size
        _require(total <= 128 * 1024)
        data = path.read_bytes()
        _require(len(data) == info.st_size)
        files[name] = data.decode("utf-8")
    _require(any(_is_test(name) for name in files))
    return json.dumps(files, ensure_ascii=False).encode("utf-8")


def _evidence(raw: bytes) -> Checks:
    try:
        report = json.loads(raw.decode("ascii"))
        _require(type(report) is list)
        count, failures, suite = report
        if (type(count) is int and 1 <= count <= 10000 and type(failures) is int
                and 0 <= failures <= count and isinstance(suite, str)
                and re.fullmatch("[a-f0-9]{64}", suite)):
            return Checks("python-unittest", count, failures, suite)
    except (ValueError, TypeError, RecursionError):
        pass
    raise RunnerError("invalid_test_evidence", "needs_review")


def run_unittest(tree: Path, timeout: int, stop: threading.Event | None) -> Checks:
    check_stop(stop)
    if (sys.platform != "linux" or os.geteuid() == 0 or not Path(_PYTHON).is_file()
            or type(timeout) is not int or not 1 <= timeout <= 120):
        raise RunnerError("sandbox_unavailable", "unavailable")
    try:
        payload = _snapshot(tree)
    except (ValueError, OSError, RuntimeError):
        raise RunnerError("sandbox_snapshot_invalid", "needs_review") from None
    code, raw = run_bounded(
        [_PYTHON, "-I", "-S", "-B", str(Path(__file__).resolve())],
        cwd=Path("/"), env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}, data=payload,
        timeout=timeout, limit=256, stop=stop, reject_stderr=True,
    )
    if code == 85:
        raise RunnerError(_STAGES[code], "needs_review")
    if code:
        raise RunnerError(_STAGES.get(code, "sandbox_worker_failed"), "unavailable")
    return _evidence(raw)


def _prepare() -> None:
    """Only trusted distribution modules are imported in this phase."""
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and sys.maxsize == 2**63 - 1 and sys.implementation.name == "cpython"
             and sys.version_info[:2] == (3, 12) and sys.flags.isolated
             and sys.flags.no_site and sys.flags.dont_write_bytecode
             and os.getcwd() == "/" and 0 not in os.getgroups())
    # Pin the runtime modules used by the runner and common pure computations.
    for module in ("ctypes", "datetime", "decimal", "difflib", "fractions", "math",
                   "mmap", "random", "resource", "socket", "statistics", "typing",
                   "unittest.mock"):
        importlib.import_module(module)
    info = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    for key in ("Uid", "Gid"):
        ids = set(map(int, info[key].split()))
        _require(len(ids) == 1 and 0 not in ids)
    _require(int(info["Threads"]) == 1 and int(info["TracerPid"]) == 0)
    _require(all(int(info[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapAmb")))
    _require(all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0, 1, 2)))


def _limits(libc) -> None:
    import resource

    for key, n in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 20),
                   (resource.RLIMIT_NPROC, 0), (resource.RLIMIT_FSIZE, 0),
                   (resource.RLIMIT_NOFILE, 16), (resource.RLIMIT_AS, 256 << 20),
                   (resource.RLIMIT_MEMLOCK, 0), (resource.RLIMIT_STACK, 8 << 20)):
        hard = resource.getrlimit(key)[1]
        limit = n if hard == resource.RLIM_INFINITY else min(n, hard)
        resource.setrlimit(key, (limit, limit))
        _require(resource.getrlimit(key) == (limit, limit))
    # PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS and their readbacks.
    parent = os.getppid()
    _require(parent > 1 and libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0
             and os.getppid() == parent)
    _require(libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0)
    _require(libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(39, 0, 0, 0, 0) == 1)


def _denied(number, operation, *args) -> None:
    try:
        operation(*args)
    except OSError as exc:
        _require(exc.errno == number)
        return
    raise ValueError


def _landlock(libc) -> None:
    import ctypes as c

    # Native x86-64 landlock_create_ruleset / landlock_restrict_self. ABI 3
    # handles the first 15 filesystem rights, through TRUNCATE. No allow rules.
    create, restrict = 444, 446
    _require(libc.syscall(create, None, 0, 1) >= 3)
    rights = c.c_uint64((1 << 15) - 1)
    fd = libc.syscall(create, c.byref(rights), c.sizeof(rights), 0)
    _require(fd >= 3)
    try:
        os.close(os.open(_PYTHON, os.O_RDONLY))
        _require(libc.syscall(restrict, fd, 0) == 0)
    finally:
        os.close(fd)
    _denied(errno.EACCES, os.open, _PYTHON, os.O_RDONLY)
    _denied(errno.EACCES, os.open, "/", os.O_RDONLY | os.O_DIRECTORY)


def _seccomp(lib) -> None:
    import ctypes as c
    import mmap

    class Comparison(c.Structure):
        _fields_ = [("arg", c.c_uint), ("op", c.c_int), ("a", c.c_uint64), ("b", c.c_uint64)]

    lib.seccomp_arch_native.restype = c.c_uint32
    _require(lib.seccomp_arch_native() == 0xC000003E)  # AUDIT_ARCH_X86_64
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint32, c.c_int,
                                           c.c_uint, c.POINTER(Comparison)]
    lib.seccomp_load.argtypes = lib.seccomp_release.argtypes = [c.c_void_p]
    lib.seccomp_release.restype = None
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)  # SCMP_ACT_ERRNO
    _require(bool(ctx))

    def allow(name, *equal):
        nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        _require(nr >= 0)
        args = (Comparison * len(equal))(*(Comparison(i, 4, v, 0) for i, v in equal))  # SCMP_CMP_EQ
        _require(lib.seccomp_rule_add_array(ctx, 0x7FFF0000, nr, len(equal), args) == 0)

    try:
        for name in ("exit", "exit_group", "brk", "munmap", "rt_sigreturn"):
            allow(name)
        allow("write", (0, 1))  # Only the bounded results pipe.
        allow("mmap", (2, mmap.PROT_READ | mmap.PROT_WRITE),
              (3, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
        for clock in (0, 1):  # CLOCK_REALTIME and CLOCK_MONOTONIC
            allow("clock_gettime", (0, clock))
        _require(lib.seccomp_load(ctx) == 0)
    finally:
        lib.seccomp_release(ctx)


def _probe(libc, pid: int) -> None:
    import ctypes as c
    import socket

    _denied(errno.EPERM, os.stat, "/")
    _denied(errno.EPERM, os.open, _PYTHON, os.O_RDONLY)
    _denied(errno.EPERM, os.read, 0, 1)
    _denied(errno.EPERM, os.write, 2, b"")
    _denied(errno.EPERM, os.kill, pid, 0)
    _denied(errno.EPERM, socket.socket, socket.AF_INET, socket.SOCK_STREAM)
    _denied(errno.EPERM, socket.socket, socket.AF_UNIX, socket.SOCK_STREAM)
    # clone3 with a zero-sized argument cannot create a task even without a filter.
    c.set_errno(0)
    _require(libc.syscall(435, None, 0) == -1 and c.get_errno() == errno.EPERM)


def _is_test(path: str) -> bool:
    return path.startswith("tests/") and path.rsplit("/", 1)[1].startswith("test") and path.endswith(".py")


class _Sources:
    """An import finder/loader over the selected, UTF-8 in-memory sources."""

    def __init__(self, files: dict[str, str]):
        self.modules = {}
        self.packages = set()
        for path, source in files.items():
            parts = path[:-3].split("/")
            if parts[-1] == "__init__":
                parts.pop()
                self.packages.add(".".join(parts))
            _require(parts and parts[0] not in sys.stdlib_module_names)
            name = ".".join(parts)
            _require(name not in self.modules)
            self.modules[name] = ("/app/" + path, source)
            self.packages.update(".".join(parts[:i]) for i in range(1, len(parts)))
        _require(all(self.modules[p][0].endswith("/__init__.py")
                     for p in self.packages & self.modules.keys()))

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.modules or fullname in self.packages:
            return importlib.machinery.ModuleSpec(fullname, self, is_package=fullname in self.packages)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        if module.__name__ in self.modules:
            filename, source = self.modules[module.__name__]
            module.__file__ = filename
            exec(compile(source, filename, "exec", dont_inherit=True), vars(module))


def _run(files: dict[str, str]) -> bytes:
    """Called only after kernel isolation. No path-based importer remains."""
    loader = _Sources(files)
    sys.meta_path[:] = [importlib.machinery.BuiltinImporter, importlib.machinery.FrozenImporter, loader]
    sys.path.clear()
    sys.path_hooks.clear()
    sys.path_importer_cache.clear()
    suite = unittest.TestSuite()
    for path in sorted(files):
        if _is_test(path):
            module = importlib.import_module(path[:-3].replace("/", "."))
            cases = unittest.defaultTestLoader.loadTestsFromModule(module)
            _require(cases.countTestCases() > 0)
            suite.addTests(cases)

    def ids(item):
        if isinstance(item, unittest.TestSuite):
            for child in item:
                yield from ids(child)
        else:
            yield item.id()

    names = sorted(ids(suite))
    _require(1 <= len(names) <= 10000 and len(set(names)) == len(names))
    result = unittest.TestResult()
    suite.run(result)
    _require(len(names) == result.testsRun and not (result.errors or result.skipped
             or result.expectedFailures or result.unexpectedSuccesses or result.shouldStop))
    digest = hashlib.sha256(json.dumps(names).encode()).hexdigest()
    return json.dumps([len(names), len(result.failures), digest]).encode("ascii")


def _worker() -> None:
    stage = 80
    try:
        raw = sys.stdin.buffer.read(_LIMIT + 1)
        _require(0 < len(raw) <= _LIMIT)
        _prepare()
        import ctypes as c

        libc = c.CDLL(None, use_errno=True)
        libc.syscall.restype = c.c_long
        # Resolve the shared library before closing the filesystem.
        stage = 83
        seccomp = c.CDLL("libseccomp.so.2")
        pid = os.getpid()
        stage = 81
        _limits(libc)
        stage = 82
        _landlock(libc)
        stage = 83
        _seccomp(seccomp)
        stage = 84
        _probe(libc, pid)
        stage = 85
        report = _run(json.loads(raw.decode("utf-8")))
        _require(os.write(1, report) == len(report))
        stage = 0
    except BaseException:
        pass
    os._exit(stage)


if __name__ == "__main__":
    _worker()
