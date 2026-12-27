"""Narrow file and Git plumbing for observing a local working tree.

Do not use Git status, diff, checkout or hash-object here. They can refresh
the index, invoke repository-defined filters, or run external diff drivers.
"""
from __future__ import annotations

import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
from typing import Iterator


GIT_TIMEOUT_SECONDS = 15
MAX_FILE_BYTES = 4 * 1024 * 1024


class ObservationError(ValueError):
    """A public error code. Never include Git stderr, output or filenames."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _check_entry(path: Path) -> None:
    try:
        entry = path.lstat()
    except FileNotFoundError:
        return
    if (
        not (stat.S_ISREG(entry.st_mode) or stat.S_ISDIR(entry.st_mode))
        or getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ObservationError("unsafe_path")


def checked_root(root: Path) -> Path:
    """Reject remote paths and link traversal before resolving the root."""
    if str(root).startswith(("\\\\", "//")):
        raise ObservationError("unsafe_path")
    root = Path(os.path.abspath(root))
    if os.name == "nt" and any(
        ":" in part or part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()
        for part in root.parts[1:]
    ):
        raise ObservationError("unsafe_path")
    for parent in reversed(root.parents):
        _check_entry(parent)
    _check_entry(root)
    # Windows TEMP may contain 8.3 names while Git reports long paths. Only
    # expand a verified existing path. Inspect both spellings, including parents.
    if os.name == "nt" and "~" in str(root) and root.exists():
        expanded = root.resolve(strict=True)
        if str(expanded).startswith(("\\\\", "//")):
            raise ObservationError("unsafe_path")
        for parent in reversed(expanded.parents):
            _check_entry(parent)
        _check_entry(expanded)
        if not root.samefile(expanded):
            raise ObservationError("unstable_repository")
        return expanded
    return root


def checked_path(root: Path, relative: str | Path) -> Path:
    """Only local, ordinary files/directories below root, never Git metadata."""
    text = str(relative)
    win = PureWindowsPath(text)
    if (
        not win.parts or win.anchor or "\x00" in text
        or any(
            p in {"..", "."} or p.casefold() in {".git", "git~1"} or p.endswith((" ", "."))
            or ":" in p or PureWindowsPath(p).is_reserved()
            for p in win.parts
        )
    ):
        raise ObservationError("unsafe_path")
    path = checked_root(root)
    for part in Path(text).parts:
        path = path / part
        _check_entry(path)
    return path


def read_file(path: Path, *, limit: int = MAX_FILE_BYTES, truncate: bool = False) -> bytes:
    """Bounded read for an already checked path. Reject a replaced leaf."""
    path = checked_root(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink > 1:
        raise ObservationError("unsafe_path")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ObservationError("unstable_repository")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ObservationError("unstable_repository")
    if len(data) > limit and not truncate:
        raise ObservationError("file_too_large")
    return data


def checked_files(root: Path, directory: Path) -> Iterator[Path]:
    """Walk explicitly so an unreadable directory never silently disappears."""
    pending = [checked_path(root, directory.relative_to(root))]
    while pending:
        for child in pending.pop().iterdir():
            path = checked_path(root, child.relative_to(root))
            if path.is_dir():
                pending.append(path)
            else:
                yield path


def _git_dir(root: Path) -> Path:
    marker = root / ".git"
    _check_entry(marker)
    if marker.is_dir():
        for name in ("config", "HEAD", "index", "objects", "refs", "info"):
            _check_entry(marker / name)
        return marker
    if not marker.is_file():
        raise ObservationError("not_git_repository")
    # A linked worktree has a regular .git file plus a reciprocal gitdir link.
    header = read_file(marker, limit=8192).decode("utf-8").rstrip("\r\n")
    if not header.startswith("gitdir: "):
        raise ObservationError("not_git_repository")
    gitdir = checked_root(root / header[8:])
    backlink = gitdir / "gitdir"
    _check_entry(backlink)
    if not backlink.is_file():
        raise ObservationError("unsafe_path")
    linked = read_file(backlink, limit=8192).decode("utf-8").rstrip("\r\n")
    if checked_root(gitdir / linked) != marker:
        raise ObservationError("unsafe_path")
    for name in ("config.worktree", "HEAD", "index", "commondir"):
        _check_entry(gitdir / name)
    # Standard linked worktrees store shared metadata in .git/worktrees/<id>/../..
    common = read_file(gitdir / "commondir", limit=8192).decode("utf-8").rstrip("\r\n")
    if checked_root(gitdir / common) != gitdir.parent.parent:
        raise ObservationError("unsafe_path")
    for name in ("config", "objects", "refs", "info"):
        _check_entry(gitdir.parent.parent / name)
    return gitdir


def git_directory(root: Path) -> Path:
    """Require an actual working tree here, without falling back to a parent."""
    root = checked_root(root)
    if not root.is_dir():
        raise ObservationError("missing_path")
    return _git_dir(root)


# Keep commands fixed. Adding a new Git operation requires checking whether it
# can run a user-defined subprocess or write to the observed working tree.
_READS = frozenset({
    ("rev-parse", "--show-toplevel"),
    ("rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD"),
    ("log", "-1", "--format=%cI", "--no-show-signature"),
    ("rev-list", "--all", "--count"),
    ("for-each-ref", "--format=%(refname:strip=2)", "refs/tags/"),
    ("ls-files", "-z"),
    ("ls-files", "--stage", "-z"),
    ("ls-files", "--debug", "-z"),
    ("ls-files", "-coz", "--exclude-standard"),
    ("ls-tree", "-r", "-z", "--full-tree", "HEAD"),
})


def _git_read(root: Path, args: tuple[str, ...], stdin: bytes | None = None) -> bytes:
    root = checked_root(root)
    gitdir = _git_dir(root)
    # Inherit only what the OS needs to start Git. In particular, ignore
    # inherited GIT_DIR, GIT_CONFIG_*, credential helpers and tracing options.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if key in os.environ}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_DIR": str(gitdir),
        "GIT_WORK_TREE": str(root),
        "LC_ALL": "C",
    })
    command = [
        "git", "--no-optional-locks", "--no-pager", "-C", str(root),
        "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull,
        "-c", "core.untrackedCache=false", "-c", "core.excludesFile=" + os.devnull,
        "-c", "core.attributesFile=" + os.devnull, "-c", "maintenance.auto=false",
        "-c", "submodule.recurse=false", "-c", "gc.auto=0", *args,
    ]
    try:
        proc = subprocess.run(
            command, input=stdin or b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT_SECONDS, env=env,
        )
    except FileNotFoundError:
        raise ObservationError("git_unavailable") from None
    except subprocess.TimeoutExpired:
        raise ObservationError("git_timeout") from None
    if proc.returncode and not (args[0] == "check-ignore" and proc.returncode == 1):
        if args == ("rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD"):
            if not proc.stdout:
                raise ObservationError("git_error")
            raise ObservationError("empty_repository")
        raise ObservationError("git_error")
    return proc.stdout


def git_bytes(root: Path, *args: str) -> bytes:
    if args not in _READS:
        raise ValueError("Unsupported observer Git operation")
    return _git_read(root, args)


def git_ignored(root: Path, names: bytes) -> bytes:
    return _git_read(root, ("check-ignore", "--no-index", "-z", "--stdin"), names)


def git_attributes(root: Path, names: set[str]) -> dict[str, dict[str, bytes]]:
    """Read attributes as data, without running filter programs."""
    records = _git_read(
        root, ("check-attr", "-z", "--stdin", "filter", "text"),
        b"".join(os.fsencode(p) + b"\0" for p in names),
    ).split(b"\0")
    attrs: dict[str, dict[str, bytes]] = {}
    for path, key, value in zip(records[::3], records[1::3], records[2::3]):
        attrs.setdefault(os.fsdecode(path), {})[key.decode("ascii")] = value
    return attrs


_INDEX_STAT = re.compile(
    rb"([^\0]+)\0  ctime: [^\n]*\n  mtime: (\d+):(\d+)\n  dev: [^\n]*\n  uid: [^\n]*\n  size: (\d+)\tflags: [^\n]*\n"
)


def index_stats(root: Path) -> dict[str, tuple[int, int]]:
    """Only use a recognized Git debug format as *additional* CRLF evidence."""
    data = git_bytes(root, "ls-files", "--debug", "-z")
    stats = {}
    pos = 0
    while pos < len(data):
        match = _INDEX_STAT.match(data, pos)
        if not match:
            return {}  # Unknown version of the optional debug format.
        path, sec, ns, size = match.groups()
        stats[os.fsdecode(path)] = (int(size), int(sec) * 1_000_000_000 + int(ns))
        pos = match.end()
    return stats
