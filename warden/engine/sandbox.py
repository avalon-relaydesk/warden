"""Controlled read-only search/range harness for Tier 2A Coding Agent sandbox (forbids whole-file cat)."""
from __future__ import annotations

from pathlib import Path
import re
from typing import Any


MAX_RG_MATCHES = 30
MAX_RG_OUTPUT_BYTES = 4000
MAX_READ_LINES = 150
MAX_READ_OUTPUT_BYTES = 6000
SKIP_DIRS = frozenset({".git", ".venv", ".relay", ".warden-state", "node_modules", "__pycache__", "target"})


def _resolve_confined(workspace: Path, rel_path: str) -> Path:
    ws = Path(workspace).resolve()
    raw = str(rel_path or ".").replace("\\", "/").strip()
    if raw.startswith("/") or ".." in Path(raw).parts:
        raise PermissionError(f"Path traversal denied: {rel_path!r}")
    candidate = (ws / raw).resolve()
    if candidate != ws and ws not in candidate.parents:
        raise PermissionError(f"Path escapes workspace root: {rel_path!r}")
    if ".git" in candidate.relative_to(ws).parts:
        raise PermissionError("Access to .git metadata is forbidden inside sandbox")
    return candidate


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    cut = raw[: max(0, max_bytes - 32)].decode("utf-8", errors="ignore")
    return cut + "\n[... output truncated ...]", True


def rg_search(
    workspace: Path,
    pattern: str,
    rel_path: str = ".",
    *,
    max_matches: int = MAX_RG_MATCHES,
    max_bytes: int = MAX_RG_OUTPUT_BYTES,
) -> dict[str, Any]:
    if not pattern or len(pattern) > 256:
        raise ValueError("Search pattern must be 1..256 chars")
    regex = re.compile(pattern)
    target = _resolve_confined(workspace, rel_path)
    ws = Path(workspace).resolve()
    limit = max(1, min(int(max_matches), MAX_RG_MATCHES))

    files: list[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        for item in sorted(target.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            if any(p in SKIP_DIRS for p in item.relative_to(ws).parts):
                continue
            files.append(item)
    else:
        raise FileNotFoundError(f"Search path not found: {rel_path}")

    lines_out: list[str] = []
    for fpath in files:
        if len(lines_out) >= limit:
            break
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if b"\0" in raw or len(raw) > 2 * 1024 * 1024:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel_str = fpath.relative_to(ws).as_posix()
        for lineno, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                lines_out.append(f"{rel_str}:{lineno}: {line[:220]}")
                if len(lines_out) >= limit:
                    break

    joined, truncated = _truncate_utf8("\n".join(lines_out), min(max_bytes, MAX_RG_OUTPUT_BYTES))
    return {
        "ok": True,
        "matches": len(lines_out),
        "truncated": truncated or len(lines_out) >= limit,
        "output": joined,
    }


def read_range(
    workspace: Path,
    rel_path: str,
    start_line: int = 1,
    max_lines: int = MAX_READ_LINES,
    *,
    max_bytes: int = MAX_READ_OUTPUT_BYTES,
) -> dict[str, Any]:
    target = _resolve_confined(workspace, rel_path)
    if target.is_symlink() or not target.is_file():
        raise FileNotFoundError(f"Readable regular file not found: {rel_path}")
    start = max(1, int(start_line))
    count = max(1, min(int(max_lines), MAX_READ_LINES))
    raw = target.read_bytes()
    if b"\0" in raw:
        raise ValueError(f"Binary file cannot be read in sandbox: {rel_path}")
    all_lines = raw.decode("utf-8", errors="replace").splitlines()
    total_lines = len(all_lines)
    window = all_lines[start - 1 : start - 1 + count]
    numbered = [f"{idx}: {line}" for idx, line in enumerate(window, start=start)]
    joined, truncated = _truncate_utf8("\n".join(numbered), min(max_bytes, MAX_READ_OUTPUT_BYTES))
    return {
        "ok": True,
        "path": target.relative_to(Path(workspace).resolve()).as_posix(),
        "start_line": start,
        "end_line": start + len(window) - 1 if window else start,
        "total_lines": total_lines,
        "truncated": truncated or (start - 1 + len(window) < total_lines),
        "content": joined,
    }
