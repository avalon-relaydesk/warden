"""Strict, read-only replay of ordinary Git unified text patches.

No Git invocation, fuzzy matching, filesystem staging or target code execution.
Lines are LF-normalized, including when a checkout uses CRLF.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from io import StringIO
from itertools import pairwise
from pathlib import Path, PureWindowsPath
import re

from warden.repo_io import MAX_FILE_BYTES, checked_path, checked_root, read_file


_HEADER = re.compile(r"diff --git a/(.+?) b/(.+)")
_INDEX = re.compile(r"index ([0-9a-f]{4,64})\.\.([0-9a-f]{4,64})(?: (100644|100755))?")
_HUNK = re.compile(r"@@ -([0-9]{1,9})(?:,([0-9]{1,9}))? \+([0-9]{1,9})(?:,([0-9]{1,9}))? @@(?: .*)?")
_NO_NEWLINE = r"\ No newline at end of file"


class PatchError(ValueError):
    """A public diagnostic code, never source contents."""


@dataclass
class Hunk:
    old_start: int
    new_start: int
    old: list[str]
    new: list[str]


@dataclass
class FilePatch:
    path: str
    operation: str = "modify"
    index: tuple[str, str] | None = None
    hunks: list[Hunk] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)


def valid_relative_path(path: str) -> bool:
    """Use one spelling across policy, Git headers and the host filesystem."""
    return bool(path) and path == path.strip() and not re.search(r'[\x00-\x1f\x7f\\:"<>|?*]', path) and all(
        part not in {"", ".", ".."} and part.casefold() != ".git"
        and not part.endswith((" ", ".")) and not PureWindowsPath(part).is_reserved()
        for part in path.split("/")
    )


def _parse_hunk(patch: FilePatch, lines: list[str], i: int) -> int:
    match = _HUNK.fullmatch(lines[i])
    if not match:
        raise PatchError("invalid-hunk-header")
    a, ac, b, bc = match.groups()
    old_count, new_count = int(ac or 1), int(bc or 1)
    # A zero-length range names the line immediately before the insertion.
    old_start = int(a) - int(old_count > 0)
    new_start = int(b) - int(new_count > 0)
    old_end = new_end = 0
    if patch.hunks:
        prev = patch.hunks[-1]
        old_end = prev.old_start + len(prev.old)
        new_end = prev.new_start + len(prev.new)
    if old_start < old_end or old_start - old_end != new_start - new_end:
        raise PatchError("invalid-hunk-offset")

    old, new = [], []
    i += 1
    while i < len(lines) and not lines[i].startswith("@@"):
        line = lines[i]
        if not line or line[0] not in " +-":
            raise PatchError("invalid-hunk-line")
        sign, body = line[0], line[1:]
        i += 1
        if i < len(lines) and lines[i] == _NO_NEWLINE:
            if not body:
                raise PatchError("invalid-no-newline-marker")
            i += 1
        else:
            body += "\n"
        if sign != "+":
            old.append(body)
        if sign != "-":
            new.append(body)
        if sign == "+":
            patch.added.append(body)
        elif sign == "-":
            patch.removed.append(body)

    # Retain observed edits for deletion/skip diagnostics even on a truncated patch.
    if (len(old), len(new)) != (old_count, new_count):
        raise PatchError("hunk-count-mismatch")
    if old == new:
        raise PatchError("empty-hunk")
    patch.hunks.append(Hunk(old_start, new_start, old, new))
    return i


def _parse_file(patch: FilePatch, lines: list[str]) -> None:
    i = 0
    mode = index_mode = None
    for line in lines:
        if line.startswith(("--- ", "@@")):
            break
        if line.startswith(("GIT binary patch", "Binary files ")):
            raise PatchError("binary-patch-forbidden")
        if line.endswith(" 120000"):
            raise PatchError("symlink-forbidden")
        if line.endswith(" 160000"):
            raise PatchError("submodule-forbidden")
        if i == 0 and line in {"new file mode 100644", "deleted file mode 100644", "deleted file mode 100755"}:
            mode = "create" if line.startswith("new") else "delete"
        elif not patch.index and (match := _INDEX.fullmatch(line)):
            patch.index = match[1], match[2]
            index_mode = match[3]
        else:
            raise PatchError("unsupported-diff-metadata")
        i += 1

    if i + 1 >= len(lines):
        raise PatchError("missing-file-headers")
    before, after = (s.removesuffix("\t") for s in lines[i:i + 2])
    if before == "--- /dev/null":
        patch.operation = "create"
    elif after == "+++ /dev/null":
        patch.operation = "delete"
    if (mode and mode != patch.operation) or (index_mode and patch.operation != "modify"):
        raise PatchError("inconsistent-file-mode")
    if (
        before != ("--- /dev/null" if patch.operation == "create" else "--- a/" + patch.path)
        or after != ("+++ /dev/null" if patch.operation == "delete" else "+++ b/" + patch.path)
    ):
        raise PatchError("inconsistent-file-headers")
    i += 2
    while i < len(lines):
        i = _parse_hunk(patch, lines, i)
    if not patch.hunks:
        raise PatchError("missing-hunks")


def parse_patch(text: str) -> tuple[list[FilePatch], list[str]]:
    """Return structural diagnostics and measured changes. Invalid input cannot be replayed."""
    if not isinstance(text, str) or not text:
        return [], ["empty-diff"]
    if len(text) > MAX_FILE_BYTES or text.count("\n") > 100_000:
        return [], ["diff-too-large"]
    text = text.replace("\r\n", "\n")
    if "\x00" in text or "\r" in text or re.search(r"[\ud800-\udfff]", text):
        return [], ["invalid-diff-text"]
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        return [], ["diff-too-large"]
    lines = text.removesuffix("\n").split("\n")
    errors = [] if text.endswith("\n") else ["truncated-diff"]
    files: list[FilePatch] = []
    seen = set()
    i = 0
    while i < len(lines):
        header = _HEADER.fullmatch(lines[i])
        if not header or header[1] != header[2] or not valid_relative_path(header[2]):
            errors.append(f"invalid-diff-header:line-{i + 1}")
            break
        patch = FilePatch(header[2])
        if patch.path.casefold() in seen:
            errors.append(f"duplicate-diff-path:{patch.path}")
            break
        seen.add(patch.path.casefold())
        files.append(patch)
        i += 1
        start = i
        while i < len(lines) and not lines[i].startswith("diff --git "):
            i += 1
        try:
            _parse_file(patch, lines[start:i])
        except PatchError as exc:
            errors.append(f"{exc}:{patch.path}")
    # Two new paths can conflict even when neither exists on disk yet.
    if any(child.startswith(parent) for parent, child in pairwise(sorted(p + "/" for p in seen))):
        errors.append("conflicting-diff-paths")
    return files, errors


def _replay(lines: list[str], hunks: list[Hunk], *, reverse: bool) -> str | None:
    """Use the same direction for the entire file. Never mix partial states."""
    result = []
    cursor = 0
    for h in hunks:
        offset, before, after = (h.new_start, h.new, h.old) if reverse else (h.old_start, h.old, h.new)
        if offset > len(lines) or lines[offset:offset + len(before)] != before:
            return None
        result.extend(lines[cursor:offset])
        result.extend(after)
        cursor = offset + len(before)
    result.extend(lines[cursor:])
    if any(not line.endswith("\n") for line in result[:-1]):
        return None
    return "".join(result)


def _blob_matches(text: str | None, prefix: str, algorithm: str, eol: str) -> bool:
    if text is None:
        return not prefix.strip("0")
    data = text.replace("\n", eol).encode("utf-8")
    digest = hashlib.new(algorithm, f"blob {len(data)}\0".encode(), usedforsecurity=False)
    digest.update(data)
    return digest.hexdigest().startswith(prefix)


def proposed_text(root: Path, patch: FilePatch) -> str:
    """Reconstruct the complete postimage from either checkout state, in memory only."""
    root = checked_root(root)
    if not root.is_dir():
        raise PatchError("diff-repo-root-unavailable")
    path = checked_path(root, patch.path)
    try:
        disk = read_file(path).decode("utf-8").replace("\r\n", "\n")
    except FileNotFoundError:
        if patch.operation != "create":
            raise PatchError("diff-missing-baseline") from None
        # On Windows a regular file in a parent position can also report "not found".
        for parent in path.parents:
            if parent == root:
                break
            if parent.exists() and not parent.is_dir():
                raise PatchError("diff-create-parent-not-directory") from None
        disk = None
    if disk is not None and ("\x00" in disk or "\r" in disk):
        raise PatchError("invalid-source-text")

    def verified(before: str | None, after: str | None) -> bool:
        # Git can track LF or CRLF independently of the checkout's line endings.
        # Both sides must match the same storage convention and object format.
        return not patch.index or any(
            _blob_matches(before, patch.index[0], alg, eol) and _blob_matches(after, patch.index[1], alg, eol)
            for eol in ("\n", "\r\n") for alg in ("sha1", "sha256")
        )

    if patch.operation == "create":
        added = _replay([], patch.hunks, reverse=False)
        if added is None or (disk is not None and disk != added) or not verified(None, added):
            raise PatchError("diff-create-mismatch")
        return added

    lines = list(StringIO(disk))
    result = _replay(lines, patch.hunks, reverse=False)
    if patch.operation == "delete":
        if result != "" or not verified(disk, None):
            raise PatchError("diff-delete-mismatch")
        return ""

    original = _replay(lines, patch.hunks, reverse=True)
    before_matches = result is not None and verified(disk, result)
    # A pure deletion with no remaining context is not evidence of a matching postimage.
    after_matches = original is not None and verified(original, disk) and (
        patch.index is not None or all(h.new for h in patch.hunks)
    )
    if before_matches and after_matches:
        raise PatchError("ambiguous-diff-context")
    if result == disk or original == disk:
        raise PatchError("empty-diff")
    if before_matches:
        return result
    if after_matches:
        return disk
    raise PatchError("diff-context-mismatch")
