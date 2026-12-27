"""Extract only approved blobs from a pinned commit. Never run Git checkout, add or apply."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import threading
import unicodedata

from warden.config import TargetRepoConfig
from warden.engine.dlp import check_text, path_issue
from warden.engine.patch_check import valid_relative_path
from warden.engine.policy import classify_path
from warden.engine.secrets import COMBINED_SECRET_RE
from warden.ops.isolation import RunnerError, clean_env, run_bounded
from warden.ops.registry import SENSITIVE, allowed_file
from warden.repo_io import checked_path, checked_root, git_directory


_PROTECTED = re.compile(
    r"(?:^|[/_.-])(?:agents?|claude|codex|hooks?|mcp|ci|cd|workflows?|scripts?|deploy\w*|"
    r"dockerfile|makefile|jenkinsfile|codeowners|license\w*|notice|governance|security|"
    r"auth\w*|oauth\w*|account\w*|admin\w*|permission\w*|password\w*|passwd|private\w*|"
    r"secrets?\w*|credentials?\w*|keys?|tokens?|vault\w*|cert\w*|polic\w*|env\w*|config\w*|"
    r"settings?|payments?|billing|wallet|sitecustomize|usercustomize|conftest|setup|"
    r"package(?:-lock)?|lock|requirements\w*|node_modules|__pycache__|venv)(?:$|[/_.-])", re.I,
)
_TEST = re.compile(r"(?:^|[/_.-])(?:tests?|specs?|fixtures?)(?:$|[/_.-])", re.I)
_SECRET = re.compile(
    r"""(?i)\b(?:password|passwd|token|secret|pwd|authorization|api[-_]?key)['"\s]*[:=]\s*['"]?[^\s'"]{4,}"""
    r"|://[^\s/@]+:[^\s/@]+@"
)
_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".json", ".css", ".md", ".txt"}
_SHA = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
FILE_LIMIT = 32768


def dependency_path(path: str) -> bool:
    return isinstance(path, str) and "/" in path and bool(
        re.fullmatch(r"(?:package\.json|requirements[\w.-]*\.txt)", path.rsplit("/", 1)[1])
    )


def check_path(path: str, target: TargetRepoConfig, *, write: bool) -> None:
    manifest = write and dependency_path(path)
    if (not isinstance(path, str) or not 1 <= len(path) <= 180
            or not valid_relative_path(path) or path_issue(Path(path))
            or Path(path).suffix not in _EXTENSIONS or SENSITIVE.search(path)
            or _PROTECTED.search(path.rsplit("/", 1)[0] if manifest else path)
            or not all(re.fullmatch(r"[\w][\w.-]*", part) for part in path.split("/"))
            or not unicodedata.is_normalized("NFKC", path) or COMBINED_SECRET_RE.search(path)):
        raise ValueError("Invalid or protected engineering path")
    if (classify_path(path, target.policy).startswith("layer_c")
            or (write and (not allowed_file(target, path, dependency=manifest) or _TEST.search(path)))):
        raise ValueError("Engineering path denied by layer or test policy")
    protected = [*target.governance.get("required_files", []),
                 target.security.brand_manifest_path, target.sponsors.catalog_path]
    if any(name and name.casefold() == path.casefold() for name in protected):
        raise ValueError("Protected repository record")


def check_text_data(value: str, limit: int = FILE_LIMIT) -> str:
    if (not isinstance(value, str) or len(value) > limit
            or any(unicodedata.category(c) in {"Cf", "Cs", "Cc"} and c not in "\r\n\t" for c in value)
            or "\r" in value.replace("\r\n", "") or len(value.encode()) > limit
            or COMBINED_SECRET_RE.search(value) or _SECRET.search(value) or check_text(value.encode())):
        raise RunnerError("sensitive_or_invalid_content", "needs_review")
    return value


class Source:
    """Accept a registered local worktree or a pre-synced bare mirror with a pinned HEAD."""

    def __init__(self, root: Path, work: Path, stop: threading.Event | None):
        root = checked_root(root)
        if not root.is_dir() or work.is_relative_to(root):
            raise RunnerError("source_unavailable", "unavailable")
        if (root / ".git").exists():
            self.directory = git_directory(root)
        else:
            for name in ("HEAD", "objects", "refs", "config"):
                if not checked_root(root / name).exists():
                    raise RunnerError("source_unavailable", "unavailable")
            self.directory = root
        self.git = shutil.which("git")
        if (not self.git or not Path(self.git).is_absolute()
                or (os.name == "nt" and not self.git.lower().endswith(".exe"))):
            raise RunnerError("git_unavailable", "unavailable")
        self.work, self.stop = work, stop

    def _read(self, *args, data=b"", limit=4096, diff=False):
        env = clean_env(self.work)
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_ATTR_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
                   GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
                   GIT_LITERAL_PATHSPECS="1", GIT_CEILING_DIRECTORIES=str(self.work.parent),
                   LC_ALL="C")
        if not diff:
            env["GIT_DIR"] = str(self.directory)
        command = [self.git, "--no-optional-locks", "--no-pager",
                   "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
                   "-c", "core.attributesFile=" + os.devnull, "-c", "core.autocrlf=false",
                   "-c", "core.quotePath=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                   *args]
        code, out = run_bounded(command, cwd=self.work, env=env, data=data, limit=limit, stop=self.stop)
        if code != (1 if diff else 0):
            raise RunnerError("diff_unavailable" if diff else "source_unavailable", "unavailable")
        return out

    def head(self, expected: str) -> str:
        sha = self._read("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
        if not _SHA.fullmatch(sha) or (expected and sha != expected):
            raise RunnerError("base_changed", "needs_review")
        return sha

    def extract(self, sha: str, names: set[str]) -> dict[str, str]:
        if not names:
            return {}
        if not _SHA.fullmatch(sha):
            raise RunnerError("invalid_base")
        raw = self._read("ls-tree", "-rzl", "--full-tree", sha, "--", *sorted(names), limit=65536)
        entries = {}
        for item in raw.split(b"\0")[:-1]:
            meta, name = item.split(b"\t", 1)
            name = name.decode("utf-8")
            mode, kind, oid, size = meta.split()
            if (name not in names or name in entries or mode != b"100644" or kind != b"blob"
                    or len(oid) != len(sha) or not _SHA.fullmatch(oid.decode("ascii"))
                    or not size.isdigit() or int(size) > FILE_LIMIT):
                raise RunnerError("unsupported_blob", "needs_review")
            entries[name] = (oid, int(size))
        if entries.keys() != names or sum(size for _, size in entries.values()) > 128 * 1024:
            raise RunnerError("context_unavailable", "needs_review")
        blobs = self._read("cat-file", "--batch", data=b"".join(
            oid + b"\n" for oid, _ in entries.values()), limit=144 * 1024)
        files = {}
        for name, (oid, size) in entries.items():
            header, _, remaining = blobs.partition(b"\n")
            body, blobs = remaining[:size], remaining[size + 1:]
            digest = hashlib.new("sha1" if len(oid) == 40 else "sha256",
                                 f"blob {size}\0".encode() + body, usedforsecurity=False)
            if (header != oid + b" blob " + str(size).encode() or remaining[size:size + 1] != b"\n"
                    or digest.hexdigest().encode() != oid):
                raise RunnerError("blob_mismatch")
            files[name] = check_text_data(body.decode("utf-8"))
        if blobs:
            raise RunnerError("unexpected_git_output")
        return files

    def require_link_fix(self, sha: str, absent: str, existing: str) -> None:
        """Check exact, case-sensitive Git tree entries. No working-tree existence probes."""
        if not _SHA.fullmatch(sha) or absent == existing:
            raise RunnerError("invalid_link_proof")
        raw = self._read("ls-tree", "-z", "--full-tree", sha, "--", absent, existing)
        if not re.fullmatch(rb"100644 blob [0-9a-f]{40}(?:[0-9a-f]{24})?\t"
                            + re.escape(existing.encode()) + rb"\0", raw):
            raise RunnerError("link_not_reproduced", "needs_review")

    def materialize(self, letter: str, files: dict[str, str]) -> Path:
        if letter not in ("a", "b"):
            raise RunnerError("invalid_snapshot")
        tree = checked_path(self.work, letter)
        for name, value in files.items():
            dest = checked_path(tree, name)
            if dest.exists() and dest.stat().st_nlink != 1:
                raise RunnerError("invalid_snapshot")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(value.encode("utf-8"))
        return tree

    def diff(self) -> str:
        raw = self._read("diff", "--no-index", "--no-prefix", "--no-ext-diff", "--no-textconv",
                         "--no-renames", "--full-index", "--no-color", "--", "a", "b",
                         limit=64 * 1024, diff=True)
        return check_text_data(raw.decode("utf-8"), 64 * 1024)
