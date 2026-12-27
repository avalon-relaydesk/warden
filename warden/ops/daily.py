"""Daily, bounded checks of a pinned commit. No dependency resolution or project code execution."""
from __future__ import annotations

from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
from urllib.parse import unquote, urlsplit

from warden.config import TargetRepoConfig, _strict_json
from warden.engine.patch_check import valid_relative_path
from warden.repo_io import checked_root, git_bytes, git_directory
from .isolation import RunnerError, run_bounded
from .registry import SHA, digest

_PACKAGE = re.compile(r"[a-z0-9][a-z0-9._-]{0,79}")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,6})(?:\.(?:0|[1-9][0-9]{0,6})){2}")
_LINK = re.compile(r"(?<!!)\[[^\]\n]{0,140}\]\(([^()\s]{1,300})\)")


def validate_dependencies(data) -> list[dict]:
    if not isinstance(data, list) or len(data) > 12:
        raise ValueError("依赖更新观察最多登记 12 个公开包")
    result = []
    for d in data:
        if (not isinstance(d, dict) or set(d) != {"registry", "package", "file"}
                or not all(isinstance(v, str) for v in d.values())
                or d["registry"] not in {"pypi", "npm"} or not _PACKAGE.fullmatch(d["package"])
                or not valid_relative_path(d["file"])
                or (d["registry"] == "npm" and posixpath.basename(d["file"]) != "package.json")
                or (d["registry"] == "pypi" and not d["file"].endswith(".txt"))
                or d in result):
            raise ValueError("公开依赖须声明 registry、package 和仓库内的精确锁定文件")
        result.append(dict(d))
    return result


def _latest(registry: str, package: str) -> str:
    host, path = (("pypi.org", f"/pypi/{package}/json") if registry == "pypi"
                  else ("registry.npmjs.org", f"/{package}/latest"))
    conn = HTTPSConnection(host, timeout=6)
    try:
        conn.request("GET", path, headers={"User-Agent": "Warden/0.3", "Accept": "application/json"})
        r = conn.getresponse()
        if r.status != 200:
            raise ValueError("version not available")
        data = _strict_json(r.read(3_000_001).decode("utf-8"))
        v = data["info"]["version"] if registry == "pypi" else data["version"]
        if not isinstance(v, str) or not _VERSION.fullmatch(v):
            raise ValueError("unsupported version")
        return v
    finally:
        conn.close()


def pinned(content: str, dep: dict) -> str:
    if dep["registry"] == "pypi":
        pin = re.compile(r"[ \t]*" + re.escape(dep["package"]) + r"==([0-9.]+)[ \t]*", re.I | re.ASCII)
        versions = [match[1] for line in content.splitlines() if (match := pin.fullmatch(line))]
    else:
        m = _strict_json(content)
        versions = [m.get(k, {})[dep["package"]] for k in ("dependencies", "devDependencies")
                    if dep["package"] in m.get(k, {})]
    if len(versions) != 1 or not isinstance(versions[0], str) or not _VERSION.fullmatch(versions[0]):
        raise ValueError("only a single pinned version is supported")
    return versions[0]


def local_head(target: TargetRepoConfig) -> str:
    if not target.local_path:
        raise ValueError("无本地工作树")
    root = checked_root(target.local_path)
    raw = git_bytes(root, "rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD")
    parts = raw.decode("utf-8").splitlines()
    if len(parts) != 3 or Path(parts[0]) != root or parts[2] != target.default_branch or not SHA.fullmatch(parts[1]):
        raise ValueError("当前工作树与登记的受信分支不一致")
    return parts[1]


class Commit:
    """Read only regular text blobs, always by their IDs from ls-tree at the pinned SHA."""
    def __init__(self, path: Path, sha: str, *, bare: bool = False):
        self.path = checked_root(path)
        if not SHA.fullmatch(sha):
            raise ValueError("需要完整的 Git 提交号")
        gitdir = self.path if bare else git_directory(self.path)
        env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
        env.update(GIT_DIR=str(gitdir), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="",
                   GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", LC_ALL="C")
        self.env = env
        self.git = shutil.which("git")
        self.files = {}
        for item in self._read(["ls-tree", "-rlz", "--full-tree", sha], 12_000_000).split(b"\0"):
            if not item:
                continue
            meta, path_bytes = item.split(b"\t", 1)
            mode, typ, oid, size = meta.split()
            rel = path_bytes.decode("utf-8")
            if mode in {b"100644", b"100755"} and typ == b"blob" and valid_relative_path(rel):
                self.files[rel] = (oid.decode("ascii"), int(size))

    def _read(self, argv: list[str], limit: int) -> bytes:
        try:
            return self._bounded(argv, limit)
        except RunnerError as exc:
            raise ValueError("无法在时限和容量内读取 Git 对象") from exc

    def _bounded(self, argv: list[str], limit: int) -> bytes:
        if not self.git:
            raise ValueError("未找到 Git")
        code, out = run_bounded([self.git, "--no-pager", "-c", "core.fsmonitor=false",
                                 "-c", "core.hooksPath=" + os.devnull, *argv],
                                cwd=self.path, env=self.env, timeout=12, limit=limit)
        if code:
            raise ValueError("Git 对象无法读取")
        return out

    def text(self, path: str) -> str:
        oid, size = self.files[path]
        if not SHA.fullmatch(oid) or size > 256_000:
            raise ValueError("文件超过每日检查范围")
        data = self._read(["cat-file", "blob", oid], 256_000)
        if len(data) != size:
            raise ValueError("Git 对象长度不一致")
        return data.decode("utf-8-sig")


def _missing_links(doc: str, body: str, files: set[str]) -> list[tuple[str, int]]:
    broken = []
    # Exclude examples and external addresses. Never retrieve the destination.
    body = re.sub(r"(?sm)^```.*?^```[^\n]*", lambda m: "\n" * m[0].count("\n"), body)
    line, offset = 1, 0
    for match in _LINK.finditer(body):
        line += body.count("\n", offset, match.start())
        offset = match.start()
        url = urlsplit(match[1])
        if url.scheme or url.netloc or not url.path or url.path.startswith("/"):
            continue
        dst = posixpath.normpath(posixpath.join(posixpath.dirname(doc), unquote(url.path)))
        if dst != "." and dst not in files:
            broken.append((match[1], line))
    return broken


def _link_candidate(doc: str, body: str, missing: list[str], repo: Commit) -> dict | None:
    # One exact link, unambiguous basename and no anchors, queries, hidden files or external URLs.
    if len(missing) != 1 or body.count(missing[0]) != 1:
        return None
    old = missing[0]
    if not re.fullmatch(r"[\w./-]{1,240}\.md", old):
        return None
    choices = [path for path in repo.files if posixpath.basename(path) == posixpath.basename(old)
               and not any(p.startswith(".") for p in path.split("/")) and path != doc]
    if len(choices) != 1:
        return None
    new = posixpath.relpath(choices[0], posixpath.dirname(doc) or ".")
    if not re.fullmatch(r"[\w./-]{1,240}\.md", new):
        return None
    return {"kind": "markdown", "file": doc, "old": old, "new": new}


def _translations(repo: Commit, engine: dict) -> tuple[list[str], int]:
    argv = engine.get("test_argv") or []
    if not argv or argv[0] != "warden-json-parity":
        return [], 0
    from .engineering import verify_json_parity
    left = repo.text(argv[1])
    failures, partial = [], 0
    for path in engine["patch_paths"]:
        if not path.endswith(".json") or posixpath.basename(path) == "package.json":
            continue
        try:
            right = repo.text(path)
            if verify_json_parity(left, right, right).failures:
                failures.append(path)
        except (ValueError, RunnerError, KeyError, IndexError, RecursionError, TypeError):
            partial += 1
    return failures, partial


def inspect_commit(target, project, sha: str, *, bare=False, latest=None) -> dict:
    repo = Commit(target.local_path, sha, bare=bare)
    files = set(repo.files)
    for name in list(files):
        while "/" in name:
            name = name.rsplit("/", 1)[0]
            files.add(name)
    docs = sorted(p for p in repo.files if p.lower().endswith(".md")
                  and (p.startswith("docs/") or "/" not in p))
    findings, events, partial = [], [], max(len(docs)-40, 0)
    checked, links = set(), set()
    engine = project.get("engineering", {})
    authorized = set(engine.get("patch_paths", []))

    def propose(path, title, detail, rule=None):
        events.append({"key": digest("daily", sha, path, rule), "kind": "daily", "priority": 55,
                       "title": title, "context": detail, "base_sha": sha, "patchable": True,
                       "paths": [path], "rule": rule or {}})

    for doc in docs[:40]:
        try:
            body = repo.text(doc)
            located = _missing_links(doc, body, files)
            missing = [link for link, _ in located]
            if missing:
                rule = _link_candidate(doc, body, missing, repo) if doc in authorized else None
                if rule:
                    propose(doc, f"修复 {doc} 的相对链接", f"将唯一的 {rule['old']} 改为 {rule['new']}。", rule)
                else:
                    if project.get("mode") != "observe":
                        findings.append(f"{doc} 有 {len(missing)} 处相对链接失效")
                    else:
                        # A reviewed patch belongs to a commit. A read-only finding
                        # survives unrelated commits on the same project binding.
                        for link, line in located:
                            dst = posixpath.normpath(posixpath.join(
                                posixpath.dirname(doc), unquote(urlsplit(link).path)))
                            ident = digest("missing-link-v1", doc, dst)
                            if ident in links:
                                continue
                            if len(links) >= 100:
                                partial += 1
                                break
                            links.add(ident)
                            events.append(dict(key=digest(ident, sha), finding_id=ident,
                                               document=digest(doc), kind="daily", priority=35,
                                               title=f"{doc} · 相对链接失效 · {ident[:8]}",
                                               context=f"检查 {doc} 首次发现时第 {line} 行的链接。标识 {ident[:8]}。",
                                               line=line, legacy_key=digest("daily", sha, [
                                                   f"{doc} 有 {len(missing)} 处相对链接失效"]),
                                               base_sha=sha))
            checked.add(digest(doc))
        except (ValueError, UnicodeError, RecursionError):
            partial += 1
    versions = []
    for dep in project.get("dependencies", []):
        try:
            current = pinned(repo.text(dep["file"]), dep)
            newer = (latest or _latest)(dep["registry"], dep["package"])
            before, after = (tuple(map(int, s.split("."))) for s in (current, newer))
            versions.append({"package": dep["package"], "current": current, "latest": newer})
            if after > before:
                title = f"{dep['package']} 可从 {current} 更新至 {newer}"
                if (dep["file"] in authorized and before[0] == after[0]
                        and (before[0] > 0 or before[1] == after[1])):
                    rule = dict(dep, kind="dependency", old=current, new=newer)
                    propose(dep["file"], title, "只更新这一个已登记的精确版本，不安装依赖。", rule)
                else:
                    findings.append(title)
        except Exception:
            partial += 1
    try:
        failures, skipped = _translations(repo, engine)
        partial += skipped
        for path in failures:
            propose(path, f"{path} 的键或占位符不一致", "对齐语言文件的缺失项，保留现有有效翻译。")
    except (ValueError, KeyError, IndexError, RecursionError, TypeError, RunnerError):
        partial += 1
    checks = {}
    if (project.get("mode") == "patch" and (engine.get("test_argv") or [""])[0] == "python3"):
        from .engineering import python_baseline
        try:
            result = python_baseline(target, engine, sha)
            checks = {"profile": result.profile, "cases": result.cases, "failures": result.failures}
            if result.failures:
                events.append({"key": digest("regression", sha, result.suite), "kind": "daily", "priority": 85,
                               "title": f"单测回归：{result.failures} 项未通过",
                               "context": "核对受信基线的失败用例，保留原测试，修复已登记的模块。",
                               "base_sha": sha, "patchable": True,
                               "paths": [p for p in engine["patch_paths"] if p.endswith(".py")]})
        except (ValueError, RunnerError, OSError):
            partial += 1
            checks = {"status": "unavailable"}
    if findings:
        events.append({"key": digest("daily", sha, findings), "kind": "daily", "priority": 35,
                       "title": "检查文档链接和依赖更新", "context": "\n".join(findings[:20]), "base_sha": sha})
    count = len(findings) + len(links) + sum(1 for e in events if e.get("patchable"))
    return {"checked_docs": sorted(checked), "state": {"base_sha": sha}, "status": "partial" if partial else "attention" if count else "healthy",
            "summary": f"抽查 {min(len(docs),40)} 份文档，核对 {len(versions)} 项依赖，"
                       f"{count} 项待处理，{partial} 项未覆盖。",
            "evidence": {"base_sha": sha, "findings": count, "unverified": partial, "versions": versions,
                         "tests": checks},
            "events": events}
