"""Exact, non-executable checks for a single trusted daily observation at a pinned SHA."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import posixpath
import re

from warden.config import TargetRepoConfig
from warden.ops.agent_cli import strict_json
from warden.ops.engineering_source import Source, check_path, check_text_data, dependency_path
from warden.ops.isolation import Checks, RunnerError


_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,6})(?:\.(?:0|[1-9][0-9]{0,6})){2}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9._-]{0,79}")
_PIN = re.compile(r"[ \t]*([a-zA-Z0-9][a-zA-Z0-9._-]{0,79})==([0-9.]+)[ \t]*")
_LINK = re.compile(r"(?<![!\\\[])\[([^\[\]\\\r\n]{1,140})\]\(([^()\s]{1,200})\)")
_BACKTICK = chr(96)


@dataclass(frozen=True)
class DailyCheck:
    """The expected byte-for-byte postimage is computed before the writer is called."""
    proof: dict[str, str]
    before: str
    after: str
    suite: str

    def verify(self, text: str) -> Checks:
        if text not in (self.before, self.after):
            raise RunnerError("daily_scope_violation", "needs_review")
        return Checks("warden-daily-" + self.proof["kind"], 1, int(text != self.after), self.suite)


def _markdown_destination(source: str, href: str, target: TargetRepoConfig) -> str:
    if (href.startswith("/") or not re.fullmatch(r"[\w./-]{1,200}", href)
            or not href.endswith(".md") or "//" in href
            or any(p.startswith(".") and p not in (".", "..") for p in href.split("/"))):
        raise RunnerError("unsupported_link", "needs_review")
    name = posixpath.normpath(posixpath.join(posixpath.dirname(source), href))
    check_path(name, target, write=False)
    return name


def _markdown(text: str, proof: dict, source: Source, sha: str, target: TargetRepoConfig) -> str:
    file, old, new = proof["file"], proof["old"], proof["new"]
    if (not file.endswith(".md") or old == new or posixpath.basename(old) != posixpath.basename(new)
            or text.count(old) != 1):
        raise RunnerError("unsupported_markdown_edit", "needs_review")
    absent, existing = [_markdown_destination(file, href, target) for href in (old, new)]
    if existing == file:
        raise RunnerError("self_link_forbidden", "needs_review")
    matches, offset, fence = [], 0, ""
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip(" ")
        if fence:
            if stripped.rstrip() == fence:
                fence = ""
        elif stripped.startswith((_BACKTICK * 3, "~~~")):
            fence = stripped[0] * (len(stripped) - len(stripped.lstrip(stripped[0])))
        elif (not line.startswith(("    ", "\t")) and _BACKTICK not in line
              and "<" not in line and ">" not in line and "<!--" not in text):
            matches.extend((offset + m.start(2), offset + m.end(2))
                           for m in _LINK.finditer(line) if m[2] == old)
        offset += len(line)
    if len(matches) != 1:
        raise RunnerError("ambiguous_markdown_link", "needs_review")
    source.require_link_fix(sha, absent, existing)
    start, end = matches[0]
    return text[:start] + new + text[end:]


def _npm(text: str, package: str, old: str, new: str) -> str:
    doc = strict_json(text)
    if not isinstance(doc, dict):
        raise RunnerError("invalid_npm_manifest", "needs_review")
    fields = [k for k in ("dependencies", "devDependencies")
              if isinstance(doc.get(k), dict) and package in doc[k]]
    if len(fields) != 1 or doc[fields[0]][package] != old:
        raise RunnerError("dependency_not_pinned", "needs_review")
    pattern = re.compile(r'(?<!\\)"' + re.escape(package) + r'"\s*:\s*"(' + re.escape(old) + r')"')
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        raise RunnerError("ambiguous_dependency", "needs_review")
    start, end = matches[0].span(1)
    proposed = text[:start] + new + text[end:]
    doc[fields[0]][package] = new
    if strict_json(proposed) != doc:
        raise RunnerError("unexpected_manifest_edit", "needs_review")
    return proposed


def _pypi(text: str, package: str, old: str, new: str) -> str:
    def normalized(name):
        return re.sub(r"[-_.]+", "-", name.lower())

    found, offset = [], 0
    for line in text.splitlines(keepends=True):
        if line.strip() and not line.lstrip().startswith("#"):
            pin = _PIN.fullmatch(line.rstrip("\r\n"))
            if not pin or not _VERSION.fullmatch(pin[2]):
                raise RunnerError("dependency_not_pinned", "needs_review")
            if normalized(pin[1]) == normalized(package):
                if pin[2] != old or pin[1].lower() != package:
                    raise RunnerError("dependency_pin_changed", "needs_review")
                found.append((offset + pin.start(2), offset + pin.end(2)))
        offset += len(line)
    if len(found) != 1:
        raise RunnerError("ambiguous_dependency", "needs_review")
    start, end = found[0]
    return text[:start] + new + text[end:]


def _dependency(text: str, proof: dict) -> str:
    file, package, old, new = (proof[k] for k in ("file", "package", "old", "new"))
    if (not dependency_path(file) or not _PACKAGE.fullmatch(package)
            or not _VERSION.fullmatch(old) or not _VERSION.fullmatch(new)):
        raise RunnerError("invalid_dependency_observation", "needs_review")
    before, after = (tuple(map(int, version.split("."))) for version in (old, new))
    if before[0] != after[0] or before >= after or (not before[0] and before[1] != after[1]):
        raise RunnerError("unsupported_version_change", "needs_review")
    if proof["registry"] == "npm" and file.endswith("/package.json"):
        return _npm(text, package, old, new)
    if proof["registry"] == "pypi" and file.endswith(".txt"):
        return _pypi(text, package, old, new)
    raise RunnerError("dependency_file_mismatch", "needs_review")


def prepare_daily(
    proof: dict, paths: set[str], files: dict, source: Source, sha: str, target: TargetRepoConfig,
) -> DailyCheck:
    """The caller binds this input to the project's daily event, never a model or issue field."""
    if (not isinstance(proof, dict) or proof.get("kind") not in ("dependency", "markdown")
            or not all(isinstance(v, str) and 1 <= len(v) <= 200 for v in proof.values())):
        raise RunnerError("invalid_daily_check", "needs_review")
    scope = {"kind", "file", "old", "new"}
    if proof["kind"] == "dependency":
        scope.update({"registry", "package"})
    if set(proof) != scope or paths != {proof["file"]}:
        raise RunnerError("invalid_daily_scope", "needs_review")
    before = files[proof["file"]]
    after = (_dependency(before, proof) if proof["kind"] == "dependency"
             else _markdown(before, proof, source, sha, target))
    check_text_data(after)
    suite = hashlib.sha256(json.dumps([sha, proof], sort_keys=True).encode()).hexdigest()
    return DailyCheck(dict(proof), before, after, suite)
