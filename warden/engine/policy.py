"""Multi-repo parameterized 3-Layer Default-Deny & Zero-Exemption AST Policy Gate.

All repo-specific path boundaries come from `PolicyProfile` in `warden.config.yaml`,
eliminating hardcoded repository layouts while keeping every security invariant fail-closed.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
import fnmatch
from pathlib import Path, PurePosixPath
import re
from typing import Iterable

from warden.config import PolicyProfile
from warden.engine.patch_check import PatchError, parse_patch, proposed_text, valid_relative_path
from warden.repo_io import ObservationError


_FORBIDDEN_IMPORT_ROOTS = frozenset({
    "subprocess", "pty", "importlib", "runpy", "marshal", "ctypes",
    "webbrowser", "socket", "ssl", "urllib", "httpx", "requests",
})
_FORBIDDEN_IMPORT_QUALIFIED = frozenset({
    "http.client", "importlib.util", "asyncio.open_connection",
})
_FORBIDDEN_CALL_NAMES = frozenset({"eval", "exec", "compile", "__import__"})
_FORBIDDEN_OS_ATTRS = frozenset({
    "system", "popen", "fork", "forkpty", "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe",
})
_FORBIDDEN_PICKLE_ATTRS = frozenset({"loads", "load"})
_FORBIDDEN_REFLECT_TARGETS = frozenset({"__builtins__", "builtins", "sys.modules"})
_FORBIDDEN_ENV_KEYS = frozenset({
    "PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONHOME",
    "GITHUB_ENV", "GITHUB_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
})
_PATH_WRITE_METHODS = frozenset({"write_text", "write_bytes", "unlink", "mkdir", "rmdir", "rename", "replace"})

_JS_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_STRING_CONCAT_RE = re.compile(r"""(['"`])([A-Za-z0-9_$-]+)\1\s*\+\s*(['"`])([A-Za-z0-9_$-]+)\3""")
_JS_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("js-innerHTML", re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b")),
    ("js-dom-fragment-parser", re.compile(r"\b(?:createContextualFragment|DOMParser)\b")),
    ("js-document-write", re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(")),
    ("js-eval-function", re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")),
    ("js-dynamic-import", re.compile(r"(?<![.\w])import\s*\(")),
    ("js-network-call", re.compile(r"\b(?:fetch\s*\(|XMLHttpRequest\b)")),
    ("js-window-location", re.compile(r"\b(?:window|document|self|top)\s*\.\s*location\b")),
    ("js-timer-string", re.compile(r"""\b(?:setTimeout|setInterval)\s*\(\s*['"`]""")),
    ("js-dangerous-scheme", re.compile(r"""setAttribute\s*\(\s*['"`](?:href|src)['"`]\s*,\s*['"`]\s*(?:javascript|data):""", re.I)),
    ("js-create-script", re.compile(r"""createElement\s*\(\s*['"`]script['"`]\s*\)""", re.I)),
    ("js-inline-csp-violation", re.compile(r"""<\s*script\b|\bonclick\s*=|\bstyle\s*=\s*['"]""", re.I)),
)
_JS_TAURI_RE = re.compile(r"\b(?:__TAURI__|__TAURI_INTERNALS__)\b")

_TEST_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(")
_TEST_SKIP_RE = re.compile(r"@unittest\.skip|\bself\.skipTest\s*\(")


def normalize_rel_path(path: str) -> str:
    raw = str(path or "").replace("\\", "/").strip()
    while raw.startswith("./"):
        raw = raw[2:]
    return raw


def _matches_grant(path: str, pattern: str) -> bool:
    """Only a complete '**' segment may grant access across directory boundaries."""
    parts = path.split("/")
    positions = {0}
    for token in pattern.split("/"):
        if token == "**":
            positions = set(range(min(positions) + 1, len(parts) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(parts) and fnmatch.fnmatchcase(parts[i], token)}
        if not positions:
            return False
    return len(parts) in positions


def _matches_any(norm: str, patterns: tuple[str, ...], *, deny: bool = False) -> bool:
    candidate = norm.casefold() if deny else norm
    for pat in patterns:
        pattern = pat.casefold() if deny else pat
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/")
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return True
            if not deny:
                continue
        if deny:
            # Retain broad existing denials, including on case-insensitive filesystems.
            if fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(candidate, pattern):
                return True
        elif _matches_grant(norm, pat):
            return True
    return False


def classify_path(rel: str, profile: PolicyProfile) -> str:
    """Classify path into 'layer_c_constitutional', 'layer_c_core', 'layer_a', or 'layer_b'."""
    norm = normalize_rel_path(rel)
    if not valid_relative_path(norm):
        return "layer_c_constitutional"
    # `.github/**` is always constitutional even if omitted from a custom profile
    if norm.partition("/")[0].casefold() == ".github":
        return "layer_c_constitutional"
    if _matches_any(norm, profile.layer_c_constitutional, deny=True):
        return "layer_c_constitutional"
    if _matches_any(norm, profile.layer_c_core, deny=True):
        return "layer_c_core"
    if "/" not in norm:
        return "layer_b"
    if _matches_any(norm, profile.layer_a):
        return "layer_a"
    return "layer_b"


def check_paths_policy(
    modified_paths: Iterable[str],
    profile: PolicyProfile,
    *,
    explicit_allow: Iterable[str] = (),
    rfc_approved: bool = False,
) -> list[str]:
    """Validate modified paths against 3-Layer Default-Deny: modified <= (Layer A U --allow) \\ Layer C."""
    allow_set = {path for p in explicit_allow if valid_relative_path(path := normalize_rel_path(p))}
    violations: list[str] = []
    for raw in modified_paths:
        norm = normalize_rel_path(raw)
        if not valid_relative_path(norm):
            violations.append(f"invalid-path:{raw}")
            continue
        layer = classify_path(norm, profile)
        if layer == "layer_c_constitutional":
            violations.append(f"layer-c-constitutional-hard-deny:{norm}")
            continue
        if layer == "layer_c_core":
            if not (rfc_approved and norm in allow_set):
                violations.append(f"layer-c-core-hard-deny:{norm}")
            continue
        if layer == "layer_a":
            continue
        if norm not in allow_set:
            violations.append(f"layer-b-default-deny:{norm}")
        elif "/" not in norm and norm.casefold().endswith((".py", ".pyw", ".pyi")):
            violations.append(f"root-python-file-denied:{norm}")
    return violations


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _is_tempdir_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    return _dotted_name(node.func) in {"TemporaryDirectory", "tempfile.TemporaryDirectory"}


def _expr_uses_allowed_root(node: ast.AST, allowed_vars: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in allowed_vars
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _expr_uses_allowed_root(node.left, allowed_vars)
    if isinstance(node, ast.Call):
        fn = _dotted_name(node.func)
        if fn in {"Path", "pathlib.Path", "os.path.join", "join"} and node.args:
            return _expr_uses_allowed_root(node.args[0], allowed_vars)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"joinpath", "resolve"}:
            return _expr_uses_allowed_root(node.func.value, allowed_vars)
    if isinstance(node, ast.Subscript):
        return _expr_uses_allowed_root(node.value, allowed_vars)
    if isinstance(node, ast.Attribute):
        return _expr_uses_allowed_root(node.value, allowed_vars)
    return False


def _collect_tempdir_derived_vars(func_node: ast.AST) -> set[str]:
    allowed: set[str] = set()
    for node in ast.walk(func_node):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if _is_tempdir_call(item.context_expr) and isinstance(item.optional_vars, ast.Name):
                    allowed.add(item.optional_vars.id)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(func_node):
            if isinstance(node, ast.Assign) and _expr_uses_allowed_root(node.value, allowed):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id not in allowed:
                        allowed.add(target.id)
                        changed = True
            elif isinstance(node, ast.AnnAssign) and node.value is not None and _expr_uses_allowed_root(node.value, allowed):
                if isinstance(node.target, ast.Name) and node.target.id not in allowed:
                    allowed.add(node.target.id)
                    changed = True
    return allowed


def _is_write_open_call(call: ast.Call) -> bool:
    mode_node: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
    if mode_node is None:
        return False
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(flag in mode_node.value for flag in ("w", "a", "x", "+"))
    return True


def scan_python_ast(source: str, rel_path: str) -> list[str]:
    """Zero-exemption Python AST security scanner covering BOTH production code and tests/."""
    norm = normalize_rel_path(rel_path)
    is_test = norm.casefold().startswith("tests/")
    violations: list[str] = []
    try:
        tree = ast.parse(source, filename=norm)
    except SyntaxError as exc:
        return [f"{norm}:{exc.lineno}:python-syntax-error:{exc.msg}"]

    aliased_modules: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                local_name = alias.asname or root_mod
                aliased_modules[local_name] = alias.name
                if root_mod in _FORBIDDEN_IMPORT_ROOTS or alias.name in _FORBIDDEN_IMPORT_QUALIFIED:
                    violations.append(f"{norm}:{node.lineno}:forbidden-import:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root_mod = mod.split(".", 1)[0]
            if root_mod in _FORBIDDEN_IMPORT_ROOTS or mod in _FORBIDDEN_IMPORT_QUALIFIED:
                violations.append(f"{norm}:{node.lineno}:forbidden-import-from:{mod}")
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if full in _FORBIDDEN_IMPORT_QUALIFIED:
                    violations.append(f"{norm}:{node.lineno}:forbidden-import-from:{full}")
                if mod == "os" and alias.name in _FORBIDDEN_OS_ATTRS:
                    violations.append(f"{norm}:{node.lineno}:forbidden-os-import:{alias.name}")
                if mod == "pickle" and alias.name in _FORBIDDEN_PICKLE_ATTRS:
                    violations.append(f"{norm}:{node.lineno}:forbidden-pickle-import:{alias.name}")
                if mod == "tarfile":
                    violations.append(f"{norm}:{node.lineno}:forbidden-tarfile-import")
        elif isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            if dotted in _FORBIDDEN_CALL_NAMES:
                violations.append(f"{norm}:{node.lineno}:forbidden-call:{dotted}")
            if dotted:
                head, _, tail = dotted.partition(".")
                resolved_head = aliased_modules.get(head, head)
                resolved = f"{resolved_head}.{tail}" if tail else resolved_head
                if resolved_head == "os" and tail in _FORBIDDEN_OS_ATTRS:
                    violations.append(f"{norm}:{node.lineno}:forbidden-os-call:{resolved}")
                elif resolved_head == "pickle" and tail in _FORBIDDEN_PICKLE_ATTRS:
                    violations.append(f"{norm}:{node.lineno}:forbidden-pickle-call:{resolved}")
                elif resolved_head in _FORBIDDEN_IMPORT_ROOTS:
                    violations.append(f"{norm}:{node.lineno}:forbidden-module-call:{resolved}")
                elif resolved == "asyncio.open_connection":
                    violations.append(f"{norm}:{node.lineno}:forbidden-network-call:{resolved}")
                elif resolved == "shutil.rmtree" and not is_test:
                    violations.append(f"{norm}:{node.lineno}:forbidden-rmtree")
                elif dotted in {"getattr", "setattr", "delattr"} and node.args:
                    target_name = _dotted_name(node.args[0])
                    if target_name in _FORBIDDEN_REFLECT_TARGETS:
                        violations.append(f"{norm}:{node.lineno}:forbidden-reflection:{dotted}({target_name})")
                    elif isinstance(node.args[0], ast.Call) and _dotted_name(node.args[0].func) == "globals":
                        violations.append(f"{norm}:{node.lineno}:forbidden-reflection:{dotted}(globals())")
        elif isinstance(node, ast.Subscript):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                base = _dotted_name(node.value)
                if base == "os.environ":
                    key_node = node.slice
                    if isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                        k = key_node.value.upper()
                        if k in _FORBIDDEN_ENV_KEYS or k.startswith(("GIT_", "GITHUB_")):
                            violations.append(f"{norm}:{node.lineno}:forbidden-env-mutation:{k}")
                    else:
                        violations.append(f"{norm}:{node.lineno}:forbidden-dynamic-env-mutation")
                elif base == "sys.modules":
                    violations.append(f"{norm}:{node.lineno}:forbidden-sys-modules-mutation")

    if is_test:
        def _audit_block(block: ast.AST, allowed_vars: set[str]) -> None:
            for node in ast.walk(block):
                if isinstance(node, ast.Call):
                    dotted = _dotted_name(node.func)
                    if dotted in {"open", "io.open", "builtins.open"} and _is_write_open_call(node):
                        if not node.args or not _expr_uses_allowed_root(node.args[0], allowed_vars):
                            violations.append(f"{norm}:{node.lineno}:test-write-outside-tempdir:open")
                    elif isinstance(node.func, ast.Attribute) and node.func.attr in _PATH_WRITE_METHODS:
                        if not _expr_uses_allowed_root(node.func.value, allowed_vars):
                            violations.append(f"{norm}:{node.lineno}:test-write-outside-tempdir:{node.func.attr}")
                    elif dotted == "shutil.rmtree":
                        if not node.args or not _expr_uses_allowed_root(node.args[0], allowed_vars):
                            violations.append(f"{norm}:{node.lineno}:test-write-outside-tempdir:shutil.rmtree")
                    elif dotted and dotted.startswith("tarfile."):
                        violations.append(f"{norm}:{node.lineno}:forbidden-tarfile-in-test")
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    low = node.value.casefold()
                    if any(frag in low for frag in ("sitecustomize", "usercustomize", ".git/hooks", ".git\\hooks")):
                        violations.append(f"{norm}:{node.lineno}:forbidden-escape-target-literal")

        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _audit_block(stmt, _collect_tempdir_derived_vars(stmt))
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _audit_block(item, _collect_tempdir_derived_vars(item))
                    else:
                        _audit_block(item, set())
            else:
                _audit_block(stmt, set())

    return sorted(set(violations))


def scan_js_security(
    source: str,
    rel_path: str,
    *,
    tauri_bridge_allowlist: Iterable[str] = (),
) -> list[str]:
    norm = normalize_rel_path(rel_path)
    allow_bridges = {normalize_rel_path(p) for p in tauri_bridge_allowlist}
    stripped = _JS_BLOCK_COMMENT_RE.sub("", source)
    stripped = _JS_LINE_COMMENT_RE.sub("", stripped)
    folded = stripped
    for _ in range(4):
        nxt = _JS_STRING_CONCAT_RE.sub(r"'\2\4'", folded)
        if nxt == folded:
            break
        folded = nxt

    violations: list[str] = []
    for code, pat in _JS_FORBIDDEN_PATTERNS:
        if pat.search(folded):
            violations.append(f"{norm}:{code}")
    if norm not in allow_bridges and _JS_TAURI_RE.search(folded):
        violations.append(f"{norm}:js-forbidden-tauri-bridge")
    return sorted(set(violations))


@dataclass
class DiffAuditResult:
    ok: bool
    violations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    touched_files: list[str] = field(default_factory=list)
    file_layers: dict[str, str] = field(default_factory=dict)
    source_files: int = 0
    source_net_lines: int = 0
    test_changed_lines: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "violations": self.violations,
            "warnings": self.warnings,
            "touched_files": self.touched_files,
            "file_layers": self.file_layers,
            "source_files": self.source_files,
            "source_net_lines": self.source_net_lines,
            "test_changed_lines": self.test_changed_lines,
        }


def check_repeated_module_touch(
    changed_paths: Iterable[str],
    recent_ai_pr_paths_14d: Iterable[str],
    *,
    threshold: int = 2,
) -> list[str]:
    counts: dict[str, int] = {}
    for p in recent_ai_pr_paths_14d:
        norm = normalize_rel_path(p)
        if not norm:
            continue
        parent = str(PurePosixPath(norm).parent)
        counts[parent] = counts.get(parent, 0) + 1
    flagged: list[str] = []
    seen: set[str] = set()
    for p in changed_paths:
        norm = normalize_rel_path(p)
        if not norm:
            continue
        parent = str(PurePosixPath(norm).parent)
        if parent not in seen and counts.get(parent, 0) >= threshold:
            seen.add(parent)
            flagged.append(parent)
    return sorted(flagged)


def audit_unified_diff(
    diff_text: str,
    profile: PolicyProfile,
    *,
    repo_root: Path | None = None,
    explicit_allow: Iterable[str] = (),
    rfc_approved: bool = False,
    recent_ai_pr_paths_14d: Iterable[str] = (),
) -> DiffAuditResult:
    """Gate the complete proposed text. Without a checkout this is diagnostic only."""
    patches, violations = parse_patch(diff_text)
    warnings: list[str] = []
    touched = [patch.path for patch in patches]
    file_layers = {p: classify_path(p, profile) for p in touched}
    violations.extend(
        check_paths_policy(touched, profile, explicit_allow=explicit_allow, rfc_approved=rfc_approved)
    )
    source_files: set[str] = set()
    source_added = source_removed = test_changed = 0
    for patch in patches:
        if patch.path.casefold().startswith("tests/"):
            test_changed += len(patch.added) + len(patch.removed)
            removed = {m[1] for s in patch.removed if (m := _TEST_DEF_RE.match(s))}
            added = {m[1] for s in patch.added if (m := _TEST_DEF_RE.match(s))}
            for test_name in sorted(removed - added):
                violations.append(f"test-deletion-forbidden:{patch.path}:{test_name}")
            if any(_TEST_SKIP_RE.search(s) for s in patch.added):
                violations.append(f"test-skip-injection-forbidden:{patch.path}")
        else:
            source_files.add(patch.path)
            source_added += len(patch.added)
            source_removed += len(patch.removed)

    source_net = abs(source_added - source_removed) if rfc_approved else (source_added + source_removed)
    if not rfc_approved:
        if len(source_files) > profile.max_source_files:
            violations.append(f"diff-source-file-cap-exceeded:{len(source_files)}>{profile.max_source_files}")
        if source_net > profile.max_source_net_lines:
            violations.append(f"diff-source-line-cap-exceeded:{source_net}>{profile.max_source_net_lines}")
        if test_changed > profile.max_test_changed_lines:
            violations.append(f"diff-test-line-cap-exceeded:{test_changed}>{profile.max_test_changed_lines}")

    # Do not open any target file until the entire patch and its paths are authorized.
    if repo_root is None:
        violations.append("diff-repo-root-required")
    elif not violations:
        for patch in patches:
            rel = patch.path
            try:
                source = proposed_text(Path(repo_root), patch)
                if rel.casefold().endswith((".py", ".pyw", ".pyi")):
                    violations.extend(scan_python_ast(source.removeprefix("\ufeff"), rel))
                elif rel.casefold().endswith((".js", ".mjs", ".cjs", ".jsx")):
                    violations.extend(scan_js_security(
                        source, rel, tauri_bridge_allowlist=profile.js_tauri_bridge_allowlist,
                    ))
            except PatchError as exc:
                violations.append(f"{exc}:{rel}")
            except ObservationError as exc:
                violations.append(f"diff-source-{exc.code}:{rel}")
            except (OSError, ValueError, OverflowError, RecursionError):
                violations.append(f"diff-source-unverifiable:{rel}")

    repeated = check_repeated_module_touch(
        touched, recent_ai_pr_paths_14d, threshold=profile.repeated_touch_threshold
    )
    for mod_dir in repeated:
        warnings.append(f"REPEATED MODULE TOUCH — CHECK CUMULATIVE SECURITY IMPACT ({mod_dir})")

    return DiffAuditResult(
        ok=not violations,
        violations=sorted(set(violations)),
        warnings=warnings,
        touched_files=touched,
        file_layers=file_layers,
        source_files=len(source_files),
        source_net_lines=source_net,
        test_changed_lines=test_changed,
    )
