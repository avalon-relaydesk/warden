"""Parameterized AST License Boundary Enforcer for Stage 0+ Apache-2.0 Packages (#19 Roadmap)."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import tomllib
from typing import Any
import warnings

from warden.config import LicenseBoundaryProfile
from warden.engine.dlp import display_value
from warden.repo_io import checked_files, checked_path, checked_root, read_file


_LICENSE_HEADER = re.compile(
    r"^[ \t]*Apache\s+License,?\s+(?:Version\s+)?2\.0(?=[\s,]|$)", re.IGNORECASE | re.MULTILINE,
)


def _declares_apache(path: Path) -> bool:
    """Read the project's own declaration. Comments and dependencies are not declarations."""
    try:
        metadata = tomllib.loads(read_file(path).decode("utf-8-sig"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return False
    project = metadata.get("project")
    if project is None:
        tools = metadata.get("tool")
        project = tools.get("poetry", metadata) if isinstance(tools, dict) else metadata
    if not isinstance(project, dict):
        return False
    license_value = project.get("license")
    if isinstance(license_value, dict):
        # The file named by a PEP 621 declaration is validated separately below.
        return license_value in ({"file": "LICENSE"}, {"text": "Apache-2.0"})
    return license_value == "Apache-2.0"


def _is_forbidden_module(module_name: str, forbidden_roots: frozenset[str]) -> bool:
    clean = (module_name or "").strip().lstrip(".")
    if not clean:
        return False
    return clean.split(".", 1)[0] in forbidden_roots


def _scan_file_imports(py_path: Path, rel_display: str, forbidden_roots: frozenset[str]) -> list[str]:
    violations: list[str] = []
    try:
        source = read_file(py_path).decode("utf-8-sig")
        # Syntax warnings can otherwise echo untrusted source lines to stderr.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=rel_display)
    except (UnicodeDecodeError, SyntaxError, RecursionError):
        return [f"{rel_display}: parse error"]

    import_helpers = {"__import__", "importlib.import_module"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib" and alias.asname:
                    import_helpers.add(f"{alias.asname}.import_module")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "importlib":
            import_helpers.update(alias.asname or alias.name for alias in node.names if alias.name == "import_module")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_forbidden_module(alias.name, forbidden_roots):
                    violations.append(f"{rel_display}:{node.lineno}: forbidden AGPL import")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module and _is_forbidden_module(node.module, forbidden_roots):
                violations.append(f"{rel_display}:{node.lineno}: forbidden AGPL from-import")
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"
            if func_name in import_helpers and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if not arg0.value.startswith(".") and _is_forbidden_module(arg0.value, forbidden_roots):
                        violations.append(f"{rel_display}:{node.lineno}: forbidden dynamic AGPL import")
    return violations


def check_license_boundaries(
    repo_root: Path,
    profile: LicenseBoundaryProfile,
    *,
    candidates: frozenset[str] | None = None,
) -> dict[str, Any]:
    if not profile.enabled:
        return {
            "enabled": False,
            "ok": True,
            "checked_packages": [],
            "checked_files": 0,
            "violations": [],
        }

    root = checked_root(repo_root)
    packages_dir = checked_path(root, profile.packages_dir)
    forbidden_roots = frozenset(profile.forbidden_agpl_roots)
    violations: list[str] = []
    checked_packages: list[str] = []
    checked_count = 0

    if not packages_dir.is_dir():
        return {
            "enabled": True,
            "ok": False,
            "checked_packages": [],
            "checked_files": 0,
            "violations": [f"Missing {profile.packages_dir}/ directory for Apache-2.0 packages"],
        }

    # In a local observation use the same Git inventory as DLP and the stability
    # check. In particular a package's ignored .venv is not part of its sources.
    prefix = profile.packages_dir + "/"
    if candidates is None:
        candidates = frozenset(p.relative_to(root).as_posix() for p in checked_files(root, packages_dir))
    packages: dict[str, list[str]] = {}
    for path in candidates:
        if path.startswith(prefix):
            name, sep, tail = path[len(prefix):].partition("/")
            if sep and tail and not name.startswith("."):
                packages.setdefault(name, []).append(path)
    for req_pkg in profile.required_packages:
        paths = packages.get(req_pkg.partition("/")[0], ())
        if not checked_path(packages_dir, req_pkg).is_dir() or not any(
            p.startswith(f"{prefix}{req_pkg}/") for p in paths
        ):
            violations.append(f"Missing required Stage 0 Apache-2.0 package: {profile.packages_dir}/{req_pkg}")

    for package, paths in sorted(packages.items()):
        pkg_dir = checked_path(packages_dir, package)
        pkg_rel = display_value(pkg_dir.relative_to(root).as_posix())
        checked_packages.append(pkg_rel)

        pyproject = checked_path(pkg_dir, "pyproject.toml")
        license_file = checked_path(pkg_dir, "LICENSE")
        if f"{prefix}{package}/pyproject.toml" not in candidates or not pyproject.is_file():
            violations.append(f"{pkg_rel}: missing independent pyproject.toml")
        elif not _declares_apache(pyproject):
            violations.append(f"{pkg_rel}/pyproject.toml: missing Apache-2.0 license declaration")

        if f"{prefix}{package}/LICENSE" not in candidates or not license_file.is_file():
            violations.append(f"{pkg_rel}: missing Apache-2.0 LICENSE file")
        else:
            lic_text = read_file(license_file).decode("utf-8-sig", errors="replace")
            if not _LICENSE_HEADER.search(lic_text):
                violations.append(f"{pkg_rel}/LICENSE: does not appear to contain Apache License 2.0 text")

        py_files = sorted(p for p in paths if p.lower().endswith(".py"))
        if not py_files:
            violations.append(f"{pkg_rel}: contains no Python source files")
        for rel in py_files:
            checked_count += 1
            violations.extend(_scan_file_imports(checked_path(root, rel), display_value(rel), forbidden_roots))

    if not checked_packages:
        violations.append("No packages found for enabled license gate")
    return {
        "enabled": True,
        "ok": not violations,
        "checked_packages": checked_packages,
        "checked_files": checked_count,
        "violations": violations,
    }
