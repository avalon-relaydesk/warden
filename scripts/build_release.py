"""Build or verify a reproducible, private-data-free Warden source bundle using the standard library."""
from __future__ import annotations

import argparse
import ast
import hashlib
import io
from pathlib import Path
import re
import stat
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "SHA256SUMS"
# A new file never enters the distribution just because somebody put it in the checkout.
_GROUPS = {
    "": (".gitattributes .gitignore README.md README.zh-CN.md warden.ps1 pyproject.toml LICENSE NOTICE REUSE.toml "
         "CONTRIBUTING.md SECURITY.md SUPPORT.md THIRD_PARTY.md CHANGELOG.md"),
    ".github/": "PULL_REQUEST_TEMPLATE.md ISSUE_TEMPLATE/bug.md ISSUE_TEMPLATE/feature.md workflows/ci.yml",
    "examples/": "warden.example.yaml",
    "operations/standalone/": "audit_release.py check_first_project.py",
    "docs/": "RELEASING.md HOSTS.md TROUBLESHOOTING.md",
    "docs/publishing/": "README.md",
    "deploy/systemd/": "warden-web.service warden-worker.service",
    "docs/architecture/": (
        "MAINTENANCE_RUNBOOK.md "
        "ANTIGRAVITY_RUNNER.md ENGINEERING_RUNNER.md GITHUB_SYNC.md SERVICE_OPS.md "
        "LINUX_DEPLOYMENT.md LINUX_TEST_SANDBOX.md WINDOWS_NODE.md AI_OPS_RUNBOOK.md"
    ),
    "scripts/": ("build_release.py install_linux.py create_lab.py connect_linux.ps1 "
                 "windows_node.py windows_node.ps1 system_node.py"),
    "warden/": (
        "__init__.py __main__.py cli.py config.py control_plane.py fleet.py identity.py ledger_service.py "
        "maintenance.py onboarding.py repo_io.py report.py server.py promotion.py publishers.py watch.py start.py"
    ),
    "warden/emitter/": "__init__.py thin_workflows.py",
    "warden/engine/": (
        "__init__.py dlp.py genesis.py index_builder.py ledger.py license_boundary.py model_pricing.json "
        "patch_check.py policy.py revocation.py rfc.py sandbox.py sanitize.py secrets.py triage.py"
    ),
    "warden/observer/": "__init__.py github_observer.py local_probe.py snapshot_store.py worker.py",
    "warden/ops/": (
        "__init__.py agent_cli.py agy_cli.py api.py approvals.py commands.py daily.py engineering.py "
        "engineering_daily.py engineering_source.py git_source.py github.py isolation.py linux_sandbox.py "
        "notify.py registry.py runtime.py services.py sources.py store.py worker.py"
    ),
    "warden/web/": "app.css app.js details.js favicon.svg index.html ui.js ops.css ops.js promotion.css promotion.js",
    "tests/": (
        "test_api_and_watch.py test_config_and_engine.py test_control_plane.py test_start.py test_project_icon.py "
        "test_fleet_longitudinal.py test_github_observer.py test_ledger_service.py test_local_observation.py "
        "test_patch_check.py test_review_races.py test_workflow_cli.py "
        "test_ops_agy.py test_ops_api.py test_ops_commands.py test_ops_engineering_cli.py "
        "test_ops_engineering.py test_ops_github.py test_ops_installer.py test_ops_linux_sandbox.py "
        "test_ops_services.py test_ops_runtime.py test_ops_windows.py test_ops_daily.py test_ops_system_node.py test_promotion.py"
    ),
}
FILES = sorted(prefix + name for prefix, names in _GROUPS.items() for name in names.split())


def read_local(name: str) -> bytes:
    path = ROOT
    for part in name.split("/"):
        path /= part
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"Linked source entry not allowed: {name}")
    if not path.is_file() or path.stat().st_nlink > 1:
        raise ValueError(f"Expected a regular source file: {name}")
    content = path.read_bytes()
    content.decode("utf-8")
    return content


def version() -> str:
    tree = ast.parse(read_local("warden/__init__.py"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "__version__":
            value = ast.literal_eval(node.value)
            if isinstance(value, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?", value):
                return value
    raise ValueError("Expected Warden version with optional prerelease suffix")


def manifest(entries: dict[str, bytes]) -> bytes:
    text = "".join(f"{hashlib.sha256(entries[name]).hexdigest()}  {name}\n" for name in FILES)
    return text.encode("utf-8")


def verify_zip(data: bytes) -> None:
    prefix = f"warden-{version()}/"
    with ZipFile(io.BytesIO(data)) as z:
        expected = sorted(prefix + n for n in [*FILES, MANIFEST])
        if sorted(z.namelist()) != expected:
            raise ValueError("Archive file list mismatch")
        if any(item.is_dir() or stat.S_ISLNK(item.external_attr >> 16) or item.file_size > 4_000_000
               for item in z.infolist()):
            raise ValueError("Unexpected file type or size")
        if z.read(prefix + MANIFEST) != manifest({name: z.read(prefix + name) for name in FILES}):
            raise ValueError("Archive checksums do not match the manifest")


def build() -> tuple[str, bytes]:
    stem = "warden-" + version()
    entries = {name: read_local(name).replace(b"\r\n", b"\n") for name in FILES}
    entries[MANIFEST] = manifest(entries)
    buf = io.BytesIO()
    with ZipFile(buf, mode="w", compression=ZIP_DEFLATED) as z:
        for path, data in sorted(entries.items()):
            entry = ZipInfo(f"{stem}/{path}", date_time=(2026, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            z.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    result = buf.getvalue()
    verify_zip(result)
    return stem + ".zip", result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--verify", type=Path, metavar="ZIP", help="Check names and SHA-256 without extracting.")
    group.add_argument("--verify-tree", action="store_true", help="Check files from an extracted source release.")
    args = parser.parse_args()
    if args.verify_tree:
        if read_local(MANIFEST) != manifest({name: read_local(name) for name in FILES}):
            raise ValueError("Installed source differs from the supplied manifest")
        print(f"OK: verified {len(FILES)} source files")
        return
    if args.verify:
        data = args.verify.read_bytes()
        verify_zip(data)
        destination = args.verify
    else:
        filename, data = build()
        sys.path.insert(0, str(ROOT))
        from warden.config import load_warden_config
        from warden.onboarding import write_new
        cfg = load_warden_config(ROOT / "examples/warden.example.yaml")
        destination = cfg.output_path(ROOT / "dist" / filename)
        if not destination.exists():
            write_new(destination, data)
        elif destination.read_bytes() != data:
            raise ValueError("Different bundle already exists. Preserve it elsewhere or bump the version.")
    print(f"OK: {len(FILES)} files + {MANIFEST}, {len(data)} bytes")
    print(f"{hashlib.sha256(data).hexdigest()}  {destination.name}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        raise SystemExit(f"Release check failed: {exc}") from None
