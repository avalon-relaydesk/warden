"""Offline local-observer contracts. All repositories are disposable fixtures."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from warden.config import BrandWhitelistRule, load_warden_config
from warden.engine.dlp import MAX_BYTES
from warden.engine.license_boundary import check_license_boundaries
from warden.observer import local_probe
from warden.observer.local_probe import run_local_target_audit
from warden.repo_io import checked_path, git_bytes


@unittest.skipUnless(shutil.which("git"), "Git is required for offline worktree fixtures")
class LocalObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.repo = self.base / "本地 project"
        self.repo.mkdir()
        self.env = {
            name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC")
            if name in os.environ
        }
        self.env.update({
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z",
        })
        self.git("init", "--template=", "-b", "main")
        config = self.base / "fixture.json"
        config.write_text(json.dumps({
            "schema_version": 1,
            "targets": [{
                "id": "project-a", "local_path": str(self.repo),
                "governance": {"workflows": "auto"}, "ai_ops_mode": "PAUSED",
            }],
        }), encoding="utf-8")
        self.target = load_warden_config(config).get_target("project-a")
        self.deny = patch.dict(os.environ, {"PUBLICATION_DENY_HASHES": ""})
        self.deny.start()
        self.addCleanup(self.deny.stop)

    def git(self, *args: str) -> bytes:
        return subprocess.check_output(
            ["git", "-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
            stderr=subprocess.PIPE, env=self.env, timeout=12,
        )

    def commit(self) -> None:
        (self.repo / "说明.txt").write_bytes(b"ok\n")
        self.git("add", "--all")
        self.git("commit", "-m", "untrusted-subject-do-not-copy")

    def snapshot(self) -> dict:
        return {
            path.relative_to(self.repo).as_posix(): (path.read_bytes(), path.stat().st_mtime_ns)
            for path in self.repo.rglob("*") if path.is_file()
        }

    def test_readonly_identity_and_applicability(self) -> None:
        self.commit()
        self.git("commit", "--allow-empty", "-m", "change")
        before = self.snapshot()
        with patch.dict(os.environ, {"GIT_DIR": str(self.base / "ignored")}):
            audit = run_local_target_audit(self.target, warning_days=1, critical_days=50000)
        self.assertTrue(audit["available"], audit)
        self.assertTrue(audit["read_only"])
        self.assertTrue(audit["git"]["clean_worktree"])
        self.assertTrue(audit["git"]["stable"])
        self.assertEqual(audit["git"]["cron_inactivity_risk"], "warning")
        self.assertEqual(audit["summary"], {"gates_passed": 1, "gates_total": 1, "pre_genesis_gates_ok": True})
        gates = {g["id"]: g["status"] for g in audit["gate_matrix"]}
        self.assertEqual(gates["clean_genesis_export"], "advisory")
        self.assertEqual(gates["dlp_privacy"], "pass")
        self.assertEqual(list(gates.values()).count("skipped"), 4)
        self.assertIn("说明.txt", audit["path_layers"]["samples"]["layer_b"])
        self.assertNotIn("untrusted-subject-do-not-copy", json.dumps(audit))
        required = run_local_target_audit(replace(self.target, governance={}))
        self.assertFalse(required["summary"]["pre_genesis_gates_ok"])
        self.assertEqual(required["summary"]["gates_total"], 2)
        self.assertEqual(audit["git"]["instance_id"], required["git"]["instance_id"])
        self.assertEqual(self.snapshot(), before)

    def test_normal_linked_worktree_is_readable(self) -> None:
        self.commit()
        linked = self.base / "linked"
        self.git("worktree", "add", "--detach", str(linked), "HEAD")
        before = self.snapshot()
        audit = run_local_target_audit(replace(self.target, local_path=linked))
        self.assertTrue(audit["available"], audit)
        self.assertTrue(audit["summary"]["pre_genesis_gates_ok"])
        self.assertEqual(audit["git"]["branch"], "HEAD")
        self.assertNotEqual(audit["git"]["instance_id"], run_local_target_audit(self.target)["git"]["instance_id"])
        self.assertEqual(self.snapshot(), before)

    def test_unavailable_and_disabled_are_bounded(self) -> None:
        with patch.object(local_probe, "git_bytes", side_effect=AssertionError("Git probe forbidden")):
            disabled = run_local_target_audit(replace(self.target, enabled=False))
            self.assertEqual(disabled["error_code"], "disabled")
        for root, code in ((self.base / "gone", "missing_path"), (self.repo, "empty_repository"),
                           (self.base, "not_git_repository")):
            audit = run_local_target_audit(replace(self.target, local_path=root))
            self.assertFalse(audit["available"])
            self.assertEqual(audit["error_code"], code)
            self.assertNotIn(str(root), audit["error"])
        self.commit()
        nested = self.repo / "nested"
        nested.mkdir()
        audit = run_local_target_audit(replace(self.target, local_path=nested))
        self.assertEqual(audit["error_code"], "not_git_repository")
        with patch("warden.repo_io.subprocess.run", side_effect=subprocess.TimeoutExpired("private-error", 1)):
            self.assertEqual(run_local_target_audit(self.target)["error_code"], "git_timeout")
        with patch("warden.repo_io.subprocess.run", side_effect=FileNotFoundError("private-error")):
            self.assertEqual(run_local_target_audit(self.target)["error_code"], "git_unavailable")
        rejected = subprocess.CompletedProcess([], 128, b"", b"private-error")
        with patch("warden.repo_io.subprocess.run", return_value=rejected):
            failed = run_local_target_audit(self.target)
            self.assertEqual(failed["error_code"], "git_error")
            self.assertNotIn("private-error", json.dumps(failed))

    def test_project_specific_checks_and_redacted_details(self) -> None:
        package = self.repo / "packages" / "sdk"
        package.mkdir(parents=True)
        (package / "pyproject.toml").write_bytes(b'license = "Apache-2.0"\n')
        (package / "LICENSE").write_bytes(b"Apache License 2.0\n")
        (package / "client.py").write_bytes(b"from private_backend import router\n")
        workflow = self.repo / ".github" / "workflows" / "ci.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text(
            "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  build:\n    steps:\n"
            "      - uses: actions/checkout@" + ("0" * 40) + "\n",
            encoding="utf-8",
        )
        (self.repo / "providers.json").write_text(json.dumps({
            "providers": [{
                "name": "Provider", "tier": "class_a", "recommended_privacy_mode": "redact",
                "direct_url": "https://example.org/?key=do-not-copy", "sponsored": False,
            }],
        }), encoding="utf-8")
        license_gate = replace(
            self.target.security.license_boundary, enabled=True,
            required_packages=("sdk",), forbidden_agpl_roots=("private_backend",),
        )
        target = replace(
            self.target, governance={"workflows": "auto", "required_files": ["NOTICE"]},
            security=replace(self.target.security, license_boundary=license_gate),
            sponsors=replace(self.target.sponsors, catalog_path="providers.json"),
        )
        self.commit()
        audit = run_local_target_audit(target)
        self.assertTrue(audit["available"], audit)
        self.assertEqual(audit["summary"]["gates_total"], 5)
        self.assertFalse(audit["summary"]["pre_genesis_gates_ok"])
        self.assertEqual(audit["workflows"]["prt_checkout_violations"], ["ci.yml"])
        self.assertTrue(audit["workflows"]["unpinned_uses"])
        self.assertFalse(audit["license_boundary"]["ok"])
        self.assertEqual(audit["governance"]["missing_files"], ["NOTICE"])
        self.assertTrue(audit["sponsors"]["ok"])
        self.assertNotIn("do-not-copy", json.dumps(audit))

    def test_complete_project_with_package_brand_sponsor_and_faq(self) -> None:
        package = self.repo / "packages" / "client"
        package.mkdir(parents=True)
        (package / "pyproject.toml").write_bytes(b'license = "Apache-2.0"\n')
        (package / "LICENSE").write_bytes(b"Apache License 2.0\n")
        (package / "api.py").write_bytes(b"import json\n")
        workflows = self.repo / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_bytes(b"on: push\npermissions:\n  contents: read\njobs: {}\n")
        (self.repo / "NOTICE").write_bytes(b"Notice\n")
        assets = self.repo / "assets"
        assets.mkdir()
        image = b"RIFF\x14\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f" + bytes(7)
        (assets / "mark.webp").write_bytes(image)
        (self.repo / "assets.json").write_text(json.dumps({"character_assets": [{
            "path": "assets/mark.webp", "license": "fixture", "bytes": len(image),
            "sha256": hashlib.sha256(image).hexdigest(),
        }]}), encoding="utf-8")
        (self.repo / "providers.json").write_text(json.dumps({"providers": [{
            "name": "Example", "tier": "class_a", "recommended_privacy_mode": "redact",
            "direct_url": "https://example.org/", "sponsored": False,
        }]}), encoding="utf-8")
        (self.base / "faq.json").write_bytes(b'{"entries":[{"name":"test"}]}')
        target = replace(
            self.target, governance={"workflows": "required", "required_files": ["NOTICE"]},
            security=replace(
                self.target.security,
                license_boundary=replace(
                    self.target.security.license_boundary, enabled=True, required_packages=("client",),
                ),
                brand_manifest_path="assets.json",
                brand_whitelist_dirs={"assets": BrandWhitelistRule("assets", ".webp", 1024)},
                embedded_ops_candidates=("packages/client",),
            ),
            sponsors=replace(self.target.sponsors, catalog_path="providers.json"),
            triage=replace(self.target.triage, faq_index_path="faq.json"),
        )
        self.commit()
        audit = run_local_target_audit(target, warden_root=self.base)
        self.assertTrue(audit["available"], audit)
        self.assertEqual(audit["summary"], {"gates_passed": 5, "gates_total": 5, "pre_genesis_gates_ok": True})
        self.assertEqual(audit["license_boundary"]["checked_files"], 1)
        self.assertEqual(audit["license_boundary"]["checked_packages"], ["packages/client"])
        self.assertEqual(audit["dlp"]["brand_assets_verified"], 1)
        self.assertEqual(audit["sponsors"]["provider_count"], 1)
        self.assertEqual(audit["governance"]["faq_hosted_by"], "warden_external")
        self.assertEqual(audit["slimming"]["embedded_file_count"], 3)

    def test_staged_replacement_and_deletion_are_not_clean(self) -> None:
        self.commit()
        text = self.repo / "说明.txt"
        text.write_bytes(b"new\n")
        self.git("add", "--all")
        staged = run_local_target_audit(self.target)
        self.assertEqual(staged["git"]["dirty_count"], 1)
        self.assertFalse(staged["git"]["clean_worktree"])
        text.unlink()
        audit = run_local_target_audit(self.target)
        self.assertFalse(audit["git"]["clean_worktree"])
        self.assertFalse(audit["dlp"]["ok"])

    def test_ignored_files_cannot_supply_gate_evidence_or_expand_package_scope(self) -> None:
        (self.repo / ".gitignore").write_text(
            "NOTICE\n.github/workflows/\npackages/sdk/LICENSE\n.venv/\n"
            "providers.json\nassets.json\ndocs/\nops/\n", encoding="utf-8",
        )
        for directory in (".github/workflows", "packages/sdk/.venv/Lib", "assets", "docs", "ops"):
            (self.repo / directory).mkdir(parents=True)
        (self.repo / "NOTICE").write_bytes(b"notice")
        (self.repo / ".github/workflows/ci.yml").write_bytes(b"on: push\npermissions: read-all\njobs: {}\n")
        (self.repo / "packages/sdk/pyproject.toml").write_bytes(b'license = "Apache-2.0"\n')
        (self.repo / "packages/sdk/LICENSE").write_bytes(b"Apache License 2.0\n")
        (self.repo / "packages/sdk/sdk.py").write_bytes(b"import json\n")
        (self.repo / "packages/sdk/.venv/Lib/local.py").write_bytes(b"import backend\n")
        (self.repo / "providers.json").write_bytes(b'{"providers":[]}')
        (self.repo / "docs/faq-index.json").write_bytes(b'{"entries":["local"]}')
        (self.repo / "ops/job.py").write_bytes(b"pass\n")
        image = b"RIFF\x14\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f" + bytes(7)
        (self.repo / "assets/mark.webp").write_bytes(image)
        (self.repo / "assets.json").write_text(json.dumps({"character_assets": [{
            "path": "assets/mark.webp", "license": "fixture", "sha256": hashlib.sha256(image).hexdigest(),
        }]}), encoding="utf-8")
        target = replace(
            self.target, governance={"workflows": "required", "required_files": ["NOTICE"]},
            security=replace(
                self.target.security, embedded_ops_candidates=("ops",),
                license_boundary=replace(
                    self.target.security.license_boundary, enabled=True,
                    required_packages=("sdk",), forbidden_agpl_roots=("backend",),
                ),
                brand_manifest_path="assets.json",
                brand_whitelist_dirs={"assets": BrandWhitelistRule("assets", ".webp", 1024)},
            ),
            sponsors=replace(self.target.sponsors, catalog_path="providers.json"),
        )
        self.commit()
        before = self.snapshot()
        audit = run_local_target_audit(target)
        self.assertTrue(audit["available"], audit)
        self.assertTrue(audit["git"]["clean_worktree"])
        self.assertEqual(audit["summary"]["gates_passed"], 0)
        self.assertEqual(audit["summary"]["gates_total"], 5)
        self.assertEqual(audit["workflows"]["workflow_count"], 0)
        self.assertEqual(audit["governance"]["missing_files"], ["NOTICE"])
        self.assertEqual(audit["governance"]["faq_hosted_by"], "missing")
        self.assertEqual(audit["license_boundary"]["checked_files"], 1)
        self.assertFalse(audit["slimming"]["has_embedded_ops"])
        self.assertEqual(self.snapshot(), before)
        (self.repo / ".gitignore").write_bytes(b".venv/\n")
        self.commit()
        restored = run_local_target_audit(target)
        self.assertTrue(restored["summary"]["pre_genesis_gates_ok"], restored)
        self.assertTrue(restored["git"]["clean_worktree"])
        self.assertEqual(restored["governance"]["faq_hosted_by"], "target_repo")
        self.assertEqual(restored["license_boundary"]["checked_files"], 1)
        self.assertTrue(restored["slimming"]["has_embedded_ops"])

    def test_growth_sponsor_remaining_validity_uses_aware_deadlines_and_configured_limit(self) -> None:
        target = replace(self.target, sponsors=replace(
            self.target.sponsors, catalog_path="providers.json", stage="stage_1_growth", max_sponsor_ttl_days=7,
        ))
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        cases = [
            (None, False), ("invalid", False), (123, False), ("2027-01-02T00:00:00", False),
            ("2026-12-31T23:59:59Z", False), (now.isoformat(), False),
            ("2027-01-08T08:00:01+08:00", False), ("2027-01-08T08:00:00+08:00", True),
            ((now + timedelta(seconds=1)).isoformat(), True),
        ]
        for flags in ({"tier": "class_b"}, {"sponsored": True}, {"affiliate_url": "https://example.org/go"}):
            for expires_at, ok in cases:
                provider = {
                    "id": "example", "tier": "class_a", "direct_url": "https://example.org/",
                    "recommended_privacy_mode": "redact", "expires_at": expires_at, **flags,
                }
                with self.subTest(flags=flags, expires_at=expires_at):
                    (self.repo / "providers.json").write_text(json.dumps({"providers": [provider]}), encoding="utf-8")
                    catalog = local_probe.audit_sponsor_catalog(self.repo, target, now=now)
                    self.assertEqual(catalog["ok"], ok, catalog)
                    self.assertIn("7 天", catalog["expiry_check"])

    def test_large_assets_use_complete_bytes_or_fail_without_false_digest_or_git_changes(self) -> None:
        size = MAX_BYTES + 1024
        font = b"wOF2" + bytes(4) + size.to_bytes(4, "big") + bytes(size - 12)
        (self.repo / "assets").mkdir()
        (self.repo / "assets/font.woff2").write_bytes(font)
        (self.repo / "assets.json").write_text(json.dumps({"typography_assets": [{
            "path": "assets/font.woff2", "license": "fixture", "bytes": size,
            "sha256": hashlib.sha256(font).hexdigest(),
        }]}), encoding="utf-8")
        self.commit()
        for limit in (size, size - 1, None):
            with self.subTest(limit=limit):
                rules = {"assets": BrandWhitelistRule("assets", ".woff2", limit)} if limit else {}
                target = replace(self.target, security=replace(
                    self.target.security, brand_manifest_path="assets.json", brand_whitelist_dirs=rules,
                ))
                result = run_local_target_audit(target)
                self.assertTrue(result["available"], result)
                self.assertEqual(result["dlp"]["ok"], limit == size, result["dlp"])
                self.assertEqual(result["git"]["dirty_count"], 0)
                self.assertEqual(result["git"]["worktree_state"], "clean" if limit == size else "uncertain")
                self.assertEqual(result["dlp"]["brand_assets_verified"], int(limit == size))
                self.assertNotIn("SHA-256", json.dumps(result["dlp"]))

    def test_license_checks_declared_version_and_import_roots(self) -> None:
        sdk = self.repo / "packages/sdk"
        sdk.mkdir(parents=True)
        profile = replace(self.target.security.license_boundary, enabled=True, forbidden_agpl_roots=("backend",))
        (sdk / "sdk.py").write_bytes(b"from public_api import backend\n")
        (sdk / "LICENSE").write_bytes(b"Apache License\nVersion 1.1, January 2000\n")
        (sdk / "pyproject.toml").write_bytes(b'[project]\nlicense = "MIT"\n# Migrated from Apache-2.0\n')
        bad = check_license_boundaries(self.repo, profile)
        self.assertEqual(len(bad["violations"]), 2, bad)
        self.assertFalse(any("import" in v for v in bad["violations"]))
        (sdk / "LICENSE").write_bytes(b"Apache License\nVersion 2.0, January 2004\n")
        for license_value in ('"Apache-2.0"', '{ file = "LICENSE" }', '{ text = "Apache-2.0" }'):
            (sdk / "pyproject.toml").write_text(f"[project]\nlicense = {license_value}\n", encoding="utf-8")
            self.assertTrue(check_license_boundaries(self.repo, profile)["ok"])
        for source in (
            "from backend.module import public_api",
            "import backend as api",
            "import importlib as loader\nloader.import_module('backend.module')",
            "from importlib import import_module as load\nload('backend')",
        ):
            with self.subTest(source=source):
                (sdk / "sdk.py").write_text(source, encoding="utf-8")
                self.assertFalse(check_license_boundaries(self.repo, profile)["ok"])

    def test_workflow_subset_equivalent_forms_and_explicit_review(self) -> None:
        path = self.repo / ".github/workflows/ci.yml"
        path.parent.mkdir(parents=True)
        prefix = (
            "'on': [push, pull_request_target]\npermissions: { contents: read }\n"
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        )
        for step in ("- uses: actions/checkout@v4", "- { uses: actions/checkout@v4 }"):
            path.write_text(prefix + "      " + step + "\n", encoding="utf-8")
            audit = local_probe.audit_workflows_dir(self.repo)
            self.assertFalse(audit["ok"])
            self.assertFalse(audit["manual_review"])
            self.assertEqual(audit["prt_checkout_violations"], ["ci.yml"])
            self.assertEqual(len(audit["unpinned_uses"]), 1)
            self.assertFalse(audit["missing_top_permissions"])
        title = "$" + "{{ github.event.issue.title }}"
        path.write_text(
            prefix + "      - run: | # a literal script\n          echo \"$TITLE\"\n"
            "        env:\n          TITLE: " + title + "\n"
            "      - { uses: actions/cache@" + ("a" * 40) + ", with: { path: 'cache' } }\n",
            encoding="utf-8",
        )
        audit = local_probe.audit_workflows_dir(self.repo)
        self.assertTrue(audit["ok"], audit)
        self.assertEqual(audit["pinned_uses_count"], 1)
        path.write_text(prefix + "      - run: >-\n          echo " + title + "\n", encoding="utf-8")
        self.assertEqual(local_probe.audit_workflows_dir(self.repo)["run_injection_violations"], ["ci.yml"])
        path.write_text(
            "on:\n  schedule:\n    - cron: '0 6 * * *'\npermissions: {}\n"
            "jobs:\n  reusable:\n    uses: org/ci/.github/workflows/build.yml@" + ("a" * 40) + "\n",
            encoding="utf-8",
        )
        audit = local_probe.audit_workflows_dir(self.repo)
        self.assertTrue(audit["ok"], audit)
        self.assertEqual(audit["scheduled_workflows"][0]["crons"], ["0 6 * * *"])
        for unsupported in (
            "      - &build\n        run: echo ok\n",
            "      - run: echo ok\n        run: echo duplicate\n",
            "      - uses: [unknown\n",
        ):
            path.write_text(prefix + unsupported, encoding="utf-8")
            audit = local_probe.audit_workflows_dir(self.repo)
            self.assertFalse(audit["ok"])
            self.assertEqual(audit["manual_review"], ["ci.yml"])
        self.commit()
        report = run_local_target_audit(self.target)
        gate = next(g for g in report["gate_matrix"] if g["id"] == "workflow_supply_chain")
        self.assertEqual(gate["status"], "fail")
        self.assertIn("人工复核", gate["detail"])

    def test_deny_hashes_redact_paths_in_every_table(self) -> None:
        (self.repo / "privatealias.md").write_bytes(b"example\n")
        self.commit()
        salt = bytes.fromhex("0011223344556677")
        digest = hashlib.sha256(salt + b"privatealias").hexdigest()
        with patch.dict(os.environ, {"PUBLICATION_DENY_HASHES": f"{salt.hex()};{digest}"}):
            audit = run_local_target_audit(self.target)
        self.assertFalse(audit["dlp"]["ok"])
        self.assertNotIn("privatealias", json.dumps(audit))
        self.assertNotIn(digest, json.dumps(audit))

    def test_worktree_changes_filters_and_non_disclosure(self) -> None:
        (self.repo / ".gitattributes").write_bytes(b"*.txt filter=fixture\n")
        self.commit()
        self.git("config", "filter.fixture.clean", "echo should-not-run > filter-fired")
        self.git("config", "core.fsmonitor", "echo should-not-run > fsmonitor-fired")
        (self.repo / "说明.txt").write_bytes(b"modified\n")
        (self.repo / ".env").write_bytes(b"private-content-never-copy\n")
        before = self.snapshot()
        audit = run_local_target_audit(self.target)
        self.assertTrue(audit["available"], audit)
        self.assertFalse(audit["git"]["clean_worktree"])
        self.assertEqual(audit["git"]["dirty_count"], 1)
        self.assertEqual(audit["git"]["uncertain_count"], 1)
        self.assertFalse(audit["dlp"]["ok"])
        self.assertNotIn("private-content-never-copy", json.dumps(audit))
        self.assertEqual(self.snapshot(), before)
        with self.assertRaises(ValueError):
            git_bytes(self.repo, "status")

    def test_changes_during_scan_invalidate_result(self) -> None:
        self.commit()
        original = local_probe.scan_repository

        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            (self.repo / "说明.txt").write_bytes(b"changed while scanning")
            return result

        with patch.object(local_probe, "scan_repository", side_effect=changed):
            audit = run_local_target_audit(self.target)
        self.assertFalse(audit["available"])
        self.assertEqual(audit["error_code"], "unstable_repository")

    def test_crlf_no_filter_index_match_and_real_edit(self) -> None:
        self.git("config", "core.autocrlf", "true")
        text = self.repo / "README.md"
        text.write_bytes(b"example\r\n")
        self.commit()
        clean = run_local_target_audit(self.target)
        self.assertTrue(clean["git"]["clean_worktree"], clean["git"])
        self.assertEqual(clean["git"]["worktree_state"], "clean")
        ts = text.stat().st_mtime_ns
        text.write_bytes(b"changed\r\n")
        os.utime(text, ns=(ts, ts))
        dirty = run_local_target_audit(self.target)
        self.assertEqual(dirty["git"]["worktree_state"], "dirty")
        self.assertEqual(dirty["git"]["dirty_count"], 1)
        text.write_bytes(b"example\r\n")
        os.utime(text, ns=(ts, ts + 2_000_000_000))
        uncertain = run_local_target_audit(self.target)
        self.assertEqual(uncertain["git"]["worktree_state"], "uncertain")
        self.assertEqual(uncertain["git"]["uncertain_count"], 1)
        self.assertFalse(uncertain["git"]["clean_worktree"])

    def test_relative_paths_and_link_refusal(self) -> None:
        self.assertEqual(checked_path(self.repo, "new/empty.py"), self.repo / "new" / "empty.py")
        for bad in ("", ".", "..", "../a", r"..\a", r"C:\a", "a:b", "/tmp/file", ".git/config", "a/NUL"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                checked_path(self.repo, bad)
        self.commit()
        audit = run_local_target_audit(replace(self.target, governance={"required_files": ["../outside"]}))
        self.assertEqual(audit["error_code"], "unsafe_path")
        outside = self.base / "outside"
        outside.mkdir()
        link = self.repo / "link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError:
            if os.name != "nt":
                self.skipTest("Symbolic links unavailable")
            import _winapi
            try:
                _winapi.CreateJunction(str(outside), str(link))
            except PermissionError:
                # Restricted Windows runners can refuse both junctions and
                # symlinks. Retain the reparse-attribute check in this case.
                info = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
                with patch.object(Path, "lstat", return_value=info), self.assertRaises(ValueError):
                    checked_path(self.repo, "link/absent")
                return
        with self.assertRaises(ValueError):
            checked_path(self.repo, "link/absent")
        audit = run_local_target_audit(replace(self.target, governance={"required_files": ["link/absent"]}))
        self.assertEqual(audit["error_code"], "unsafe_path")


if __name__ == "__main__":
    unittest.main()
