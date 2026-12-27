"""Offline, in-memory Git patch gate. All checkout fixtures are temporary."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from warden.config import PolicyProfile
from warden.engine.policy import DiffAuditResult, audit_unified_diff, check_paths_policy


def _edit(path: str, hunk: str, metadata: str = "") -> str:
    return f"diff --git a/{path} b/{path}\n{metadata}--- a/{path}\n+++ b/{path}\n{hunk}"


def _create(path: str, text: str) -> str:
    return (
        f"diff --git a/{path} b/{path}\nnew file mode 100644\n"
        f"--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+{text}\n"
    )


class PatchGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.profile = PolicyProfile(
            layer_a=("src/**", "tests/**"), layer_c_constitutional=("src/frozen.py",),
            layer_c_core=("src/core.js",), js_tauri_bridge_allowlist=("src/bridge.js",),
        )
        self.file = self.root / "src/example.py"
        self.file.parent.mkdir()
        self.file.write_bytes(b"x = 1\n")
        self.valid = _edit("src/example.py", "@@ -1 +1 @@\n-x = 1\n+x = 2\n")

    def audit(self, text: str, **options) -> DiffAuditResult:
        return audit_unified_diff(text, self.profile, repo_root=self.root, **options)

    def test_checks_new_python_before_and_after_without_writing_or_executing(self) -> None:
        for change, expected in (
            ("x = 2", None),
            ("raise AssertionError('must not be executed')", None),
            ("import socket", "forbidden-import:socket"),
            ("x = (", "python-syntax-error"),
        ):
            for disk in ("x = 1", change):
                with self.subTest(change=change, disk=disk):
                    before = (disk + "\r\n").encode()
                    self.file.write_bytes(before)
                    result = self.audit(self.valid.replace("x = 2", change))
                    self.assertEqual(result.ok, expected is None, result.violations)
                    if expected:
                        self.assertIn(expected, str(result.violations))
                    self.assertEqual(self.file.read_bytes(), before)

    def test_scans_complete_postimage_with_unmodified_lines_and_multiple_hunks(self) -> None:
        old = b"def main():\n    pass\n\nvalue = 1\nprint(value)\n"
        self.file.write_bytes(old)
        diff = _edit(
            "src/example.py",
            "@@ -1,2 +1,3 @@ def main():\n def main():\n-    pass\n+    x = 2\n+    return x\n"
            "@@ -4 +5 @@\n-value = 1\n+value = 2\n",
        )
        self.assertTrue(self.audit(diff).ok)
        self.assertIn(":5:python-syntax-error", str(self.audit(diff.replace("+value", "+  value")).violations))
        self.file.write_bytes(old.replace(b"value = 1", b"value = 2"))
        self.assertIn("diff-context-mismatch", str(self.audit(diff).violations))
        self.file.write_bytes(old.replace(b"    pass\n", b"    x = 2\n    return x\n").replace(b"1", b"2"))
        self.assertTrue(self.audit(diff).ok)

    def test_removing_flagged_code_allows_clean_result(self) -> None:
        self.file.write_bytes(b"import socket\n")
        self.assertTrue(self.audit(self.valid.replace("x = 1", "import socket")).ok)

    def test_applies_javascript_rules_and_bridge_allowlist(self) -> None:
        compact = "window.__TAURI__"
        self.assertTrue(self.audit(_create("src/bridge.js", compact)).ok)
        self.assertIn("js-forbidden-tauri-bridge", str(self.audit(_create("src/widget.js", compact)).violations))
        js = self.root / "src/widget.js"
        js.write_bytes(b"const v = 'inner' +\n'Value';\n")
        diff = _edit("src/widget.js", "@@ -2 +2 @@\n-'Value';\n+'HTML';\n")
        self.assertIn("js-innerHTML", str(self.audit(diff).violations))
        self.assertEqual(js.read_bytes(), b"const v = 'inner' +\n'Value';\n")

    def test_new_file_requires_complete_match_and_does_not_create_directories(self) -> None:
        diff = _create("src/new/说明.py", "n = 1")
        self.assertTrue(self.audit(diff).ok)
        self.assertFalse((self.root / "src/new").exists())
        path = self.root / "src/new/说明.py"
        path.parent.mkdir()
        path.write_bytes(b"n = 1\n")
        self.assertTrue(self.audit(diff).ok)
        path.write_bytes(b"n = 1\nm = 2\n")
        self.assertFalse(self.audit(diff).ok)
        self.assertIn("diff-repo-root-required", audit_unified_diff(diff, self.profile).violations)
        self.assertFalse(audit_unified_diff(diff, self.profile, repo_root=self.root / "missing").ok)

    def test_file_and_directory_conflicts_block_creations(self) -> None:
        self.assertFalse(self.audit(_create("src/example.py/nested.py", "x = 1")).ok)
        diff = _create("src/new", "abc") + _create("src/new/nested.py", "x = 1")
        self.assertIn("conflicting-diff-paths", self.audit(diff).violations)

    def test_file_removal_requires_complete_original(self) -> None:
        diff = (
            "diff --git a/src/example.py b/src/example.py\ndeleted file mode 100644\n"
            "--- a/src/example.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x = 1\n"
        )
        self.assertTrue(self.audit(diff).ok)
        self.assertEqual(self.file.read_bytes(), b"x = 1\n")
        self.file.write_bytes(b"x = 1\ny = 2\n")
        self.assertFalse(self.audit(diff).ok)
        self.assertFalse(self.audit(diff.replace("example.py", "missing.py")).ok)

    def test_git_blob_ids_and_line_endings(self) -> None:
        # Git blob IDs for "hello\n" and "world\n". Include bytes outside the hunk in the check.
        diff = _edit("src/a b.txt", "@@ -1 +1 @@\n-hello\n+world\n", "index ce01362..cc628cc 100644\n")
        path = self.root / "src/a b.txt"
        for content in (b"hello\r\n", b"world\n"):
            path.write_bytes(content)
            self.assertTrue(self.audit(diff.replace("\n", "\r\n")).ok)
        # With core.autocrlf=false Git can also store CRLF in both blobs.
        path.write_bytes(b"world\r\n")
        crlf = diff.replace("ce01362..cc628cc", "ef0493b..6f39e7d").replace("hello\n+world\n", "hello\r\n+world\r\n")
        self.assertTrue(self.audit(crlf).ok)
        self.assertFalse(self.audit(crlf.replace("ef0493b", "ce01362")).ok)
        path.write_bytes(b"world\nextra\n")
        self.assertFalse(self.audit(diff).ok)
        path.write_bytes(b"hello")
        no_nl = _edit("src/a b.txt", "@@ -1 +1 @@\n-hello\n\\ No newline at end of file\n+world\n")
        self.assertTrue(self.audit(no_nl).ok)
        self.assertFalse(self.audit(no_nl.replace("\\ No newline at end of file\n", "")).ok)

    def test_missing_baselines_bad_encoding_and_no_context_are_not_passes(self) -> None:
        self.assertFalse(self.audit(self.valid.replace("example.py", "unknown.py")).ok)
        self.assertFalse(self.audit(_edit("src/example.py", "@@ -1 +0,0 @@\n-wrong\n")).ok)
        for source in (b"x = 3\n", b"x = 1\n\xff", b"x = 1\n\x00"):
            self.file.write_bytes(source)
            self.assertFalse(self.audit(self.valid).ok)

    def test_malformed_or_unsupported_input_never_opens_a_target_file(self) -> None:
        diff = self.valid
        malformed = [
            "", "hello\n", "\n", "preamble\n" + diff, diff + "trailing text\n", diff.rstrip(),
            diff.split("@@")[0], diff + diff, diff.replace("-1 +1", "-1,3 +1"),
            diff.replace("-1 +1", "-1 +2"), diff.replace("@@", "@@@"),
            diff.replace("+x = 2", "+x = 1"), diff.replace("+x = 2", "?x = 2"),
            diff.replace("+++ b/src/example.py", "+++ b/src/other.py"),
            diff.replace("--- a/src/example.py", "--- a/src/other.py"),
            diff.replace("a/src/example.py b/", "a/src/other.py b/"),
            diff.replace("x = 2", "x = \x00"), diff + "@@ -1 +1 @@\n-x = 1\n+a\n",
        ]
        for metadata in (
            "GIT binary patch", "Binary files differ", "old mode 100644\nnew mode 100755",
            "new file mode 120000", "index 1234567..456789a 160000", "rename from other",
        ):
            malformed.append(diff.replace("--- a/", metadata + "\n--- a/"))
        with patch("warden.engine.patch_check.read_file") as read:
            for text in malformed:
                with self.subTest(text=text):
                    self.assertFalse(self.audit(text).ok)
            read.assert_not_called()

    def test_authorization_precedes_reads_and_rfc_does_not_disable_scanning(self) -> None:
        with patch("warden.engine.patch_check.read_file") as read:
            for path in (
                "/src/x.py", "../src/x.py", "C:/src/x.py", "src/../x.py", "src/x.py:extra",
                "src/.git/config", ".GITHUB/example", "src/FROZEN.py", "src//other.py", "src/x.py.",
            ):
                with self.subTest(path=path):
                    opts = dict(explicit_allow=[path], rfc_approved=True)
                    self.assertTrue(check_paths_policy([path], self.profile, **opts))
                    self.assertFalse(self.audit(self.valid + _create(path, "value = 1"), **opts).ok)
            self.assertFalse(self.audit(_create("other/file.py", "x = 1")).ok)
            self.assertFalse(self.audit(_create("src/core.js", "value = 1")).ok)
            read.assert_not_called()
        opts = dict(explicit_allow=["src/core.js"], rfc_approved=True)
        self.assertTrue(self.audit(_create("src/core.js", "value = 1"), **opts).ok)
        self.assertIn("js-innerHTML", str(self.audit(_create("src/core.js", "el.innerHTML = value"), **opts).violations))

    def test_single_directory_grants_do_not_include_descendants(self) -> None:
        profile = replace(self.profile, layer_a=("src/*.py", "tests/test_*.py", "docs/**", "lib/**/test_*.py"))
        allowed = ["src/x.py", "tests/test_a.py", "docs/a/b/c.md", "lib/a/b/test_1.py"]
        self.assertEqual(check_paths_policy(allowed, profile), [])
        for name in ("src/new/x.py", "tests/test_dir/untested.py", "lib/a/test_dir/b.py"):
            self.assertTrue(check_paths_policy([name], profile))

    def test_linked_entry_is_rejected_before_open_even_without_symlink_privileges(self) -> None:
        real_lstat = Path.lstat
        for entry in (self.root, self.file.parent, self.file):
            def lstat(path):
                if path == entry:
                    return SimpleNamespace(st_mode=stat.S_IFLNK)
                return real_lstat(path)

            with self.subTest(entry=entry), patch.object(Path, "lstat", lstat), patch("warden.engine.patch_check.read_file") as read:
                self.assertIn("unsafe_path", str(self.audit(self.valid).violations))
                read.assert_not_called()

    def test_test_changes_limits_and_repeated_touch_warning(self) -> None:
        test = _create("tests/test_x.py", "def test_it(): pass")
        result = self.audit(self.valid + test, recent_ai_pr_paths_14d=["src/x.py", "src/y.py"])
        self.assertTrue(result.ok, result.violations)
        self.assertEqual((result.source_files, result.source_net_lines, result.test_changed_lines), (1, 2, 1))
        self.assertEqual(result.touched_files, ["src/example.py", "tests/test_x.py"])
        self.assertEqual(len(result.warnings), 1)
        self.assertIn("test-skip", str(self.audit(test.replace("pass", "self.skipTest('later')")).violations))
        self.assertIn("test-write", str(self.audit(test.replace("pass", "p.write_text('x')")).violations))
        self.profile = replace(self.profile, max_source_files=1, max_source_net_lines=2, max_test_changed_lines=1)
        result = self.audit(self.valid + test + _create("src/new.txt", "++ data") + _create("tests/a.txt", "a"))
        self.assertEqual(len([v for v in result.violations if "cap-exceeded" in v]), 3)
