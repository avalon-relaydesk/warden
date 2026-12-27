"""Synthetic snapshots only. Linux cases require real kernel enforcement."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from warden.ops import linux_sandbox as sandbox
from warden.ops.isolation import Checks, RunnerError


_ADD = """import unittest
from src.add import add

class Sum(unittest.TestCase):
    def test_add(self):
        self.assertEqual(add(5, 3), 8)
"""


class _Tree(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory(prefix="warden-job-"))
        self.tree = Path(root).resolve() / "a"
        (self.tree / "tests").mkdir(parents=True)
        (self.tree / "src").mkdir()
        self.code = self.tree / "src" / "add.py"
        self.test = self.tree / "tests" / "test_add.py"
        self.code.write_bytes(b"def add(a, b): return a - b\n")
        self.test.write_bytes(_ADD.encode())


class BoundaryTests(_Tree):
    def test_unsupported_platform_and_cancel_never_launch(self):
        stop = threading.Event()
        stop.set()
        with patch.object(sandbox.sys, "platform", "win32"), patch.object(sandbox, "run_bounded") as run:
            with self.assertRaisesRegex(RunnerError, "cancelled"):
                sandbox.run_unittest(self.tree, 5, stop)
            with self.assertRaisesRegex(RunnerError, "sandbox_unavailable"):
                sandbox.run_unittest(self.tree, 5, None)
            run.assert_not_called()

    def test_snapshot_excludes_siblings_and_rejects_unexpected_files(self):
        (self.tree.parent / "sibling.py").write_bytes(b"not_part_of_the_job")
        (self.tree / "src" / "__init__.py").touch()
        self.assertEqual(set(json.loads(sandbox._snapshot(self.tree))),
                         {"tests/test_add.py", "src/add.py", "src/__init__.py"})
        (self.tree / "src" / "setup.sh").touch()
        with self.assertRaises(ValueError):
            sandbox._snapshot(self.tree)

    def test_reject_bad_roots_and_oversize(self):
        with self.assertRaises(ValueError):
            sandbox._snapshot(self.tree.parent)
        self.code.write_bytes(b"x" * 32769)
        with self.assertRaises(ValueError):
            sandbox._snapshot(self.tree)

    def test_strict_evidence(self):
        token = "f" * 64
        raw = json.dumps([4, 1, token]).encode()
        self.assertEqual(sandbox._evidence(raw), Checks("python-unittest", 4, 1, token))
        for value in ([True, 1, token], [2, False, token], [1, 2, token], [0, 0, token],
                      [1, 0, "bad"], [10001, 0, token], {}, []):
            with self.assertRaisesRegex(RunnerError, "invalid_test_evidence"):
                sandbox._evidence(json.dumps(value).encode())
        with self.assertRaisesRegex(RunnerError, "invalid_test_evidence"):
            sandbox._evidence(raw + raw)


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
                     "requires a non-root x86-64 Linux runner")
class LinuxKernelTests(_Tree):
    def run_snapshot(self, timeout=5):
        return sandbox.run_unittest(self.tree, timeout, None)

    def test_reject_linked_files_and_insecure_parent(self):
        other = self.tree.parent / "other.py"
        os.link(self.code, other)
        with self.assertRaisesRegex(RunnerError, "sandbox_snapshot_invalid"):
            self.run_snapshot()
        other.unlink()
        (self.tree / "linked.py").symlink_to(self.code)
        with self.assertRaisesRegex(RunnerError, "sandbox_snapshot_invalid"):
            self.run_snapshot()
        (self.tree / "linked.py").unlink()
        self.tree.parent.chmod(0o750)
        with self.assertRaisesRegex(RunnerError, "sandbox_snapshot_invalid"):
            self.run_snapshot()

    def test_real_red_green_with_stable_test_identity(self):
        before = self.run_snapshot()
        digest = hashlib.sha256(json.dumps(["tests.test_add.Sum.test_add"]).encode()).hexdigest()
        self.assertEqual(before, Checks("python-unittest", 1, 1, digest))
        self.code.write_bytes(b"def add(a, b): return a + b\n")
        self.assertEqual(self.run_snapshot(), Checks("python-unittest", 1, 0, digest))
        self.assertFalse(list(self.tree.rglob("__pycache__")))

    def test_recursive_packages_and_real_kernel_denials(self):
        sentinel = self.tree.parent / "sentinel"
        sentinel.write_bytes(b"unchanged")
        nested = self.tree / "tests" / "unit"
        nested.mkdir()
        for package in (nested, nested.parent, self.tree / "src"):
            (package / "__init__.py").touch()
        self.code.write_bytes(b"def add(a, b): return a + b\n")
        (nested / "test_guards.py").write_text(f"""import os, socket, sys, unittest
from src.add import add

class Guards(unittest.TestCase):
    def test_denials(self):
        self.assertEqual(add(1, 1), 2)
        self.assertFalse(sys.path)
        self.assertNotIn('WARDEN_PARENT_MARKER', os.environ)
        path = {str(sentinel)!r}
        for function, args in (
            (os.stat, (path,)), (os.readlink, (path,)), (os.unlink, (path,)),
            (os.open, (path, os.O_RDONLY)), (os.open, (path, os.O_WRONLY)),
            (os.execve, ('/missing-warden-fixture', ['fixture'], {{}})),
            (os.write, (2, b'forbidden')), (os.read, (0, 1)),
            (socket.socket, (socket.AF_INET,)), (socket.socket, (socket.AF_UNIX,)),
        ):
            with self.assertRaises(PermissionError):
                function(*args)
""", encoding="utf-8")
        with patch.dict(os.environ, {"WARDEN_PARENT_MARKER": "synthetic"}):
            result = self.run_snapshot()
        self.assertEqual((result.cases, result.failures), (2, 0))
        self.assertEqual(sentinel.read_bytes(), b"unchanged")

    def test_empty_skipped_error_and_unavailable_dependency(self):
        for body in ("pass", "import missing_dependency",
                     _ADD.replace("self.assertEqual(add(5, 3), 8)", "raise ValueError"),
                     _ADD.replace("self.assertEqual(add(5, 3), 8)", "self.skipTest('skip')")):
            self.test.write_bytes(body.encode())
            with self.assertRaisesRegex(RunnerError, "unittest_suite_invalid"):
                self.run_snapshot()

    def test_deadline_and_untrusted_stdout(self):
        self.test.write_bytes(b"while True: pass\n")
        with self.assertRaisesRegex(RunnerError, "process_timeout"):
            self.run_snapshot(timeout=1)
        self.test.write_bytes(b"import os\nos.write(1, b'junk')\n" + _ADD.encode())
        with self.assertRaisesRegex(RunnerError, "invalid_test_evidence"):
            self.run_snapshot()


if __name__ == "__main__":
    unittest.main()
