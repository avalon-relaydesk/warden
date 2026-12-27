"""Create a new, self-contained Git fixture and a loopback health monitor. Never runs a model."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def create(root: Path, *, port: int, python_profile: bool, enable_ai: bool, linux_service: bool):
    root = root.absolute()
    if os.path.lexists(root) or not 1024 <= port <= 65535:
        raise ValueError("Use a new directory and an unprivileged port")
    if linux_service and sys.platform != "linux":
        raise ValueError("--linux-service requires Linux")
    root.mkdir(mode=0o700, parents=True)
    repo = root / "sample"
    repo.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="")

    def git(*args):
        subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull,
                        "-c", "core.autocrlf=false", "-c", "user.name=Warden Lab",
                        "-c", "user.email=lab@example.org", *args], env=env, check=True,
                       stdin=subprocess.DEVNULL, timeout=10)

    git("init", "--quiet", "--template=", "--initial-branch=main")
    engine = {"model": "gpt-6.3-astra", "effort": "high", "writer": "codex", "reviewer": "codex",
              "visibility": "private"}
    if python_profile:
        files = {
            "src/add.py": "def add(a, b):\n    return a - b\n",
            "tests/test_add.py": (
                "import unittest\nfrom src.add import add\n\n\nclass TestAddition(unittest.TestCase):\n"
                "    def test_positive(self):\n        self.assertEqual(add(5, 3), 8)\n\n"
                "    def test_negative(self):\n        self.assertEqual(add(-7, 2), -5)\n"
            ),
        }
        engine.update(patch_paths=["src/add.py"], context_paths=["tests/test_add.py"],
                      test_paths=["tests/test_add.py"], test_argv=["python3", "-I", "-m", "unittest", "discover", "-s", "tests"])
        name, brief = "加法模块 · 验收样例", "合成测试仓库。add 应返回两数之和，保留调用方式，禁止修改测试。"
    else:
        files = {"locales/en.json": '{"hello":"Hello {name}","bye":"Goodbye"}\n',
                 "locales/zh.json": '{"hello":"你好 {name}"}\n'}
        engine.update(patch_paths=["locales/zh.json"], context_paths=["locales/en.json"],
                      test_argv=["warden-json-parity", "locales/en.json"])
        name, brief = "翻译检查 · 验收样例", "合成测试仓库。仅补齐简体中文译文，保持占位符和已有文案。"
    for path, content in files.items():
        (repo / path).parent.mkdir(exist_ok=True)
        (repo / path).write_bytes(content.encode("utf-8"))
    git("add", "--all")
    git("commit", "-qm", "Synthetic red baseline")
    state = Path.home() / ".local/state/warden" if linux_service else root / "state"
    projects = {
        "lab-sample": {"mode": "patch" if enable_ai else "observe", "daily": True,
                       "triggers": ["daily"] if enable_ai else [], "brief": brief, "engineering": engine},
        "warden-monitor": {"mode": "observe", "daily": False,
                           "brief": "监测当前 Warden 的回环 API。未授予生产操作和模型权限。",
                           "services": [{"id": "warden-api", "name": "Warden 本机 API",
                                         "health_url": f"http://127.0.0.1:{port}/api/health"}]},
    }
    registry = {
        "schema_version": 1,
        "control_plane": {"name": "Warden", "state_dir": str(state), "bind_host": "127.0.0.1",
                          "bind_port": port, "operations": {"enabled": True, "projects": projects}},
        "targets": [
            {"id": "lab-sample", "name": name, "local_path": str(repo), "default_branch": "main",
             "description": "该仓库仅用于验收，所有代码和测试均为合成样例。",
             "governance": {"workflows": "auto"}, "policy": {"layer_a": engine["patch_paths"]}},
            {"id": "warden-monitor", "name": "Warden · 服务自检", "description": "仅检查回环接口。"},
        ],
    }
    config = root / "warden-lab.json"
    with os.fdopen(os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write((json.dumps(registry, ensure_ascii=False, indent=2) + "\n").encode())
    return config


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--port", type=int, default=57831)
    parser.add_argument("--python-profile", action="store_true", help="Requires the Linux test sandbox")
    parser.add_argument("--linux-service", action="store_true", help="Use private state for the user-level installer")
    parser.add_argument("--enable-ai", action="store_true", help="Explicitly authorize Codex for synthetic daily findings")
    args = parser.parse_args()
    try:
        print(create(args.out, port=args.port, python_profile=args.python_profile,
                     enable_ai=args.enable_ai, linux_service=args.linux_service))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"Lab setup failed: {exc}\n")
