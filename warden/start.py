"""First local observation and an output-only summary for independent hosts."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from .config import guard_output, load_warden_config
from .control_plane import WardenControlPlane
from .onboarding import make_draft, write_new
from .repo_io import checked_root, git_bytes


def sample(folder: Path) -> Path:
    repo = folder / "example-notes"
    repo.mkdir()
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="")

    def git(*args):
        try:
            subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull,
                            "-c", "user.name=Warden Demo", "-c", "user.email=demo@example.invalid",
                            *args], env=env, check=True, capture_output=True, timeout=20)
        except subprocess.SubprocessError as exc:
            raise ValueError("无法创建演示仓库，请检查本机 Git。") from exc

    git("init", "--quiet", "--template=", "--initial-branch=main")
    (repo / "README.md").write_text("# Example notes\n[Read the guide](guide.md)\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-qm", "One unresolved documentation link")
    return repo


def register(path: Path, home: Path):
    root = checked_root(path)
    head = git_bytes(root, "rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD").decode().splitlines()
    branch = head[2] if len(head) == 3 else ""
    if not branch or branch == "HEAD":
        raise ValueError("请选择已有提交的本地分支。")
    key = hashlib.sha256(os.fsencode(os.path.normcase(root.resolve())) + b"\0" + branch.encode()).hexdigest()[:24]
    registry = guard_output(home / key / "observe.json", [root])
    draft = make_draft(root, target_id="local-" + key[:10], branch=branch, ops_observe=True,
                       state_parent=registry.parent)
    data = (json.dumps(draft, ensure_ascii=False, indent=2) + "\n").encode()
    if not registry.exists():
        registry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_new(registry, data)
    # Do not enable a hand-edited model, webhook, worker or any other integration.
    config = load_warden_config(registry)
    if config.config_digest != hashlib.sha256(data).hexdigest() or not config.unchanged():
        raise ValueError("观察配置与当前仓库不一致。请检查配置，或用 init 创建新的独立登记。")
    return config


def brief(ops, tid):
    """Do not return names, paths, job titles, credentials, code or arbitrary service strings."""
    ops.target(tid)
    data = ops.queue.dashboard(tid, limit=1)
    states = {"healthy", "ok", "attention", "partial", "blocked", "error", "unconfigured",
              "unknown", "rate_limited", "incident", "suspect", "disabled", "stale", "unavailable", "unscanned"}
    return {"schema": "warden.brief.v1", "target": tid, "as_of": data["as_of"],
            "paused": tid in data["paused"],
            "counts": {k: data["counts"].get(k, 0) for k in
                       ("needs_review", "pending_approval", "ready", "running", "failed", "queued")},
            "sources": [{"kind": s["name"] if s["name"] in ("daily", "gate", "github") else "service",
                         "status": s["status"] if s["status"] in states else "unknown",
                         "observed_at": s["updated_at"], "due_at": s["due_at"]}
                        for s in data["sources"]]}


@contextmanager
def first_run(path):
    with tempfile.TemporaryDirectory(prefix="warden-demo-") if path is None else nullcontext() as base:
        if path is None:
            path, home = sample(Path(base)), Path(base) / "state"
        else:
            home = Path.home() / ".warden" / "projects"
        config = register(path, home)
        cp = WardenControlPlane(config)
        tid, = cp.ops.keys
        observations = cp.ops.pump.tick(tid, force=True)
        if any(o["status"] in ("error", "unknown", "unconfigured") for o in observations):
            raise ValueError("本次观察未完成，请核对本地分支和 Git 环境。")
        yield config, brief(cp.ops, tid)
