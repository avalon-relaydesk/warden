"""Create reviewable private registrations without reading remotes or changing any repository."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

from warden.config import guard_output, load_warden_config, parse_yaml_subset, validate_target_id, validate_slug
from warden.repo_io import checked_root, git_bytes


def make_draft(
    path: Path, *, target_id: str | None = None, name: str | None = None, repo_slug: str = "",
    merge_with: Path | None = None, output: Path | None = None, ops_observe: bool = False,
    branch: str | None = None, state_parent: Path | None = None,
) -> dict[str, Any]:
    root = checked_root(path)
    if Path(git_bytes(root, "rev-parse", "--show-toplevel").decode("utf-8").rstrip("\r\n")) != root:
        raise ValueError("Select the top level of a Git working tree")
    if branch is not None and not ops_observe:
        raise ValueError("--branch requires --ops-observe")
    if ops_observe:
        branch = "main" if branch is None else branch
        head = git_bytes(root, "rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD").decode("utf-8").splitlines()
        if (not isinstance(branch, str) or not branch or branch == "HEAD" or len(branch) > 200
                or len(head) != 3 or Path(head[0]) != root or head[2] != branch):
            raise ValueError("请先核对受信分支，必要时用 --branch 指定与当前工作树一致的默认分支")
    guessed = re.sub(r"[^a-z0-9_-]+", "-", root.name.lower()).strip("-_")
    tid = validate_target_id(guessed if target_id is None else target_id)
    slug = validate_slug(repo_slug, tid)
    names = set(git_bytes(root, "ls-files", "-z").decode("utf-8").split("\0"))
    workflow = any(n.startswith(".github/workflows/") and n.endswith((".yml", ".yaml")) for n in names)
    required = [p for p in ("LICENSE", "NOTICE", "SECURITY.md", "CONTRIBUTING.md", ".github/CODEOWNERS") if p in names]
    constitutional = [".github/**", "LICENSE*", "NOTICE", "SECURITY.md", "CONTRIBUTING.md"]
    for pattern in ("Dockerfile", "pyproject.toml", "package.json", "package-lock.json", "Cargo.toml",
                    "Cargo.lock", "go.mod", "go.sum", "requirements.txt"):
        if pattern in names:
            constitutional.append(pattern)
    core = [d + "/**" for d in ("src", "app", "lib", "server", "desktop", "backend", "scripts")
            if any(n.startswith(d + "/") for n in names)]
    item = {
        "id": tid, "name": name or root.name, "local_path": str(root), "repo_slug": slug,
        "enabled": True, "ai_ops_mode": "PAUSED", "pr_intake_freeze": True,
        "governance": {"workflows": "required" if workflow else "auto", "required_files": required},
        "policy": {"layer_c_constitutional": constitutional, "layer_c_core": core, "layer_a": []},
    }
    roots = [root]
    if state_parent is not None and (merge_with or output):
        raise ValueError("An isolated state parent cannot be combined with an output or merge")
    destination = output.parent.absolute() if output else (state_parent or Path.cwd())
    # A standalone candidate must not write into *other* registered targets either.
    if output and (Path.cwd() / "warden.config.yaml").is_file():
        current = load_warden_config()
        roots.extend(t.local_path for t in current.targets.values() if t.local_path)
    if merge_with is None:
        # Independent state is intentional: trying a project cannot alter another registry's history.
        root_tag = hashlib.sha256(os.fsencode(os.path.normcase(root))).hexdigest()[:16]
        draft = {
            "schema_version": 1, "control_plane": {"state_dir": f".warden-state/drafts/{tid}-{root_tag}"},
            "targets": [item],
        }
        guard_output(destination / draft["control_plane"]["state_dir"], roots)
    else:
        base = load_warden_config(merge_with)
        if destination.resolve() != base.root_dir:
            raise ValueError("Save the merged candidate next to the original so existing relative paths stay valid")
        roots += [t.local_path for t in base.targets.values() if t.local_path]
        if tid in base.targets or any(t.local_path == root for t in base.targets.values()):
            raise ValueError("Target ID or local path is already registered")
        guard_output(base.state_dir, roots)
        draft = parse_yaml_subset(base.config_path.read_text(encoding="utf-8-sig"))
        if not base.unchanged():
            raise ValueError("Registry changed during preview, retry")
        draft["targets"].append(item)
    if ops_observe:
        item["default_branch"] = branch
        cp = draft.setdefault("control_plane", {})
        if "operations" in cp and not cp["operations"].get("enabled", False):
            # An explicitly disabled section may contain dormant notifications or model triggers.
            raise ValueError("现有运维配置未启用，不能通过接入项目一并激活。请先建立独立草稿")
        operations = cp.setdefault("operations", {"enabled": True, "projects": {}})
        operations["projects"][tid] = {"mode": "observe", "daily": True, "triggers": []}
    if output is not None:
        write_new(guard_output(output, roots), (json.dumps(draft, ensure_ascii=False, indent=2) + "\n").encode())
    return draft


def write_new(path: Path, data: bytes) -> None:
    """Create only. Avoid overwriting existing configuration, symlinks, or key material."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
        f.write(data)
