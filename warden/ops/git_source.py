"""Disposable, bare, detached GitHub source. The caller owns the private temp parent."""
from __future__ import annotations

import base64
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from warden.config import TargetRepoConfig, guard_output
from warden.ops.github import GitHubError, _verified_token, validate_github
from warden.repo_io import checked_root


def _git(repository: Path, *args: str, token: str = "") -> bytes:
    git = shutil.which("git")
    if not git or not Path(git).is_absolute() or (os.name == "nt" and not git.lower().endswith(".exe")):
        raise GitHubError("git_unavailable")
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC") if k in os.environ}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
        "GIT_CEILING_DIRECTORIES": str(repository.parent), "GIT_ALLOW_PROTOCOL": "https" if token else "",
        "LC_ALL": "C",
    })
    if token:
        # Limit authentication to this fetch and GitHub HTTPS. Credentials are
        # absent from process arguments, Git config, FETCH_HEAD and the runner.
        basic = base64.b64encode(("x-access-token:" + token).encode("ascii")).decode("ascii")
        env.update({
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
            "GIT_CONFIG_VALUE_0": "Authorization: Basic " + basic,
        })
    command = [
        git, "--no-pager", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
        "-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "fetch.fsckObjects=true",
        "-c", "submodule.recurse=false", "-c", "credential.helper=", "-c", "http.followRedirects=false",
        "-c", "http.sslVerify=true", "-c", "http.lowSpeedLimit=1024", "-c", "http.lowSpeedTime=30",
    ]
    if os.name == "nt":
        command.extend(["-c", "http.sslBackend=schannel"])
    proc = subprocess.run(
        [*command, *args], env=env, cwd=repository, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if args[0] == "rev-parse" else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=120 if token else 15,
    )
    if proc.returncode:
        raise GitHubError("git_fetch_failed" if token else "git_source_failed")
    return proc.stdout or b""


def prepare_source(target: TargetRepoConfig, settings: dict, head_sha: str, root: Path, *,
                   expected_visibility: str | None = None, expected_repo_id: int | None = None) -> Path:
    """Create a never-reused bare source below an empty per-job TemporaryDirectory.

    The owner must keep this tree private, outside all live repositories, and
    dispose of it with the job, including on errors. Never clean an occupied path.
    """
    try:
        settings = validate_github(settings, target)
        if not settings["sync_source"]:
            raise GitHubError("source_disabled")
        parent = guard_output(root, [target.local_path] if target.local_path else [])
        if not parent.is_dir() or any(parent.iterdir()):
            raise GitHubError("source_parent_not_empty")
        token = _verified_token(target, settings, head_sha, expected_visibility=expected_visibility,
                                expected_repo_id=expected_repo_id)
        source = checked_root(Path(tempfile.mkdtemp(prefix="source-", suffix=".git", dir=parent)))
        _git(source, "init", "--quiet", "--bare", "--template=", "--initial-branch=unborn", ".")
        _git(source, "fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules",
             "--no-write-fetch-head", "--no-auto-maintenance", f"https://github.com/{target.repo_slug}.git",
             f"refs/heads/{target.default_branch}:refs/heads/source", token=token)
        del token
        # A push between REST verification and fetch must invalidate this job.
        actual = _git(source, "rev-parse", "--verify", "refs/heads/source^{commit}").strip()
        if actual != head_sha.encode("ascii"):
            raise GitHubError("head_changed")
        _git(source, "update-ref", "--no-deref", "HEAD", head_sha)
        if _git(source, "rev-parse", "--verify", "HEAD").strip() != actual:
            raise GitHubError("head_changed")
        return source
    except GitHubError:
        raise
    except subprocess.TimeoutExpired:
        raise GitHubError("git_timeout") from None
    except (OSError, TypeError, ValueError):
        raise GitHubError("unsafe_git_source") from None
