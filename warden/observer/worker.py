"""Bound one local observation to a cancellable process without a database connection."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
import time
from typing import Any

from warden.config import TargetRepoConfig, WardenConfig, load_warden_config
from warden.identity import audit_key
from warden.observer.local_probe import run_local_target_audit


class ConfigChanged(RuntimeError):
    def __init__(self) -> None:
        super().__init__("配置已修改或不可读，请重启 Warden 后继续。")


class ScanCancelled(RuntimeError):
    pass


def _observe(config: WardenConfig, target: TargetRepoConfig) -> dict[str, Any]:
    return run_local_target_audit(
        target, warden_root=config.root_dir, warning_days=config.cron_inactivity_warning_days,
        critical_days=config.cron_inactivity_critical_days,
    )


def _worker(path: str, digest: str, target_id: str, fingerprint: str) -> int:
    config = load_warden_config(path)
    if not digest or config.config_digest != digest:
        return 3
    target = config.get_target(target_id)
    if audit_key(target, config) != fingerprint:
        return 3
    result = _observe(config, target)
    print(json.dumps(result, allow_nan=False, separators=(",", ":")))
    return 0


def run_probe(config: WardenConfig, target: TargetRepoConfig, stop: Event | None = None) -> dict[str, Any]:
    # Explicitly constructed in-memory configs are a library/test facility. CLI and HTTP
    # always load a file and use a fresh isolated worker with a wall-clock deadline.
    if not config.config_digest:
        return _observe(config, target)
    trusted = str(Path(__file__).resolve().parents[2])
    program = (
        "import sys; sys.path.insert(0,sys.argv[1]); "
        "from warden.observer.worker import _worker; sys.exit(_worker(*sys.argv[2:]))"
    )
    args = [
        sys.executable, "-I", "-B", "-X", "utf8", "-c", program, trusted, str(config.config_path),
        config.config_digest, target.id, audit_key(target, config),
    ]
    env = {key: os.environ[key] for key in (
        "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "PUBLICATION_DENY_HASHES",
    ) if key in os.environ}
    deadline = time.monotonic() + config.maintenance.timeout_seconds
    with subprocess.Popen(
        args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=trusted,
    ) as proc:
        try:
            while True:
                if stop and stop.is_set():
                    raise ScanCancelled()
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError()
                try:
                    output, _ = proc.communicate(timeout=min(left, 0.5))
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if proc.returncode == 3:
        raise ConfigChanged()
    if proc.returncode:
        raise RuntimeError("Observation worker failed")
    return json.loads(output)
