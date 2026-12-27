"""An opt-in registry, separate from both the passive watcher and the simulation ledger."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from warden.config import TargetRepoConfig, WardenConfig, _boolean, _check_keys, _mapping
from warden.engine.patch_check import valid_relative_path
from warden.engine.policy import classify_path
from warden.engine.sanitize import sanitize_markdown, strip_unicode_stego
from warden.engine.secrets import redact_secrets
from warden.identity import audit_key

SHA = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
JOB_ID = re.compile(r"[a-f0-9]{32}")
MODES = ("observe", "diagnose", "patch")
AUTO = {"gate", "ci_failed", "incident", "daily", "issue", "pr", "release"}
# Untrusted text cannot increase tool authority. Proposals may target only a
# registered low-risk file, even if a much wider layer_a is configured.
SENSITIVE = re.compile(
    r"(^|[/._-])(?:auth(?:entication|orization)?|passwords?|payment[s]?|billing|secret[s]?|"
    r"tokens?|priv(?:acy|ate)|key[s]?|cert[s]?|crypto|credentials?|permissions?|access|policy|"
    r"schema|migrations?|database|db|sql|deploy(?:ment)?|infra|terraform|systemd|secur(?:e|ity)|"
    r"login|oauth|vault|env|workflows?|settings|config(?:uration)?|docker(?:file)?|"
    r"license|notice|copyright|codeowners|sponsors?|production|prod)(?:[/._-]|$)", re.IGNORECASE,
)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(ts: float | int | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None


def dump(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)


def digest(*data: Any) -> str:
    return hashlib.sha256(dump(data).encode()).hexdigest()


def clean(text: str, limit: int = 1600) -> str:
    if not isinstance(text, str):
        raise ValueError("需要纯文本")
    text = strip_unicode_stego(text[:max(8192, limit * 2)])
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text)
    text = re.sub(r"(?i)\b(password|passwd|secret|token|cookie|authorization|bearer|api[-_ ]?key)"
                  r"\s*[:=]\s*[^,\s;]+", r"\1=[REDACTED]", redact_secrets(text))
    return sanitize_markdown(text).strip()[:limit]


def checked_text(text: Any, label: str, limit: int, *, required: bool = False) -> str:
    if not isinstance(text, str) or len(text) > limit or (required and not text.strip()):
        raise ValueError(f"{label} 应为不超过 {limit} 个字符的文本")
    sanitized = clean(text, limit)
    if required and not sanitized:
        raise ValueError(f"{label} 不能为空")
    return sanitized


def allowed_file(target: TargetRepoConfig, filename: str, *, dependency=False) -> bool:
    if not isinstance(filename, str):
        return False
    name = filename.rsplit("/", 1)[-1].lower()
    manifest = name == "package.json" or bool(re.fullmatch(r"requirements[\w.-]*\.txt", name))
    if manifest and (not dependency or "/" not in filename):
        return False
    return (isinstance(filename, str) and valid_relative_path(filename)
            and classify_path(filename, target.policy) == "layer_a"
            and not any(s.startswith(".") for s in filename.split("/"))
            and not SENSITIVE.search(filename)
            and not filename.lower().endswith((".sh", ".bat", ".ps1", ".cmd", ".pem", ".key", ".crt",
                                               ".exe", ".pfx", ".lock", ".yml", ".yaml", ".toml", ".ini"))
            and name not in {"package-lock.json", "agents.md", "claude.md", "gemini.md"})


def validate_operations(raw: dict, targets: dict[str, TargetRepoConfig]) -> dict:
    _check_keys(raw, "operations", {"enabled", "projects", "avalon"})
    enabled = _boolean(raw.get("enabled", False), "operations.enabled")
    registered = _mapping(raw, "projects")
    if enabled and not registered:
        raise ValueError("启用 operations 时必须明确列出托管项目")
    avalon: dict = {}
    if "avalon" in raw:
        from .notify import validate_avalon
        avalon = validate_avalon(_mapping(raw, "avalon"))
    services_seen = set()
    assigned = {}
    projects = {}
    for tid, project in registered.items():
        if tid not in targets or not isinstance(project, dict):
            raise ValueError("operations.projects 只能包含注册表中已经声明的项目")
        target = targets[tid]
        _check_keys(project, f"operations.{tid}", {
            "mode", "brief", "daily", "triggers", "github", "services", "engineering", "dependencies",
        })
        mode = project.get("mode", "observe")
        if mode not in MODES:
            raise ValueError("mode 必须为 observe、diagnose 或 patch")
        if mode != "observe" and (target.ai_ops_mode == "PAUSED" or (
                mode == "patch" and target.ai_ops_mode != "ACTIVE")):
            raise ValueError(f"{tid} 的 ai_ops_mode 不允许此执行权限")
        triggers = project.get("triggers", [])
        if (not isinstance(triggers, list) or any(not isinstance(t, str) or t not in AUTO for t in triggers)
                or len(set(triggers)) != len(triggers)):
            raise ValueError(f"triggers 仅支持 {sorted(AUTO)}，不能重复")
        p = {
            "mode": mode, "brief": checked_text(project.get("brief", ""), "brief", 2000),
            "daily": _boolean(project.get("daily", True), "daily"), "triggers": triggers,
            "services": [], "dependencies": [],
        }
        if "github" in project:
            from .github import validate_github
            p["github"] = validate_github(_mapping(project, "github"), target)
        if "dependencies" in project:
            from .daily import validate_dependencies
            p["dependencies"] = validate_dependencies(project["dependencies"])
        if mode != "observe" or "engineering" in project:
            from .engineering import validate_engineering
            if "engineering" not in project:
                raise ValueError(f"{tid} 必须明确声明 engineering")
            engine = validate_engineering(_mapping(project, "engineering"), target)
            if mode != "observe" and target.enabled:
                providers = {engine["writer"], engine["reviewer"]}
                for field, vendor in (("api_key_env", "codex"), ("claude_api_key_env", "claude")):
                    variable = engine.get(field)
                    if not variable:
                        continue
                    if vendor not in providers:
                        raise ValueError("请移除未启用执行器的密钥变量名")
                    if variable in assigned:
                        raise ValueError("请为每个项目和模型提供方配置独立的凭据变量名")
                    assigned[variable] = (tid, vendor)
            if mode == "patch":
                if not engine.get("patch_paths") or not engine.get("test_argv"):
                    raise ValueError("自动生成补丁需列出文件和验证命令")
                deps = {d["file"] for d in p["dependencies"]}
                if not all(allowed_file(target, path, dependency=path in deps) for path in engine["patch_paths"]):
                    raise ValueError("补丁范围必须在项目低风险白名单内，且不能涉及敏感目录")
            if engine.get("visibility") == "private" and target.repo_slug and "github" not in p:
                raise ValueError("带 GitHub 标识的私有项目必须通过只读同步核对可见性")
            p["engineering"] = engine
        if not isinstance(project.get("services", []), list):
            raise ValueError("services 应为数组")
        for item in project.get("services", []):
            if not isinstance(item, dict):
                raise ValueError("无效的服务配置")
            from .services import validate_service
            service = validate_service(item)
            if service["id"] in services_seen:
                raise ValueError("服务 ID 必须在所有项目中唯一")
            services_seen.add(service["id"])
            p["services"].append(service)
        projects[tid] = p
    return {"enabled": enabled, "projects": projects, "avalon": avalon}


def role_keys(projects, role, *, avalon=False):
    """Names only. The engineering service never gets the operator key or notification token."""
    if role not in ("web", "worker"):
        raise ValueError("未知节点角色")
    keys = {"WARDEN_AVALON_TOKEN"} if role == "web" and avalon else set()
    for project in projects:
        github = project.get("github", {})
        for field in ("token_env", "private_key_env"):
            if re.fullmatch(r"WARDEN_GITHUB_[A-Z0-9_]{1,64}", name := github.get(field, "")):
                keys.add(name)
        if role == "worker" and project["mode"] != "observe":
            engine = project["engineering"]
            for field in ("api_key_env", "claude_api_key_env"):
                if re.fullmatch(r"WARDEN_[A-Z0-9_]{1,70}_KEY", name := engine.get(field, "")):
                    keys.add(name)
    return keys


def instance(target):
    if target.local_path is None:
        return "remote"
    from warden.observer.local_probe import _instance_id
    from warden.repo_io import checked_root
    try:
        return _instance_id(checked_root(target.local_path))
    except (OSError, ValueError):
        return "missing"


def bindings(config: WardenConfig, instances=None) -> dict[str, str]:
    """The panel only shows work for the active project and ruleset, never a prior tenant."""
    if not config.operations.get("enabled"):
        return {}
    return {
        tid: digest("ops-v1", audit_key(config.targets[tid], config), config.targets[tid].ai_ops_mode, project,
                    instances[tid] if instances is not None else instance(config.targets[tid]))
        for tid, project in config.operations["projects"].items() if config.targets[tid].enabled
    }
