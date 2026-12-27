"""Multi-repo pre-publication privacy, credential DLP, de-obfuscation & brand binary scanner."""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
from typing import Any, Callable
import urllib.parse
import zlib

from warden.config import BrandWhitelistRule, ProjectIconRule, SecurityProfile
from warden.engine.secrets import SECRET_PATTERNS
from warden.repo_io import checked_path, checked_root, git_bytes, git_ignored, read_file


MAX_BYTES = 4 * 1024 * 1024
# Keep an absolute ceiling even for callers constructing profiles in memory.
MAX_BRAND_BYTES = 100_000_000
ALLOWED_WEBP_CHUNKS = frozenset({b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF"})
BRAND_MANIFEST_SECTIONS = ("typography_assets", "character_assets", "scene_assets", "mascot_assets", "mascot", "project_icons")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

SENSITIVE_PARTS = {
    ".relay", ".agent-mailboxes", ".release-private", ".warden-state", ".aws", ".codex", ".agents",
    "tokens", "private", "node_modules", ".venv", ".mcp-venv", ".saber-venv",
}
SENSITIVE_FILES = {
    "identities.json", "endpoint.json", "credentials.json", "secrets.json", "feishu.json",
    "e2ee-sessions.json", "pair-pending.json", "edge-config.json", "edge-runtime.json",
    "peer-last-good.json", "hub-link.json", "gateway.json", "gateway.env",
    "gateway-prefs.json", "gateway-revocations.json", "keys.json",
    "device.json", "desktop-prefs.json", "node_federation.key", "relay_signing.key",
}
SENSITIVE_SUFFIX = re.compile(
    r"\.(?:sqlite\w*|db)(?:[-.].*)?$|\.(?:key|pem|p12|pfx|token|zip|bundle|log|jsonl|ndjson)$",
    re.I,
)

_CREDENTIAL_PATTERN_KEYS = (
    "github_token", "aws_access_key", "google_api_key", "tailscale_key", "stripe_key",
    "paddle_key", "creem_key", "openrouter_key", "groq_key", "perplexity_key",
    "anthropic_key", "openai_key", "slack_token", "huggingface_token", "jwt",
)
CREDENTIAL_PATTERNS = {k: SECRET_PATTERNS[k] for k in _CREDENTIAL_PATTERN_KEYS}
COMBINED_CREDENTIAL_RE = re.compile("|".join(f"(?:{pat.pattern})" for pat in CREDENTIAL_PATTERNS.values()))

RULES = {
    "私钥标记": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    ),
    "服务凭据格式": COMBINED_CREDENTIAL_RE,
    "配对钥匙凭据": re.compile(r"avalon-pair://v\d+/[A-Za-z0-9_-]{40,}"),
    "原生或任务标识": re.compile(
        r"(?<![a-fA-F0-9])[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}(?![a-fA-F0-9])"
        r"|\b(?:page_|file-inline-libfile_|libfile_)[a-fA-F0-9_-]{16,}"
    ),
}

_QUOTED_USER_HOME_RE = re.compile(
    r"""(?:"|')(?:[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}|/Users/|/home/)([^"'/\\\r\n]{2,})"""
)
_UNQUOTED_USER_HOME_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2}|/Users/|/home/)"
    r"([A-Za-z0-9._-]+(?:[ \t]+[A-Za-z0-9._-]+)*(?=[/\\])|[A-Za-z0-9._-]{2,})"
)
SYNTHETIC_USERNAMES = frozenset({
    "alice", "alice smith", "bob", "user", "test", "someone", "private", "secretuser",
    "demo", "example", "sample", "operator", "username", "yourname", "placeholder",
})

_NON_USERS_DRIVE_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_(?])([A-Za-z]):(?:\\{1,2}|/(?!/))([A-Za-z0-9._ -]{2,})(?:[/\\]|$)"""
)
SYNTHETIC_DRIVE_ROOTS = frozenset({
    "users", "windows", "program files", "program files (x86)", "program", "programdata",
    "avalon", "relaydesk", "warden", "exampleworkspace", "example", "demo", "sample", "test",
    "temp", "tmp", "work", "private", "elsewhere", "workspace", "project", "projects", "srv",
})

PRIVATE_HOST_IP_RE = re.compile(
    r"(?<![0-9.])("
    r"192\.168\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
    r")(?:/(\d{1,2}))?(?![0-9.])"
)
WELL_KNOWN_SYNTHETIC_IPS = frozenset({
    "100.64.0.0", "100.100.100.100", "10.255.255.255",
    "192.168.122.1", "192.168.137.1", "192.168.56.1",
})

PRIVATE_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:f[cd][0-9a-fA-F]{2}|fe[89ab][0-9a-fA-F]):[0-9a-fA-F:]*)(?:/(\d{1,3}))?(%[A-Za-z0-9._-]+)?(?![0-9A-Fa-f:])",
    re.IGNORECASE,
)
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")
_LINK_LOCAL_V6_NET = ipaddress.IPv6Network("fe80::/10")
_TAILSCALE_V6_NET = ipaddress.IPv6Network("fd7a:115c:a1e0::/48")
_DOC_V6_NET = ipaddress.IPv6Network("2001:db8::/32")
_SYNTHETIC_TEST_IPV6 = frozenset({
    ipaddress.IPv6Address(0xFD00_0000_0000_0000_0000_0000_0000_0001),
    ipaddress.IPv6Address(0xFC00_0000_0000_0000_0000_0000_0000_0001),
    ipaddress.IPv6Address(0xFD12_3456_789A_0000_0000_0000_0000_0001),
    ipaddress.IPv6Address(0xFE80_0000_0000_0000_0000_0000_0000_0001),
})

INTERNAL_HOST_SUFFIX_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.(?:local|internal|lan|home\.arpa))\b",
    re.IGNORECASE,
)
SYNTHETIC_INTERNAL_HOSTS = frozenset({
    "threading.local", "avalon.local", "relaydesk.local", "google.internal",
    "metadata.google.internal", "ec2.internal", "instance-data.ec2.internal",
    "desk.lan", "example.local", "example.internal", "example.lan",
    "localhost.local", "internal.local", "x.local",
})
TAILNET_HOST_RE = re.compile(r"\b(tail[a-z0-9-]+\.ts\.net)\b", re.IGNORECASE)
SYNTHETIC_TAILNET_HOSTS = frozenset({
    "tailnet.ts.net", "tail-example.ts.net", "tail0000.ts.net", "tail1234.ts.net", "tail99ab.ts.net",
})
DESKTOP_HOST_RE = re.compile(r"\b(DESKTOP-[A-Z0-9]{7})\b", re.IGNORECASE)
SYNTHETIC_DESKTOP_HOSTS = frozenset({"desktop-example", "desktop-0000000", "desktop-test123"})
UNICODE_STEGO_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")

_BASE64_CAND_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,512}={0,2})(?![A-Za-z0-9+/_-])")
_HEX_CAND_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{32,512})(?![0-9A-Fa-f])")
_UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})")
_ASCII_WORD_RE = re.compile(r"^[a-z0-9_]+$")
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._@-]{1,63}|[\u4e00-\u9fff]{2,12}")


def _marker_matches(text_folded: str, marker: str) -> bool:
    if not marker:
        return False
    if len(marker) < 5 and _ASCII_WORD_RE.fullmatch(marker):
        return re.search(rf"(?<![a-z0-9_]){re.escape(marker)}(?![a-z0-9_])", text_folded) is not None
    return marker in text_folded


def parse_deny_hashes(spec: str | None = None) -> tuple[bytes, frozenset[str]]:
    raw = os.environ.get("PUBLICATION_DENY_HASHES", "") if spec is None else spec
    text = (raw or "").strip()
    if not text or ";" not in text:
        return b"", frozenset()
    salt_hex, hashes_csv = text.split(";", 1)
    salt_hex = salt_hex.strip()
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        salt = salt_hex.encode("utf-8")
    hashes = frozenset(h.strip().lower() for h in hashes_csv.split(",") if SHA256_RE.fullmatch(h.strip().lower()))
    return (salt, hashes) if (salt and hashes) else (b"", frozenset())


def _matches_deny_hashes(text: str, salt: bytes, hashes: frozenset[str]) -> bool:
    if not salt or not hashes or not text:
        return False
    folded = text.casefold()
    seen: set[str] = set()
    for m in _TOKEN_RE.finditer(folded):
        tok = m.group(0)
        if tok not in seen:
            seen.add(tok)
            if hashlib.sha256(salt + tok.encode("utf-8")).hexdigest() in hashes:
                return True
        if any(sep in tok for sep in ("@", ".", "-", "_")):
            for part in re.split(r"[@._-]+", tok):
                if len(part) >= 2 and part not in seen:
                    seen.add(part)
                    if hashlib.sha256(salt + part.encode("utf-8")).hexdigest() in hashes:
                        return True
        if "\u4e00" <= tok[0] <= "\u9fff" and len(tok) > 2:
            n = len(tok)
            for win in range(2, min(7, n + 1)):
                for i in range(0, n - win + 1):
                    sub = tok[i : i + win]
                    if sub not in seen:
                        seen.add(sub)
                        if hashlib.sha256(salt + sub.encode("utf-8")).hexdigest() in hashes:
                            return True
    return False


def _has_real_user_home_path(text: str) -> bool:
    for regex in (_QUOTED_USER_HOME_RE, _UNQUOTED_USER_HOME_RE):
        for match in regex.finditer(text):
            username = match.group(1).strip().casefold()
            if username and username not in SYNTHETIC_USERNAMES:
                return True
    return False


def _has_real_non_users_drive_path(text: str) -> bool:
    for match in _NON_USERS_DRIVE_PATH_RE.finditer(text):
        top = match.group(2).strip().rstrip("\\/").casefold()
        if not top or top in SYNTHETIC_DRIVE_ROOTS:
            continue
        if len(top) >= 2 and top[0] in {"b", "d", "s", "w", "n", "r", "t"} and not top.isalpha():
            continue
        return True
    return False


def _has_private_host_ip(text: str) -> bool:
    for match in PRIVATE_HOST_IP_RE.finditer(text):
        ip_str, prefix_len = match.group(1), match.group(2)
        if ip_str in WELL_KNOWN_SYNTHETIC_IPS:
            continue
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        if prefix_len is not None:
            try:
                plen = int(prefix_len)
                if 0 <= plen < 32 and ipaddress.IPv4Network(f"{ip_str}/{plen}", strict=False).network_address == addr:
                    continue
            except ValueError:
                pass
            return True
        return True
    return False


def _has_private_ipv6(text: str, *, allow_test_ips: bool = False) -> bool:
    for match in PRIVATE_IPV6_RE.finditer(text):
        ip_str, prefix_len, zone = match.group(1), match.group(2), match.group(3) or ""
        try:
            addr = ipaddress.IPv6Address(ip_str)
        except ValueError:
            continue
        if addr in _DOC_V6_NET or not (addr in _ULA_V6_NET or addr in _LINK_LOCAL_V6_NET):
            continue
        if prefix_len is not None:
            try:
                plen = int(prefix_len)
                if 0 <= plen < 128 and ipaddress.IPv6Network(f"{ip_str}/{plen}", strict=False).network_address == addr:
                    continue
            except ValueError:
                pass
            return True
        if addr == ipaddress.IPv6Address(0xFE80_0000_0000_0000_0000_0000_0000_0001) and zone.casefold() == "%eth0":
            continue
        if addr in _TAILSCALE_V6_NET:
            return True
        if allow_test_ips and addr in _SYNTHETIC_TEST_IPV6:
            continue
        return True
    return False


def _has_internal_hostname(text: str) -> str | None:
    for match in DESKTOP_HOST_RE.finditer(text):
        if match.group(1).casefold() not in SYNTHETIC_DESKTOP_HOSTS:
            return "本机 Windows 主机名标识"
    for match in TAILNET_HOST_RE.finditer(text):
        if match.group(1).casefold() not in SYNTHETIC_TAILNET_HOSTS:
            return "私有 Tailnet 域名"
    for match in INTERNAL_HOST_SUFFIX_RE.finditer(text):
        host = match.group(1).casefold()
        if host in SYNTHETIC_INTERNAL_HOSTS or host.endswith((".example.local", ".example.internal", ".example.lan")):
            continue
        return "内网或本地主机域名"
    return None


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _deobfuscate_candidates(text: str) -> list[str]:
    decoded: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        if len(val) >= 12 and val not in seen and _is_mostly_printable(val):
            seen.add(val)
            decoded.append(val)

    if "%" in text:
        twice = urllib.parse.unquote(urllib.parse.unquote(text))
        if twice != text:
            _add(twice)

    if _UNICODE_ESCAPE_RE.search(text):
        unescaped = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(0)[2:], 16)), text)
        if unescaped != text:
            _add(unescaped)

    for m in _HEX_CAND_RE.finditer(text):
        hx = m.group(1)
        if len(hx) % 2 != 0:
            continue
        try:
            s = bytes.fromhex(hx).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(s) >= 16:
            _add(s)

    for m in _BASE64_CAND_RE.finditer(text):
        b64 = m.group(1)
        if b64.isalpha() and (b64.islower() or b64.isupper()):
            continue
        padded = b64 + ("=" * ((-len(b64)) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = decoder(padded.encode("ascii")).decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            if len(s) >= 12:
                _add(s)
                break
    return decoded


def path_issue(path: Path) -> str | None:
    name = path.name
    name_folded = name.casefold()
    parts_folded = tuple(part.casefold() for part in path.parts)
    if "备注-" in str(path) or any("备注-" in part for part in path.parts):
        return "私有备注文件"
    is_env_file = (
        (name_folded.startswith(".env") or name_folded.endswith(".env"))
        and name_folded not in {".env.example", ".env.sample"}
    )
    if (
        set(parts_folded) & SENSITIVE_PARTS
        or name_folded in SENSITIVE_FILES
        or SENSITIVE_SUFFIX.search(name)
        or is_env_file
    ):
        return "运行数据或凭据路径"
    if (
        parts_folded[0:2] == ("docs", "evidence")
        or parts_folded[0:2] == ("docs", "handoffs")
        or (
            parts_folded[:1] == ("docs",)
            and (
                name_folded.startswith(("任务书", "v0."))
                or name_folded.endswith(("-evidence.md", "-acceptance.md"))
            )
        )
    ):
        return "原始材料或现场证据"
    return None


def check_text(
    raw: bytes,
    markers: set[str] | None = None,
    *,
    markdown: bool = False,
    allow_test_ips: bool = False,
    deny_hashes: tuple[bytes, frozenset[str]] | None = None,
) -> set[str]:
    marker_set = markers or set()
    if len(raw) > MAX_BYTES or b"\0" in raw:
        return {"二进制或超大文件，需单独审阅"}
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {"非 UTF-8 文件，需单独审阅"}
    scan = (
        re.sub(r"https://www\.isc\.org\.cn/profile/[0-9]{4}/[0-9]{2}/[0-9]{2}/[a-f0-9-]{36}\.pdf", "", content)
        if markdown
        else content
    )
    reasons = {label for label, pattern in RULES.items() if pattern.search(scan)}
    if _has_real_user_home_path(scan):
        reasons.add("本机用户目录路径")
    if _has_real_non_users_drive_path(scan):
        reasons.add("非 Users 本机盘符路径")
    if not allow_test_ips and _has_private_host_ip(scan):
        reasons.add("私网或 Tailscale IP 地址")
    if _has_private_ipv6(scan, allow_test_ips=allow_test_ips):
        reasons.add("私网或 Tailscale IPv6 地址")
    host_reason = _has_internal_hostname(scan)
    if host_reason:
        reasons.add(host_reason)
    if UNICODE_STEGO_RE.search(content):
        reasons.add("包含 Unicode Bidi 或 Tag 隐写控制字符")

    folded = content.casefold()
    if any(_marker_matches(folded, marker) for marker in marker_set):
        reasons.add("与本机私有标记匹配")

    salt, hashes = parse_deny_hashes() if deny_hashes is None else deny_hashes
    if hashes and _matches_deny_hashes(content, salt, hashes):
        reasons.add("与盲化私有黑名单匹配")

    for decoded in _deobfuscate_candidates(scan):
        if RULES["私钥标记"].search(decoded) or RULES["服务凭据格式"].search(decoded) or RULES["配对钥匙凭据"].search(decoded):
            reasons.add("混淆编码中的敏感凭据或标记")
            break
        dec_folded = decoded.casefold()
        if any(_marker_matches(dec_folded, marker) for marker in marker_set):
            reasons.add("混淆编码中的敏感凭据或标记")
            break
        if hashes and _matches_deny_hashes(decoded, salt, hashes):
            reasons.add("混淆编码中的敏感凭据或标记")
            break
    return reasons


def validate_webp_strict(raw: bytes) -> set[str]:
    reasons: set[str] = set()
    total = len(raw)
    if total < 12 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        return {"白名单资源魔数与扩展名不匹配"}
    if int.from_bytes(raw[4:8], "little") + 8 != total:
        return {"白名单图片包含非白名单 RIFF 块或尾随字节"}

    pos = 12
    chunk_count = 0
    while pos + 8 <= total:
        fourcc = raw[pos : pos + 4]
        chunk_size = int.from_bytes(raw[pos + 4 : pos + 8], "little")
        data_start = pos + 8
        if data_start + chunk_size > total:
            return {"白名单图片包含非白名单 RIFF 块或尾随字节"}
        if fourcc in {b"EXIF", b"XMP "}:
            reasons.add("白名单图片元数据包含敏感或本机信息")
        elif fourcc not in ALLOWED_WEBP_CHUNKS:
            reasons.add("白名单图片包含非白名单 RIFF 块或尾随字节")
        step = chunk_size + (chunk_size & 1)
        if data_start + step > total:
            return {"白名单图片包含非白名单 RIFF 块或尾随字节"}
        pos = data_start + step
        chunk_count += 1

    if pos != total or chunk_count == 0:
        reasons.add("白名单图片包含非白名单 RIFF 块或尾随字节")
    return reasons


def validate_woff2_strict(raw: bytes) -> set[str]:
    if len(raw) < 48 or raw[:4] != b"wOF2":
        return {"白名单资源魔数与扩展名不匹配"}
    declared_length = struct.unpack_from(">I", raw, 8)[0]
    if declared_length != len(raw):
        return {"白名单 WOFF2 头部 length 与文件字节数不一致"}
    return set()


def validate_project_icon(raw: bytes) -> set[str]:
    """Only one 1024px, 8-bit RGB image. No ancillary chunks, second stream or trailing data."""
    problem = {"项目图标必须为无附加数据的 1024×1024 RGB PNG"}
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return problem
    pos = 8
    decoder = zlib.decompressobj()
    stride = 1 + 3 * 1024
    size = stride * 1024
    count = 0
    while pos + 12 <= len(raw):
        length, tag = struct.unpack_from(">I4s", raw, pos)
        end = pos + 8 + length
        if end + 4 > len(raw) or binascii.crc32(raw[pos + 4:end]) != struct.unpack_from(">I", raw, end)[0]:
            return problem
        data = raw[pos + 8:end]
        if pos == 8:
            if tag != b"IHDR" or data != struct.pack(">IIBBBBB", 1024, 1024, 8, 2, 0, 0, 0):
                return problem
        elif tag == b"IDAT" and length and not decoder.eof:
            try:
                chunk = decoder.decompress(data, size + 1 - count)
            except zlib.error:
                return problem
            if decoder.unused_data or decoder.unconsumed_tail or count + len(chunk) > size:
                return problem
            if any(value > 4 for value in chunk[-count % stride::stride]):
                return problem
            count += len(chunk)
        elif tag == b"IEND" and not length and decoder.eof and count == size and end + 4 == len(raw):
            return set()
        else:
            return problem
        pos = end + 4
    return problem


def _load_brand_whitelist(manifest_raw: bytes | None, rules: dict[str, BrandWhitelistRule]) -> dict[str, dict[str, Any]]:
    if not manifest_raw or not rules:
        return {}
    try:
        manifest = json.loads(manifest_raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return {}
    if not isinstance(manifest, dict):
        return {}
    entries: dict[str, dict[str, Any]] = {}
    for section in BRAND_MANIFEST_SECTIONS:
        items = manifest.get(section)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_path = item.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            rel = raw_path.replace("\\", "/").strip()
            p = Path(rel)
            if ".." in p.parts:
                continue
            rule = rules.get(p.parent.as_posix())
            if rule and p.suffix.lower() == rule.ext:
                if section == "project_icons" or rule.ext == ".png":
                    if (not isinstance(rule, ProjectIconRule) or section != "project_icons" or rule.ext != ".png"
                            or len(items) != 1 or raw_path != p.as_posix()
                            or p.name != rule.filename or manifest.get("foss_mode")):
                        continue
                entries[rel] = item
    return entries


def _check_brand_asset(
    path: Path,
    raw: bytes,
    whitelist: dict[str, dict[str, Any]],
    rules: dict[str, BrandWhitelistRule],
    *,
    foss_mode: bool = False,
) -> set[str]:
    parent = path.parent.as_posix()
    ext = path.suffix.lower()
    rule = rules.get(parent)
    if rule is None or ext != rule.ext:
        return {"路径不在允许的品牌二进制白名单目录内"}
    if foss_mode and (rule.proprietary or ext == ".png"):
        return {"Pure FOSS 模式下禁止包含专有品牌资产"}
    rel = path.as_posix()
    entry = whitelist.get(rel)
    if not isinstance(entry, dict):
        return {"白名单目录资源未在 asset-manifest.json 登记"}

    reasons: set[str] = set()
    if len(raw) == 0 or len(raw) > rule.max_bytes:
        reasons.add(f"白名单资源体积超出上限（>{rule.max_bytes // 1024} KiB）")
    expected_sha = entry.get("sha256")
    if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha.lower()) or hashlib.sha256(raw).hexdigest() != expected_sha.lower():
        reasons.add("白名单资源 SHA-256 与 asset-manifest.json 不一致")
    if "bytes" in entry and entry.get("bytes") != len(raw):
        reasons.add("白名单资源字节数与 asset-manifest.json 不一致")
    lic = entry.get("license")
    if not isinstance(lic, str) or not lic.strip():
        reasons.add("白名单资源缺少 license 声明")
    if ext == ".webp":
        reasons.update(validate_webp_strict(raw))
    elif ext == ".woff2":
        reasons.update(validate_woff2_strict(raw))
    elif ext == ".png":
        if (not isinstance(rule, ProjectIconRule) or not rule.proprietary
                or path.name != rule.filename or not rule.license_id
                or lic != rule.license_id or entry.get("bytes") != len(raw)
                or entry.get("optional_local_asset") is not True
                or hashlib.sha256(raw).hexdigest() != rule.pinned_sha256):
            reasons.add("项目图标与独立授权的文件、摘要或许可不一致")
        reasons.update(validate_project_icon(raw))
    else:
        reasons.add("没有此类型的品牌资产校验器")
    return reasons


def display_value(value: str, *, deny_hashes: tuple[bytes, frozenset[str]] | None = None) -> str:
    """Never persist credentials, hidden controls or unbounded untrusted labels."""
    # Labels can also appear in the workflow, package, sponsor and path-layer
    # tables. Protect them consistently even when DLP already blocked the file.
    if deny_hashes is None:
        deny_hashes = parse_deny_hashes()
    if (
        len(value) > 512 or not value.isprintable() or UNICODE_STEGO_RE.search(value)
        or any(pattern.search(value) for pattern in RULES.values())
        or _matches_deny_hashes(value, *deny_hashes)
    ):
        return "[已隐藏]"
    return value


def scan_repository(
    repo_root: Path,
    *,
    security: SecurityProfile | None = None,
    foss_mode: bool = False,
    deny_hashes: tuple[bytes, frozenset[str]] | None = None,
    observe_file: Callable[[str, bytes], None] | None = None,
    candidate_names: bytes | None = None,
) -> dict[str, Any]:
    """Read-only DLP & brand-asset integrity scan across a target Git repository."""
    root = checked_root(repo_root)
    sec = security or SecurityProfile()
    parsed_deny = parse_deny_hashes() if deny_hashes is None else deny_hashes
    rules = sec.brand_whitelist_dirs

    # Preserve Git's NUL-delimited paths and forward slashes on Windows.
    names = git_bytes(root, "ls-files", "-coz", "--exclude-standard") if candidate_names is None else candidate_names
    candidates = {os.fsdecode(p) for p in names.split(b"\0") if p}
    forced = {os.fsdecode(p) for p in git_ignored(root, names).split(b"\0") if p}

    whitelist: dict[str, dict[str, Any]] = {}
    if sec.brand_manifest_path and sec.brand_manifest_path in candidates:
        m_disk = checked_path(root, sec.brand_manifest_path)
        if m_disk.is_file():
            whitelist = _load_brand_whitelist(read_file(m_disk), rules)

    checked_count = 0
    brand_checked = brand_verified = 0
    issues: list[dict[str, str]] = []

    for name in sorted(candidates):
        rel = Path(name)
        display = display_value(name, deny_hashes=parsed_deny)
        if parsed_deny[1] and _matches_deny_hashes(name, *parsed_deny):
            issues.append({"path": display, "reason": "文件名与盲化私有黑名单匹配"})
        p_prob = "包含本机忽略项" if name in forced else path_issue(rel)
        if p_prob:
            issues.append({"path": display, "reason": p_prob})
            continue
        disk = checked_path(root, name)
        if not disk.is_file():
            issues.append({"path": display, "reason": "缺失或非普通文件，需单独审阅"})
            continue

        checked_count += 1
        rule = rules.get(rel.parent.as_posix())
        is_brand = rule is not None and rel.suffix.lower() == rule.ext
        limit = max(0, min(rule.max_bytes, MAX_BRAND_BYTES)) if is_brand else MAX_BYTES
        raw = read_file(disk, limit=limit, truncate=True)
        # The extra byte is an overflow sentinel. A partial file is not evidence
        # about either the Git blob or the manifest digest and cannot be approved.
        if len(raw) > limit:
            reason = (f"白名单资源体积超出读取上限（{limit} 字节）" if is_brand
                      else "二进制或超大文件，需单独审阅")
            issues.append({"path": display, "reason": reason})
            brand_checked += int(is_brand)
            del raw
            continue
        if observe_file:
            observe_file(name, raw)

        if is_brand:
            brand_checked += 1
            reasons = _check_brand_asset(rel, raw, whitelist, rules, foss_mode=foss_mode)
            if not reasons:
                brand_verified += 1
        else:
            is_md = rel.suffix.casefold() == ".md"
            is_test = bool(rel.parts and rel.parts[0].casefold() == "tests")
            reasons = check_text(raw, set(), markdown=is_md, allow_test_ips=is_test, deny_hashes=parsed_deny)

        del raw
        for reason in sorted(reasons):
            issues.append({"path": display, "reason": reason})

    return {
        "ok": not issues,
        "checked_candidates": checked_count,
        "brand_assets_checked": brand_checked,
        "brand_assets_verified": brand_verified,
        "issue_count": len(issues),
        "issues": issues,
    }
