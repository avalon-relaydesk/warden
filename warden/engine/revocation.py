"""Offline Ed25519 Provider Revocation Signing & Anti-Replay/Anti-Freeze Verification Engine.

Byte-for-byte compatible with Avalon `desk/model_presets.py`:
- Domain separation prefix (default `b"relaydesk-provider-revocations-v1\\n"`)
- Compact canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`)
- `schema_version == 1`, strictly monotonic `seq > cached_seq`, `issued_at`, `expires_at <= 30d`
- Uses PyNaCl or cryptography when installed; falls back cleanly to local Node.js OpenSSL Ed25519
  via RFC 8410 DER wrappers so offline signing & verification works with zero external pip installs.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
import shutil
import subprocess
from typing import Any

from warden.config import _strict_json


DEFAULT_DOMAIN_PREFIX = b"relaydesk-provider-revocations-v1\n"
MAX_REVOCATION_TTL_DAYS = 30
MAX_FUTURE_SKEW_SECONDS = 600.0

# RFC 8410 ASN.1 DER fixed headers for 32-byte raw Ed25519 keys
_ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class RevocationError(ValueError):
    """Raised when revocation payload or Ed25519 cryptographic signature fails validation."""


def _utc_now(now: datetime | None = None) -> datetime:
    dt = now if now is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw: str, *, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise RevocationError(f"invalid {field_name}: expected ISO-8601 UTC string")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise RevocationError(f"invalid {field_name}: {exc}") from None
    if dt.tzinfo is None:
        raise RevocationError(f"{field_name} must include UTC offset")
    return dt.astimezone(timezone.utc)


def canonical_revocation_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _detect_crypto_backend() -> str:
    try:
        import nacl.signing  # noqa: F401
        return "pynacl"
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: F401
        return "cryptography"
    except Exception:
        pass
    if shutil.which("node"):
        return "node-openssl"
    return "unavailable"


def crypto_backend_name() -> str:
    return _detect_crypto_backend()


def _node_crypto(script: str, payload: dict[str, str]) -> dict[str, Any]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RevocationError("No Ed25519 backend available (install PyNaCl/cryptography or Node.js)")
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"}
    try:
        proc = subprocess.run(
            [node_bin, "-e", script], input=json.dumps(payload).encode("utf-8"),
            capture_output=True, check=False, timeout=10,
            env={k: v for k, v in os.environ.items() if k.upper() in allowed},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RevocationError("Node Ed25519 backend unavailable or timed out") from None
    if proc.returncode != 0:
        raise RevocationError("Node Ed25519 backend failed")
    return json.loads(proc.stdout.decode("utf-8"))


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh 32-byte Ed25519 (seed_private_key, public_key) tuple."""
    backend = _detect_crypto_backend()
    if backend == "pynacl":
        from nacl.signing import SigningKey
        sk = SigningKey.generate()
        return bytes(sk.encode()), bytes(sk.verify_key.encode())
    if backend == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        sk = Ed25519PrivateKey.generate()
        priv = sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return priv, pub
    if backend == "node-openssl":
        seed = os.urandom(32)
        res = _node_crypto(
            """
            const crypto = require('crypto');
            const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
            const privDer = Buffer.from(inp.pkcs8_b64, 'base64');
            const privKey = crypto.createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
            const pubDer = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' });
            process.stdout.write(JSON.stringify({ pub_hex: pubDer.subarray(-32).toString('hex') }));
            """,
            {"pkcs8_b64": base64.b64encode(_ED25519_PKCS8_PREFIX + seed).decode("ascii")},
        )
        return seed, bytes.fromhex(res["pub_hex"])
    raise RevocationError("No Ed25519 backend available")


def ed25519_sign(private_key_32b: bytes, message: bytes) -> bytes:
    if len(private_key_32b) != 32:
        raise RevocationError("Ed25519 private key seed must be exactly 32 bytes")
    backend = _detect_crypto_backend()
    if backend == "pynacl":
        from nacl.signing import SigningKey
        return bytes(SigningKey(private_key_32b).sign(message).signature)
    if backend == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(private_key_32b).sign(message)
    if backend == "node-openssl":
        res = _node_crypto(
            """
            const crypto = require('crypto');
            const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
            const privKey = crypto.createPrivateKey({
              key: Buffer.from(inp.pkcs8_b64, 'base64'),
              format: 'der',
              type: 'pkcs8',
            });
            const sig = crypto.sign(null, Buffer.from(inp.msg_b64, 'base64'), privKey);
            process.stdout.write(JSON.stringify({ sig_hex: sig.toString('hex') }));
            """,
            {
                "pkcs8_b64": base64.b64encode(_ED25519_PKCS8_PREFIX + private_key_32b).decode("ascii"),
                "msg_b64": base64.b64encode(message).decode("ascii"),
            },
        )
        return bytes.fromhex(res["sig_hex"])
    raise RevocationError("No Ed25519 backend available")


def ed25519_verify(public_key_32b: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key_32b) != 32 or len(signature) != 64:
        return False
    backend = _detect_crypto_backend()
    if backend == "pynacl":
        from nacl.signing import VerifyKey
        try:
            VerifyKey(public_key_32b).verify(message, signature)
            return True
        except Exception:
            return False
    if backend == "cryptography":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(public_key_32b).verify(signature, message)
            return True
        except Exception:
            return False
    if backend == "node-openssl":
        res = _node_crypto(
            """
            const crypto = require('crypto');
            const inp = JSON.parse(require('fs').readFileSync(0, 'utf8'));
            const pubKey = crypto.createPublicKey({
              key: Buffer.from(inp.spki_b64, 'base64'),
              format: 'der',
              type: 'spki',
            });
            const ok = crypto.verify(
              null,
              Buffer.from(inp.msg_b64, 'base64'),
              pubKey,
              Buffer.from(inp.sig_b64, 'base64')
            );
            process.stdout.write(JSON.stringify({ ok: Boolean(ok) }));
            """,
            {
                "spki_b64": base64.b64encode(_ED25519_SPKI_PREFIX + public_key_32b).decode("ascii"),
                "msg_b64": base64.b64encode(message).decode("ascii"),
                "sig_b64": base64.b64encode(signature).decode("ascii"),
            },
        )
        return bool(res.get("ok"))
    raise RevocationError("No Ed25519 backend available")


def build_and_sign_revocation(
    *,
    private_key_32b: bytes,
    seq: int,
    revoked: list[dict[str, str] | str],
    ttl_days: int = 30,
    domain_prefix: bytes = DEFAULT_DOMAIN_PREFIX,
    now: datetime | None = None,
) -> tuple[bytes, bytes, dict[str, Any]]:
    if type(seq) is not int or seq <= 0:
        raise RevocationError("seq must be a positive integer")
    if type(ttl_days) is not int or not (1 <= ttl_days <= MAX_REVOCATION_TTL_DAYS):
        raise RevocationError(f"ttl_days must be within 1..{MAX_REVOCATION_TTL_DAYS}")
    ts = _utc_now(now)
    payload = {
        "schema_version": 1,
        "seq": seq,
        "issued_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (ts + timedelta(days=int(ttl_days))).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "revoked": list(revoked),
    }
    raw = canonical_revocation_bytes(payload)
    sig = ed25519_sign(private_key_32b, domain_prefix + raw)
    return raw, sig, payload


def verify_revocation_payload(
    raw_json: bytes,
    signature: bytes,
    *,
    public_key_hex: str,
    domain_prefix: bytes = DEFAULT_DOMAIN_PREFIX,
    cached_seq: int = 0,
    now: datetime | None = None,
    max_ttl_days: int = MAX_REVOCATION_TTL_DAYS,
) -> dict[str, Any]:
    """Verify domain-separated Ed25519 signature, schema_version, monotonic seq, and <=30d TTL."""
    if type(cached_seq) is not int or cached_seq < 0:
        raise RevocationError("cached_seq must be a non-negative integer")
    if type(max_ttl_days) is not int or not 1 <= max_ttl_days <= MAX_REVOCATION_TTL_DAYS:
        raise RevocationError("Invalid configured revocation lifetime")
    try:
        pub_bytes = bytes.fromhex(public_key_hex.strip())
    except ValueError:
        raise RevocationError("Invalid Ed25519 public key hex") from None
    if len(pub_bytes) != 32:
        raise RevocationError("Ed25519 public key must be 32 bytes (64 hex chars)")

    try:
        payload = _strict_json(raw_json.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RevocationError("Malformed revocation JSON") from None
    if not isinstance(payload, dict):
        raise RevocationError("Revocation payload must be a JSON object")

    canonical = canonical_revocation_bytes(payload)
    if not ed25519_verify(pub_bytes, domain_prefix + canonical, signature):
        raise RevocationError("Ed25519 signature verification failed")

    if type(payload.get("schema_version")) is not int or payload["schema_version"] != 1:
        raise RevocationError(f"Unsupported revocation schema_version: {payload.get('schema_version')!r}")

    seq = payload.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
        raise RevocationError("Revocation seq must be a positive integer")
    if seq <= cached_seq:
        raise RevocationError("Revocation sequence must advance beyond the cached sequence")

    ts = _utc_now(now)
    issued_at = _parse_iso_utc(str(payload.get("issued_at") or ""), field_name="issued_at")
    expires_at = _parse_iso_utc(str(payload.get("expires_at") or ""), field_name="expires_at")
    if (issued_at - ts).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
        raise RevocationError("issued_at is too far in the future")
    if expires_at <= issued_at:
        raise RevocationError("expires_at must be strictly after issued_at")
    if (expires_at - issued_at) > timedelta(days=int(max_ttl_days)):
        raise RevocationError(f"Revocation TTL exceeds hard cap ({max_ttl_days} days)")
    if ts >= expires_at:
        raise RevocationError("Revocation list has expired (freeze attack guard)")

    revoked_raw = payload.get("revoked")
    if not isinstance(revoked_raw, list):
        raise RevocationError("revoked field must be a list")

    revoked_ids: list[str] = []
    for entry in revoked_raw:
        if isinstance(entry, str) and entry.strip():
            revoked_ids.append(entry.strip())
        elif isinstance(entry, dict) and isinstance(entry.get("id"), str) and entry["id"].strip():
            revoked_ids.append(entry["id"].strip())
        else:
            raise RevocationError("Invalid entry inside revoked list")

    return {
        "verified": True,
        "backend": crypto_backend_name(),
        "seq": seq,
        "issued_at": payload["issued_at"],
        "expires_at": payload["expires_at"],
        "revoked_count": len(revoked_ids),
        "revoked_ids": revoked_ids,
    }
