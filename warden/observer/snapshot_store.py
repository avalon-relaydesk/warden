"""SQLite state persistence for Warden audit snapshots, dual ledgers, and audit event logs."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any, Callable, Iterator

from warden.engine.ledger import empty_ledger, utc_month_key
from warden.maintenance import due
from warden.repo_io import checked_root


class InspectionBusy(RuntimeError):
    """A different local process is already observing the same target."""


class LeaseLost(RuntimeError):
    """Never publish the result of an expired or superseded attempt."""


@dataclass(frozen=True)
class Claim:
    target_id: str
    fingerprint: str
    token: str
    previous: dict[str, Any] | None


class SnapshotStore:
    """Thread-safe lightweight SQLite store inside `.warden-state/warden.db`."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = checked_root(Path(state_dir))
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "warden.db"
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # Recheck after startup as a state directory or database can be moved between rounds.
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = checked_root(self.db_path.with_name(self.db_path.name + suffix))
            try:
                if path.stat().st_nlink > 1:
                    raise OSError("Warden refuses linked state files")
            except FileNotFoundError:
                pass
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id TEXT NOT NULL,
                    audited_at TEXT NOT NULL,
                    gates_passed INTEGER NOT NULL,
                    gates_total INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_snapshots_target_time
                    ON audit_snapshots(target_id, id DESC);

                -- Legacy snapshots stay readable but have no observation identity.
                CREATE TABLE IF NOT EXISTS inspection_frames (
                    snapshot_id INTEGER PRIMARY KEY REFERENCES audit_snapshots(id),
                    target_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    series TEXT NOT NULL,
                    frame_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_inspection_series
                    ON inspection_frames(series, snapshot_id DESC);
                CREATE INDEX IF NOT EXISTS idx_inspection_retention
                    ON inspection_frames(target_id, snapshot_id DESC);
                CREATE TABLE IF NOT EXISTS inspection_claims (
                    target_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL,
                    started REAL NOT NULL,
                    expires REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS target_ledgers (
                    target_id TEXT NOT NULL,
                    month TEXT NOT NULL,
                    ai_ops_mode TEXT NOT NULL,
                    t1_json TEXT NOT NULL,
                    t2_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (target_id, month)
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_events_target_time
                    ON audit_events(target_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_inspection_event_ref
                    ON audit_events(detail_json) WHERE event_type='local_audit';
                """
            )

    @staticmethod
    def _latest(conn: sqlite3.Connection, target_id: str, fingerprint: str) -> tuple[str, dict | None]:
        row = conn.execute(
            """SELECT s.id, f.fingerprint, f.frame_json FROM audit_snapshots s
               LEFT JOIN inspection_frames f ON f.snapshot_id = s.id
               WHERE s.target_id=? ORDER BY s.id DESC LIMIT 1""", (target_id,),
        ).fetchone()
        if not row:
            return "empty", None
        if not row["fingerprint"]:
            return "legacy", None
        if row["fingerprint"] != fingerprint:
            return "changed", None
        return "current", json.loads(row["frame_json"])

    @staticmethod
    def _busy(conn: sqlite3.Connection, target_id: str, now: datetime) -> bool:
        return bool(conn.execute(
            "SELECT 1 FROM inspection_claims WHERE target_id=? AND started <= ? AND expires > ?",
            (target_id, now.timestamp(), now.timestamp()),
        ).fetchone())

    def claim(
        self, target_id: str, fingerprint: str, now: datetime | Callable[[], datetime], *,
        due_only: bool, ttl_seconds: int,
        schedule: str | None = None,
    ) -> Claim | None:
        """Atomic due check and claim. A scan never holds the SQLite writer lock."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # A timestamp taken before waiting for the writer can look like a clock rollback.
            now = now() if callable(now) else now
            if self._busy(conn, target_id, now):
                raise InspectionBusy(target_id)
            _, previous = self._latest(conn, target_id, fingerprint)
            if previous and schedule and schedule != previous.get("schedule"):
                # A cadence edit forces a fresh observation without forgetting prior blockers or coverage.
                previous = dict(previous, next_due_at=now.isoformat(), stable_streak=0, failure_streak=0)
            if due_only and not due(previous, now):
                return None
            token = secrets.token_hex(16)
            start = now.timestamp()
            conn.execute(
                "INSERT OR REPLACE INTO inspection_claims VALUES (?, ?, ?, ?)",
                (target_id, token, start, start + ttl_seconds),
            )
            return Claim(target_id, fingerprint, token, previous)

    def release(self, claim: Claim) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM inspection_claims WHERE target_id=? AND token=?", (claim.target_id, claim.token))

    def publish(
        self, claim: Claim, audit: dict, frame: dict, now: datetime, *, event_key: str, retention: int,
        clock: Callable[[], datetime] | None = None, before_commit: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Publish evidence, cadence, and the audit event together or leave all three untouched."""
        tid = claim.target_id
        stamp = now.isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            when = clock() if clock else now
            deleted = conn.execute(
                "DELETE FROM inspection_claims WHERE target_id=? AND token=? AND started<=? AND expires>?",
                (tid, claim.token, when.timestamp(), when.timestamp()),
            )
            if deleted.rowcount != 1:
                raise LeaseLost(tid)
            cur = conn.execute(
                """INSERT INTO audit_snapshots
                   (target_id, audited_at, gates_passed, gates_total, payload_json) VALUES (?, ?, ?, ?, ?)""",
                (tid, stamp, frame["gates_passed"] or 0, frame["gates_total"] or 0,
                 json.dumps(audit, allow_nan=False, separators=(",", ":"))),
            )
            sid = cur.lastrowid
            prior = claim.previous
            series = prior["series"] if prior and not frame["reset"] else secrets.token_hex(12)
            frame = dict(frame, series=series, snapshot_id=sid)
            conn.execute(
                """INSERT INTO inspection_frames(snapshot_id,target_id,fingerprint,series,frame_json)
                   VALUES (?,?,?,?,?)""",
                (sid, tid, claim.fingerprint, series, json.dumps(frame, allow_nan=False, separators=(",", ":"))),
            )
            summary = {"healthy": "日常门禁通过", "blocked": "检查发现阻断", "unavailable": "采集未完成"}[frame["status"]]
            conn.execute(
                """INSERT INTO audit_events(target_id,event_type,summary,detail_json,created_at)
                   VALUES (?, 'local_audit', ?, ?, ?)""",
                (event_key, f"{summary} · {frame['reason']}", json.dumps({"snapshot_id": sid}), stamp),
            )
            # Never prune unversioned snapshots or old ledgers during an upgrade.
            obsolete = conn.execute(
                """SELECT snapshot_id FROM inspection_frames WHERE target_id=?
                   ORDER BY snapshot_id DESC LIMIT -1 OFFSET ?""", (tid, retention),
            ).fetchall()
            if obsolete:
                # A short target ID can be reused for a different project. Prune the event
                # paired with each removed versioned snapshot regardless of the registry key.
                conn.executemany(
                    "DELETE FROM audit_events WHERE event_type='local_audit' AND detail_json=?",
                    [(json.dumps({"snapshot_id": row[0]}),) for row in obsolete],
                )
                conn.executemany("DELETE FROM inspection_frames WHERE snapshot_id=?", obsolete)
                conn.executemany("DELETE FROM audit_snapshots WHERE id=?", obsolete)
            if before_commit:
                before_commit()
        return frame

    def observations(
        self, identities: dict[str, str], now: datetime, *, with_audit: bool = False, limit: int = 12,
        schedule: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Return one consistent cache view. No git, HTTP, or detailed payload reads for the fleet."""
        result = {}
        with self._connect() as conn:
            conn.execute("BEGIN")
            for target_id, fingerprint in identities.items():
                binding, frame = self._latest(conn, target_id, fingerprint)
                if frame and schedule and schedule != frame.get("schedule"):
                    binding, frame = "changed", None
                entry = {"binding": binding, "frame": frame, "busy": self._busy(conn, target_id, now),
                         "history": [], "audit": None}
                if frame:
                    history = conn.execute(
                        """SELECT frame_json FROM inspection_frames WHERE series=?
                           ORDER BY snapshot_id DESC LIMIT ?""", (frame["series"], limit),
                    )
                    for row in history:
                        point = json.loads(row["frame_json"])
                        entry["history"].append({key: point[key] for key in (
                            "snapshot_id", "audited_at", "status", "change", "gates_passed", "gates_total",
                            "delta", "head_sha", "interval_hours", "reason",
                        )})
                    if with_audit:
                        payload = conn.execute(
                            "SELECT payload_json FROM audit_snapshots WHERE id=?", (frame["snapshot_id"],),
                        ).fetchone()
                        entry["audit"] = json.loads(payload[0])
                result[target_id] = entry
        return result

    def save_snapshot(self, target_id: str, payload: dict[str, Any]) -> int:
        summary = payload.get("summary") or {}
        gates_passed = int(summary.get("gates_passed", 0))
        gates_total = int(summary.get("gates_total", 0))
        audited_at = str(payload.get("audited_at") or datetime.now(timezone.utc).isoformat())
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_snapshots(target_id, audited_at, gates_passed, gates_total, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_id, audited_at, gates_passed, gates_total, json.dumps(payload, ensure_ascii=False)),
            )
            return int(cur.lastrowid or 0)

    def get_latest_snapshot(self, target_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM audit_snapshots WHERE target_id = ? ORDER BY id DESC LIMIT 1",
                (target_id,),
            ).fetchone()
            return json.loads(row["payload_json"]) if row else None

    def list_snapshot_history(self, target_id: str, *, limit: int = 12) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, audited_at, gates_passed, gates_total
                FROM audit_snapshots
                WHERE target_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (target_id, int(limit)),
            ).fetchall()
            return [dict(r) for r in rows]

    def load_ledgers(
        self,
        target_id: str,
        *,
        month: str | None = None,
        default_mode: str = "ACTIVE",
    ) -> tuple[str, dict[str, Any], dict[str, Any]]:
        m = month or utc_month_key(datetime.now(timezone.utc))
        with self._connect() as conn:
            row = conn.execute(
                "SELECT ai_ops_mode, t1_json, t2_json FROM target_ledgers WHERE target_id = ? AND month = ?",
                (target_id, m),
            ).fetchone()
            if row:
                return row["ai_ops_mode"], json.loads(row["t1_json"]), json.loads(row["t2_json"])
        return (
            default_mode,
            empty_ledger("t1", m, target_id=target_id),
            empty_ledger("t2", m, target_id=target_id),
        )

    def save_ledgers(
        self,
        target_id: str,
        *,
        ai_ops_mode: str,
        t1_state: dict[str, Any],
        t2_state: dict[str, Any],
        month: str | None = None,
    ) -> None:
        m = month or str(t1_state.get("month") or utc_month_key(datetime.now(timezone.utc)))
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO target_ledgers(target_id, month, ai_ops_mode, t1_json, t2_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_id, month) DO UPDATE SET
                    ai_ops_mode = excluded.ai_ops_mode,
                    t1_json = excluded.t1_json,
                    t2_json = excluded.t2_json,
                    updated_at = excluded.updated_at
                """,
                (
                    target_id,
                    m,
                    ai_ops_mode,
                    json.dumps(t1_state, ensure_ascii=False),
                    json.dumps(t2_state, ensure_ascii=False),
                    now_iso,
                ),
            )

    def append_event(self, target_id: str, event_type: str, summary: str, detail: dict[str, Any] | None = None) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events(target_id, event_type, summary, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_id, event_type, summary, json.dumps(detail or {}, ensure_ascii=False), now_iso),
            )
            return int(cur.lastrowid or 0)

    def list_events(self, target_id: str, *, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target_id, event_type, summary, detail_json, created_at
                FROM audit_events
                WHERE target_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (target_id, int(limit)),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": r["id"],
                    "target_id": r["target_id"],
                    "event_type": r["event_type"],
                    "summary": r["summary"],
                    "detail": json.loads(r["detail_json"]),
                    "created_at": r["created_at"],
                })
            return out
