"""Optional foreground-only maintenance. Closing the server stops future work."""
from __future__ import annotations

from datetime import timedelta
from threading import Event, Lock, Thread
from typing import Any

from warden.fleet import Fleet
from warden.observer.worker import ConfigChanged, ScanCancelled


class ForegroundWatch:
    def __init__(self, fleet: Fleet):
        self.fleet = fleet
        self._stop = Event()
        self._thread: Thread | None = None
        self._lock = Lock()
        self._data: dict[str, Any] = {
            "state": "off", "last_heartbeat": None, "last_round": None,
            "last_error": None, "next_poll_at": None,
        }

    def _update(self, **values: Any) -> None:
        with self._lock:
            self._data.update(values)

    def status(self) -> dict:
        with self._lock:
            alive = bool(self._thread and self._thread.is_alive())
            result = {**self._data, "alive": alive, "poll_seconds": self.fleet.config.maintenance.poll_seconds}
        if self.fleet.restart_required():
            result.update(state="restart_required", next_poll_at=None)
        elif result["state"] not in {"off", "stopped"} and not alive:
            result.update(state="stopped", next_poll_at=None)
        return result

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("Foreground watch already started")
        self.fleet.require_current()
        self._thread = Thread(target=self._loop, name="warden-local-watch", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=12)

    def _loop(self) -> None:
        seconds = self.fleet.config.maintenance.poll_seconds
        consecutive_errors = 0
        try:
            while not self._stop.is_set():
                self._update(state="running", last_heartbeat=self.fleet.clock().isoformat(), next_poll_at=None)
                try:
                    batch = self.fleet.maintain(due_only=True, stop=self._stop)
                except (ConfigChanged, ScanCancelled):
                    break
                except Exception:
                    consecutive_errors += 1
                    self._update(state="error", last_error="巡检服务异常，请检查状态库与本机存储。")
                else:
                    changes: dict = {"state": "waiting", "last_error": None}
                    if batch["execution_status"] != "no_op":
                        changes["last_round"] = {key: batch[key] for key in (
                            "completed_at", "execution_status", "executed", "exit_code",
                        )}
                    if any(r["execution_status"] in {"expired", "storage_error"} for r in batch["results"]):
                        changes.update(state="error", last_error="有巡检未能保存，旧记录不能代表本轮结果。")
                        consecutive_errors += 1
                    else:
                        consecutive_errors = 0
                    self._update(**changes)
                delay = min(seconds * 2 ** min(consecutive_errors, 5), max(seconds, 900))
                now = self.fleet.clock()
                self._update(last_heartbeat=now.isoformat(), next_poll_at=(now + timedelta(seconds=delay)).isoformat())
                self._stop.wait(delay)
        finally:
            self._update(state="stopped", next_poll_at=None)
