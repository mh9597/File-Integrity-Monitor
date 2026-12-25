"""Thread-safe security alert management, deduplication, and history persistence."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from file_scanner import get_app_root
from integrity_checker import IntegrityReport

logger = logging.getLogger(__name__)

MAX_ALERT_HISTORY = 1000
DEFAULT_DEDUP_WINDOW_SECONDS = 2.0

EVENT_SEVERITY = {
    "MODIFIED": "HIGH",
    "DELETED": "HIGH",
    "MOVED": "MEDIUM",
    "CREATED": "MEDIUM",
    "ACCESS_ERROR": "LOW",
    "BASELINE_CREATED": "INFO",
    "BASELINE_UPDATED": "INFO",
}


@dataclass
class SecurityAlert:
    """Single security event recorded by the FIM engine."""

    alert_id: str
    timestamp: str
    event_type: str
    severity: str
    filename: str
    details: str
    source: str = "SYSTEM"
    old_hash: Optional[str] = None
    new_hash: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SecurityAlert":
        return cls(
            alert_id=str(raw.get("alert_id") or uuid.uuid4().hex[:8]),
            timestamp=str(raw.get("timestamp") or ""),
            event_type=str(raw.get("event_type") or "INFO"),
            severity=str(raw.get("severity") or "INFO"),
            filename=str(raw.get("filename") or ""),
            details=str(raw.get("details") or ""),
            source=str(raw.get("source") or "SYSTEM"),
            old_hash=raw.get("old_hash"),
            new_hash=raw.get("new_hash"),
        )


class AlertManager:
    """Creates, deduplicates, stores, and persists security alerts safely across threads."""

    def __init__(
        self,
        history_path: Optional[str | Path] = None,
        dedup_window_seconds: float = DEFAULT_DEDUP_WINDOW_SECONDS,
        max_history: int = MAX_ALERT_HISTORY,
        persist: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._dedup_window = max(0.0, float(dedup_window_seconds))
        self._max_history = max(50, int(max_history))
        self._persist = persist
        self._recent_keys: dict[tuple[str, str, str], float] = {}
        self._alerts: list[SecurityAlert] = []

        app_root = get_app_root()
        self.history_path = (
            Path(history_path).resolve()
            if history_path is not None
            else (app_root / "logs" / "alert_history.json").resolve()
        )

        if self._persist:
            self._load_history()

    def _normalize_key_path(self, filename: str) -> str:
        return os.path.normcase(filename.replace("\\", "/").strip())

    def _load_history(self) -> None:
        """Load persisted alerts from ``logs/alert_history.json`` if valid."""
        if not self.history_path.is_file():
            return
        try:
            raw = json.loads(self.history_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                loaded = [
                    SecurityAlert.from_dict(item)
                    for item in raw
                    if isinstance(item, dict)
                ]
                self._alerts = loaded[-self._max_history :]
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not load alert history from '%s': %s", self.history_path, exc)

    def _save_history_unlocked(self) -> None:
        """Persist alert history atomically. Caller must hold ``self._lock``."""
        if not self._persist:
            return
        try:
            self.history_path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.history_path.with_suffix(".json.tmp")
            payload = [alert.to_dict() for alert in self._alerts[-self._max_history :]]
            temp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(temp_path, self.history_path)
        except OSError as exc:
            logger.warning("Failed to persist alert history: %s", exc)

    def _prune_dedup_cache_unlocked(self, now_monotonic: float) -> None:
        if len(self._recent_keys) < 256:
            return
        cutoff = now_monotonic - max(self._dedup_window * 2.0, 10.0)
        self._recent_keys = {
            key: ts for key, ts in self._recent_keys.items() if ts >= cutoff
        }

    def add_alert(
        self,
        event_type: str,
        filename: str,
        details: str,
        source: str = "SYSTEM",
        severity: Optional[str] = None,
        old_hash: Optional[str] = None,
        new_hash: Optional[str] = None,
        bypass_dedup: bool = False,
    ) -> Optional[SecurityAlert]:
        """Record a security alert unless it duplicates a very recent identical event."""
        normalized_event = event_type.upper().strip()
        resolved_severity = (
            severity.upper().strip()
            if severity
            else EVENT_SEVERITY.get(normalized_event, "INFO")
        )
        dedup_key = (
            normalized_event,
            self._normalize_key_path(filename),
            new_hash or old_hash or "",
        )

        now_mono = time.monotonic()
        with self._lock:
            self._prune_dedup_cache_unlocked(now_mono)
            last_seen = self._recent_keys.get(dedup_key)
            if (
                not bypass_dedup
                and self._dedup_window > 0
                and last_seen is not None
                and (now_mono - last_seen) < self._dedup_window
            ):
                logger.debug(
                    "Suppressed duplicate alert [%s] for '%s'.",
                    normalized_event,
                    filename,
                )
                return None

            self._recent_keys[dedup_key] = now_mono
            alert = SecurityAlert(
                alert_id=uuid.uuid4().hex[:8].upper(),
                timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                event_type=normalized_event,
                severity=resolved_severity,
                filename=filename.replace("\\", "/"),
                details=details,
                source=source.upper(),
                old_hash=old_hash,
                new_hash=new_hash,
            )
            self._alerts.append(alert)
            if len(self._alerts) > self._max_history:
                self._alerts = self._alerts[-self._max_history :]
            self._save_history_unlocked()

        log_level = (
            logging.WARNING
            if resolved_severity in {"HIGH", "MEDIUM"}
            else logging.INFO
        )
        logger.log(
            log_level,
            "ALERT [%s/%s] %s - %s (%s)",
            alert.event_type,
            alert.severity,
            alert.filename,
            alert.details,
            alert.source,
        )
        return alert

    def record_integrity_report(self, report: IntegrityReport) -> list[SecurityAlert]:
        """Generate alerts for every modified, created, deleted, or unreadable file in a scan."""
        created_alerts: list[SecurityAlert] = []

        for item in report.modified_files:
            old_h = item.get("baseline_hash")
            new_h = item.get("current_hash")
            short_old = (old_h[:12] + "...") if old_h else "N/A"
            short_new = (new_h[:12] + "...") if new_h else "N/A"
            alert = self.add_alert(
                event_type="MODIFIED",
                filename=item["path"],
                details=f"SHA-256 mismatch ({short_old} -> {short_new})",
                source="SCAN",
                old_hash=old_h,
                new_hash=new_h,
                bypass_dedup=True,
            )
            if alert:
                created_alerts.append(alert)

        for item in report.new_files:
            new_h = item.get("current_hash")
            short_new = (new_h[:12] + "...") if new_h else "N/A"
            alert = self.add_alert(
                event_type="CREATED",
                filename=item["path"],
                details=f"New untracked file detected (SHA-256: {short_new})",
                source="SCAN",
                new_hash=new_h,
                bypass_dedup=True,
            )
            if alert:
                created_alerts.append(alert)

        for item in report.deleted_files:
            old_h = item.get("baseline_hash")
            short_old = (old_h[:12] + "...") if old_h else "N/A"
            alert = self.add_alert(
                event_type="DELETED",
                filename=item["path"],
                details=f"Baseline file missing from disk (was {short_old})",
                source="SCAN",
                old_hash=old_h,
                bypass_dedup=True,
            )
            if alert:
                created_alerts.append(alert)

        for err in report.errors:
            alert = self.add_alert(
                event_type="ACCESS_ERROR",
                filename=err.get("path", "<unknown>"),
                details=err.get("error", "File could not be accessed"),
                source="SCAN",
                bypass_dedup=True,
            )
            if alert:
                created_alerts.append(alert)

        return created_alerts

    def get_alerts(
        self,
        event_type: Optional[str] = None,
        limit: Optional[int] = None,
        newest_first: bool = True,
    ) -> list[SecurityAlert]:
        """Return a snapshot of stored alerts, optionally filtered by event type."""
        with self._lock:
            items = list(self._alerts)

        if event_type and event_type.upper() != "ALL":
            target = event_type.upper()
            items = [alert for alert in items if alert.event_type == target]

        if newest_first:
            items.reverse()

        if limit is not None and limit >= 0:
            items = items[:limit]
        return items

    def clear_history(self) -> None:
        """Clear in-memory and persisted alert history."""
        with self._lock:
            self._alerts.clear()
            self._recent_keys.clear()
            self._save_history_unlocked()
        logger.info("Alert history cleared by user.")
