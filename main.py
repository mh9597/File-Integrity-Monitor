"""File Integrity Monitoring System (FIM) - Main Application & GUI Dashboard.

Combines a modern dark-navy CustomTkinter cybersecurity dashboard with
real-time file-system monitoring powered by ``watchdog`` and SHA-256
cryptographic baseline verification.
"""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
import tkinter as tk
from logging.handlers import RotatingFileHandler
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional

import customtkinter as ctk
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from alert_manager import AlertManager, SecurityAlert
from baseline_manager import BaselineManager, BaselineValidationError, validate_baseline_data
from file_scanner import (
    ScanResult,
    build_exclusion_paths,
    get_app_root,
    is_path_excluded,
    scan_directory,
    to_relative_storage_path,
)
from hash_generator import calculate_sha256, compare_hashes
from integrity_checker import IntegrityReport, check_integrity
from report_generator import generate_reports, list_reports

# ---------------------------------------------------------------------------
# Theme Palette (Dark Navy + Cybersecurity Blue Accent)
# ---------------------------------------------------------------------------
BG_MAIN = "#0A1120"
BG_SIDEBAR = "#0F192E"
BG_CARD = "#142038"
BG_INPUT = "#0E172A"
BORDER_COLOR = "#213254"

ACCENT_BLUE = "#2563EB"
ACCENT_BLUE_HOVER = "#3B82F6"
ACCENT_SLATE = "#1E2D4A"
ACCENT_SLATE_HOVER = "#2A3E63"

TEXT_PRIMARY = "#E5ECF6"
TEXT_SECONDARY = "#8FA1BE"
TEXT_MUTED = "#647899"

STATUS_SECURE = "#10B981"
STATUS_ALERT = "#EF4444"
STATUS_WARNING = "#F59E0B"
STATUS_INFO = "#38BDF8"

TABLE_ROW_ALT = "#111C31"
TABLE_HEADER_BG = "#0F192E"
TABLE_SELECT_BG = "#1D4ED8"

FONT_FAMILY = "Segoe UI"
MONO_FONT = "Consolas"


# ---------------------------------------------------------------------------
# Logging Setup
# ---------------------------------------------------------------------------
class QueueLogHandler(logging.Handler):
    """Thread-safe logging handler forwarding formatted records into a Queue."""

    def __init__(self, log_queue: "queue.Queue[str]") -> None:
        super().__init__()
        self._queue = log_queue

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = self.format(record)
            self._queue.put_nowait(message)
        except Exception:
            self.handleError(record)


def configure_logging(app_root: Path, log_queue: "queue.Queue[str]") -> Path:
    """Configure rotating file logging inside ``logs/fim.log`` plus GUI queue logging."""
    logs_dir = app_root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / "fim.log"

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    # Prevent duplicate handlers if the app is initialized more than once.
    root_logger.handlers.clear()

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        log_file, maxBytes=2_000_000, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)

    gui_handler = QueueLogHandler(log_queue)
    gui_handler.setFormatter(formatter)
    root_logger.addHandler(gui_handler)

    return log_file


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Real-Time File System Monitoring (Watchdog)
# ---------------------------------------------------------------------------
def _safe_hash_with_retry(
    file_path: Path, retries: int = 3, delay_seconds: float = 0.08
) -> Optional[str]:
    """Retry SHA-256 hashing briefly for files momentarily locked during saves."""
    for attempt in range(retries):
        digest = calculate_sha256(file_path)
        if digest is not None:
            return digest
        if not file_path.exists():
            return None
        if attempt < retries - 1:
            time.sleep(delay_seconds)
    return None


class FIMEventHandler(FileSystemEventHandler):
    """Processes watchdog file-system events and emits deduplicated security alerts."""

    def __init__(
        self,
        monitored_root: Path,
        app_root: Path,
        baseline_provider: Callable[[], Optional[dict]],
        alert_manager: AlertManager,
        on_event_callback: Callable[[SecurityAlert], None],
    ) -> None:
        super().__init__()
        self.monitored_root = monitored_root.resolve()
        self.app_root = app_root.resolve()
        self.excluded_paths = build_exclusion_paths(
            app_root=self.app_root,
            monitored_root=self.monitored_root,
        )
        self._baseline_provider = baseline_provider
        self._alert_manager = alert_manager
        self._on_event = on_event_callback
        # Track last observed content hash per relative path to suppress duplicate
        # Windows create+modify bursts when file content did not actually change.
        self._state_lock = threading.Lock()
        self._last_seen_hashes: dict[str, str] = {}

    def _to_rel(self, raw_path: str | bytes) -> str:
        text = raw_path.decode("utf-8", errors="replace") if isinstance(raw_path, bytes) else raw_path
        return to_relative_storage_path(Path(text), self.monitored_root)

    def _is_excluded(self, raw_path: str | bytes) -> bool:
        text = raw_path.decode("utf-8", errors="replace") if isinstance(raw_path, bytes) else raw_path
        return is_path_excluded(text, self.excluded_paths)

    def _baseline_hash_for(self, rel_path: str) -> Optional[str]:
        baseline = self._baseline_provider()
        if not baseline:
            return None
        entry = baseline.get("files", {}).get(rel_path)
        if isinstance(entry, dict):
            return entry.get("sha256")
        return None

    def _emit_alert(self, alert: Optional[SecurityAlert]) -> None:
        if alert is not None:
            self._on_event(alert)

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        src_path = Path(os.fsdecode(event.src_path))
        rel_path = self._to_rel(src_path)
        digest = _safe_hash_with_retry(src_path)
        base_hash = self._baseline_hash_for(rel_path)

        if digest:
            with self._state_lock:
                self._last_seen_hashes[rel_path] = digest

        # If a recreated file matches the exact trusted baseline hash, avoid false alarm.
        if base_hash and digest and compare_hashes(base_hash, digest):
            logger.info("Recreated file '%s' matches baseline SHA-256.", rel_path)
            return

        short_hash = (digest[:12] + "...") if digest else "unreadable"
        details = f"File created in monitored directory (SHA-256: {short_hash})"
        alert = self._alert_manager.add_alert(
            event_type="CREATED",
            filename=rel_path,
            details=details,
            source="REALTIME",
            new_hash=digest,
        )
        self._emit_alert(alert)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        src_path = Path(os.fsdecode(event.src_path))
        if not src_path.exists():
            return
        rel_path = self._to_rel(src_path)
        digest = _safe_hash_with_retry(src_path)
        if digest is None:
            return

        with self._state_lock:
            prev_seen = self._last_seen_hashes.get(rel_path)
            if prev_seen and compare_hashes(prev_seen, digest):
                # Same content already reported (e.g. Windows create+modify pair).
                return
            self._last_seen_hashes[rel_path] = digest

        base_hash = self._baseline_hash_for(rel_path)
        if base_hash is not None:
            if compare_hashes(base_hash, digest):
                # Spurious OS metadata/timestamp event with unchanged content.
                return
            details = f"Unauthorized modification ({base_hash[:12]}... -> {digest[:12]}...)"
            severity = "HIGH"
        else:
            details = f"Untracked file modified (SHA-256: {digest[:12]}...)"
            severity = "MEDIUM"

        alert = self._alert_manager.add_alert(
            event_type="MODIFIED",
            filename=rel_path,
            details=details,
            source="REALTIME",
            severity=severity,
            old_hash=base_hash,
            new_hash=digest,
        )
        self._emit_alert(alert)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        rel_path = self._to_rel(event.src_path)
        with self._state_lock:
            self._last_seen_hashes.pop(rel_path, None)
        base_hash = self._baseline_hash_for(rel_path)
        if base_hash:
            details = f"Protected baseline file deleted (was {base_hash[:12]}...)"
            severity = "HIGH"
        else:
            details = "File deleted from monitored directory"
            severity = "MEDIUM"

        alert = self._alert_manager.add_alert(
            event_type="DELETED",
            filename=rel_path,
            details=details,
            source="REALTIME",
            severity=severity,
            old_hash=base_hash,
        )
        self._emit_alert(alert)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        src_excluded = self._is_excluded(event.src_path)
        dest_excluded = self._is_excluded(event.dest_path)
        if src_excluded and dest_excluded:
            return

        src_rel = self._to_rel(event.src_path)
        dest_rel = self._to_rel(event.dest_path)
        dest_path = Path(os.fsdecode(event.dest_path))
        new_digest = _safe_hash_with_retry(dest_path) if dest_path.exists() else None
        base_hash = self._baseline_hash_for(src_rel)

        with self._state_lock:
            self._last_seen_hashes.pop(src_rel, None)
            if new_digest:
                self._last_seen_hashes[dest_rel] = new_digest

        details = f"File moved/renamed: {src_rel} -> {dest_rel}"
        alert = self._alert_manager.add_alert(
            event_type="MOVED",
            filename=dest_rel,
            details=details,
            source="REALTIME",
            severity="HIGH" if base_hash else "MEDIUM",
            old_hash=base_hash,
            new_hash=new_digest,
        )
        self._emit_alert(alert)


class RealtimeMonitor:
    """Lifecycle wrapper around ``watchdog.observers.Observer``."""

    def __init__(self) -> None:
        self._observer: Optional[Observer] = None
        self._running = False
        self._watch_path: Optional[Path] = None

    @property
    def is_running(self) -> bool:
        return self._running and self._observer is not None and self._observer.is_alive()

    @property
    def watch_path(self) -> Optional[Path]:
        return self._watch_path

    def start(
        self,
        target_dir: Path,
        app_root: Path,
        baseline_provider: Callable[[], Optional[dict]],
        alert_manager: AlertManager,
        on_event_callback: Callable[[SecurityAlert], None],
    ) -> None:
        if self.is_running:
            self.stop()

        handler = FIMEventHandler(
            monitored_root=target_dir,
            app_root=app_root,
            baseline_provider=baseline_provider,
            alert_manager=alert_manager,
            on_event_callback=on_event_callback,
        )
        observer = Observer()
        observer.schedule(handler, str(target_dir.resolve()), recursive=True)
        observer.start()

        self._observer = observer
        self._watch_path = target_dir.resolve()
        self._running = True
        logger.info("Real-time monitoring started on '%s'.", to_relative_storage_path(target_dir, app_root))

    def stop(self) -> None:
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=3.0)
            except Exception as exc:
                logger.warning("Error while stopping monitoring observer: %s", exc)
            finally:
                self._observer = None
        was_running = self._running
        self._running = False
        self._watch_path = None
        if was_running:
            logger.info("Real-time monitoring stopped.")


# ---------------------------------------------------------------------------
# CustomTkinter Cybersecurity Dashboard GUI
# ---------------------------------------------------------------------------
class FIMDashboardApp(ctk.CTk):
    """Main desktop dashboard for the File Integrity Monitoring System."""

    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.app_root = get_app_root()
        self.default_monitored_dir = self.app_root / "monitored_files"
        self.default_monitored_dir.mkdir(parents=True, exist_ok=True)
        (self.app_root / "reports").mkdir(parents=True, exist_ok=True)
        (self.app_root / "logs").mkdir(parents=True, exist_ok=True)

        # Queues for safe cross-thread updates (logging + watchdog events + tasks).
        self._log_queue: "queue.Queue[str]" = queue.Queue()
        self._ui_queue: "queue.Queue[tuple[str, object]]" = queue.Queue()

        self.log_file_path = configure_logging(self.app_root, self._log_queue)
        self.baseline_manager = BaselineManager(self.app_root / "baseline.json")
        self.alert_manager = AlertManager(
            history_path=self.app_root / "logs" / "alert_history.json"
        )
        self.realtime_monitor = RealtimeMonitor()

        self._baseline_lock = threading.Lock()
        self._current_baseline: Optional[dict] = None
        self.selected_folder: Path = self.default_monitored_dir.resolve()
        self.last_report: Optional[IntegrityReport] = None
        self._busy = False
        self._current_view = "Dashboard"

        # Window setup
        self.title("FIM Shield — File Integrity Monitoring System")
        self.geometry("1280x800")
        self.minsize(1040, 680)
        self.configure(fg_color=BG_MAIN)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._configure_ttk_styles()
        self._build_layout()
        self._load_initial_state()
        self._select_view("Dashboard")

        # Periodic pollers for background log records and watchdog events.
        self.after(150, self._poll_queues)
        logger.info("FIM Shield dashboard initialized successfully.")

    # ------------------------------------------------------------------
    # Styling & Layout
    # ------------------------------------------------------------------
    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure(
            "FIM.Treeview",
            background=BG_CARD,
            foreground=TEXT_PRIMARY,
            fieldbackground=BG_CARD,
            rowheight=29,
            borderwidth=0,
            font=(FONT_FAMILY, 9),
        )
        style.configure(
            "FIM.Treeview.Heading",
            background=TABLE_HEADER_BG,
            foreground=TEXT_SECONDARY,
            relief="flat",
            borderwidth=0,
            font=(FONT_FAMILY, 9, "bold"),
            padding=(8, 6),
        )
        style.map(
            "FIM.Treeview",
            background=[("selected", TABLE_SELECT_BG)],
            foreground=[("selected", "#FFFFFF")],
        )
        style.map(
            "FIM.Treeview.Heading",
            background=[("active", ACCENT_SLATE)],
            foreground=[("active", TEXT_PRIMARY)],
        )
        style.configure(
            "FIM.Vertical.TScrollbar",
            background=ACCENT_SLATE,
            troughcolor=BG_INPUT,
            bordercolor=BG_INPUT,
            arrowcolor=TEXT_SECONDARY,
        )

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Left Navigation Sidebar
        self.sidebar = ctk.CTkFrame(
            self, width=230, corner_radius=0, fg_color=BG_SIDEBAR, border_width=0
        )
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        self.sidebar.grid_rowconfigure(8, weight=1)

        brand_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand_frame.grid(row=0, column=0, padx=20, pady=(24, 22), sticky="ew")

        ctk.CTkLabel(
            brand_frame,
            text="SHIELD // FIM",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
            text_color=ACCENT_BLUE_HOVER,
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            brand_frame,
            text="File Integrity\nMonitor",
            font=ctk.CTkFont(family=FONT_FAMILY, size=20, weight="bold"),
            text_color=TEXT_PRIMARY,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        divider = ctk.CTkFrame(self.sidebar, height=1, fg_color=BORDER_COLOR)
        divider.grid(row=1, column=0, padx=18, pady=(0, 14), sticky="ew")

        nav_items = [
            ("Dashboard", "Overview & live status"),
            ("Alerts", "Security alert history"),
            ("Baseline", "SHA-256 baseline store"),
            ("Reports", "JSON & CSV scan exports"),
            ("Logs", "Application activity logs"),
        ]
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        for idx, (name, _hint) in enumerate(nav_items, start=2):
            btn = ctk.CTkButton(
                self.sidebar,
                text=f"  {name}",
                height=40,
                corner_radius=8,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
                fg_color="transparent",
                hover_color=ACCENT_SLATE,
                text_color=TEXT_SECONDARY,
                command=lambda n=name: self._select_view(n),
            )
            btn.grid(row=idx, column=0, padx=14, pady=3, sticky="ew")
            self._nav_buttons[name] = btn

        # Sidebar footer status card
        footer = ctk.CTkFrame(
            self.sidebar,
            fg_color=BG_INPUT,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        footer.grid(row=9, column=0, padx=14, pady=16, sticky="ew")

        ctk.CTkLabel(
            footer,
            text="REAL-TIME ENGINE",
            font=ctk.CTkFont(family=FONT_FAMILY, size=10, weight="bold"),
            text_color=TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 2))

        self.sidebar_monitor_label = ctk.CTkLabel(
            footer,
            text="● IDLE",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self.sidebar_monitor_label.pack(fill="x", padx=12, pady=(0, 6))

        ctk.CTkLabel(
            footer,
            text="SHA-256 • Watchdog • v1.0",
            font=ctk.CTkFont(family=FONT_FAMILY, size=10),
            text_color=TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(0, 10))

        # Main Content Area
        self.main_area = ctk.CTkFrame(self, fg_color=BG_MAIN, corner_radius=0)
        self.main_area.grid(row=0, column=1, sticky="nsew")
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(1, weight=1)

        # Persistent Top Header
        self.header = ctk.CTkFrame(
            self.main_area,
            height=74,
            fg_color=BG_SIDEBAR,
            corner_radius=0,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        self.header.grid(row=0, column=0, sticky="ew")
        self.header.grid_columnconfigure(0, weight=1)
        self.header.grid_propagate(False)

        header_left = ctk.CTkFrame(self.header, fg_color="transparent")
        header_left.grid(row=0, column=0, padx=24, pady=12, sticky="w")

        self.page_title_label = ctk.CTkLabel(
            header_left,
            text="Dashboard Overview",
            font=ctk.CTkFont(family=FONT_FAMILY, size=20, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        )
        self.page_title_label.pack(anchor="w")

        self.folder_subtitle_label = ctk.CTkLabel(
            header_left,
            text="Target Folder: monitored_files",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self.folder_subtitle_label.pack(anchor="w", pady=(2, 0))

        # Security Status Pill
        self.status_badge = ctk.CTkFrame(
            self.header,
            fg_color=BG_INPUT,
            corner_radius=20,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        self.status_badge.grid(row=0, column=1, padx=24, pady=18, sticky="e")

        self.status_dot_label = ctk.CTkLabel(
            self.status_badge,
            text="●  NO BASELINE",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            text_color=STATUS_WARNING,
            padx=16,
            pady=6,
        )
        self.status_dot_label.pack()

        # Stacked View Container
        self.content_container = ctk.CTkFrame(self.main_area, fg_color=BG_MAIN, corner_radius=0)
        self.content_container.grid(row=1, column=0, sticky="nsew", padx=20, pady=16)
        self.content_container.grid_columnconfigure(0, weight=1)
        self.content_container.grid_rowconfigure(0, weight=1)

        self._views: dict[str, ctk.CTkFrame] = {}
        self._build_dashboard_view()
        self._build_alerts_view()
        self._build_baseline_view()
        self._build_reports_view()
        self._build_logs_view()

    # ------------------------------------------------------------------
    # View 1: Dashboard Overview
    # ------------------------------------------------------------------
    def _build_dashboard_view(self) -> None:
        view = ctk.CTkFrame(self.content_container, fg_color="transparent")
        view.grid(row=0, column=0, sticky="nsew")
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(2, weight=3)
        view.grid_rowconfigure(3, weight=2)
        self._views["Dashboard"] = view

        # Action Toolbar
        toolbar = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 14))

        btn_specs = [
            ("Select Folder", self._on_select_folder, ACCENT_SLATE, ACCENT_SLATE_HOVER),
            ("Create Baseline", self._on_create_baseline, ACCENT_BLUE, ACCENT_BLUE_HOVER),
            ("Scan Now", self._on_scan_now, ACCENT_BLUE, ACCENT_BLUE_HOVER),
            ("Start Monitoring", self._on_start_monitoring, "#059669", "#10B981"),
            ("Stop Monitoring", self._on_stop_monitoring, "#B91C1C", "#DC2626"),
            ("Export Report", self._on_export_report, ACCENT_SLATE, ACCENT_SLATE_HOVER),
        ]
        self._action_buttons: dict[str, ctk.CTkButton] = {}
        for idx, (label, cmd, fg, hov) in enumerate(btn_specs):
            btn = ctk.CTkButton(
                toolbar,
                text=label,
                height=36,
                corner_radius=7,
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                fg_color=fg,
                hover_color=hov,
                text_color="#FFFFFF",
                command=cmd,
            )
            btn.pack(side="left", padx=(12 if idx == 0 else 6, 6), pady=12)
            self._action_buttons[label] = btn

        self.last_scan_label = ctk.CTkLabel(
            toolbar,
            text="Last scan: Never",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            text_color=TEXT_SECONDARY,
        )
        self.last_scan_label.pack(side="right", padx=14)

        # KPI Cards Row
        kpi_row = ctk.CTkFrame(view, fg_color="transparent")
        kpi_row.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        for col in range(4):
            kpi_row.grid_columnconfigure(col, weight=1, uniform="kpi")

        self._kpi_values: dict[str, ctk.CTkLabel] = {}
        kpi_specs = [
            ("total", "TOTAL MONITORED FILES", "0", ACCENT_BLUE_HOVER, "Indexed SHA-256 files"),
            ("modified", "MODIFIED FILES", "0", STATUS_ALERT, "Hash mismatch detected"),
            ("new", "NEW FILES", "0", STATUS_WARNING, "Untracked additions"),
            ("deleted", "DELETED FILES", "0", STATUS_ALERT, "Missing from baseline"),
        ]
        for col, (key, title, value, color, subtitle) in enumerate(kpi_specs):
            card = ctk.CTkFrame(
                kpi_row,
                fg_color=BG_CARD,
                corner_radius=10,
                border_width=1,
                border_color=BORDER_COLOR,
            )
            pad_left = 0 if col == 0 else 7
            pad_right = 0 if col == 3 else 7
            card.grid(row=0, column=col, sticky="ew", padx=(pad_left, pad_right))

            accent_bar = ctk.CTkFrame(card, height=3, fg_color=color, corner_radius=2)
            accent_bar.pack(fill="x", padx=16, pady=(12, 8))

            ctk.CTkLabel(
                card,
                text=title,
                font=ctk.CTkFont(family=FONT_FAMILY, size=10, weight="bold"),
                text_color=TEXT_SECONDARY,
                anchor="w",
            ).pack(fill="x", padx=16)

            val_lbl = ctk.CTkLabel(
                card,
                text=value,
                font=ctk.CTkFont(family=FONT_FAMILY, size=30, weight="bold"),
                text_color=TEXT_PRIMARY,
                anchor="w",
            )
            val_lbl.pack(fill="x", padx=16, pady=(2, 0))
            self._kpi_values[key] = val_lbl

            ctk.CTkLabel(
                card,
                text=subtitle,
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                text_color=TEXT_MUTED,
                anchor="w",
            ).pack(fill="x", padx=16, pady=(0, 12))

        # Recent Security Alerts Table Card
        alerts_card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        alerts_card.grid(row=2, column=0, sticky="nsew", pady=(0, 14))
        alerts_card.grid_columnconfigure(0, weight=1)
        alerts_card.grid_rowconfigure(1, weight=1)

        alerts_header = ctk.CTkFrame(alerts_card, fg_color="transparent")
        alerts_header.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 6))

        ctk.CTkLabel(
            alerts_header,
            text="Recent Security Alerts",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).pack(side="left")

        ctk.CTkButton(
            alerts_header,
            text="View All",
            width=82,
            height=26,
            corner_radius=6,
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            fg_color=ACCENT_SLATE,
            hover_color=ACCENT_SLATE_HOVER,
            command=lambda: self._select_view("Alerts"),
        ).pack(side="right")

        self.dashboard_alerts_tree = self._create_alerts_treeview(alerts_card, row=1)

        # Monitoring Activity Logs Card
        logs_card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        logs_card.grid(row=3, column=0, sticky="nsew")
        logs_card.grid_columnconfigure(0, weight=1)
        logs_card.grid_rowconfigure(1, weight=1)

        logs_header = ctk.CTkFrame(logs_card, fg_color="transparent")
        logs_header.grid(row=0, column=0, sticky="ew", padx=16, pady=(10, 4))

        ctk.CTkLabel(
            logs_header,
            text="Monitoring Activity Logs",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).pack(side="left")

        ctk.CTkLabel(
            logs_header,
            text="logs/fim.log",
            font=ctk.CTkFont(family=MONO_FONT, size=11),
            text_color=TEXT_MUTED,
        ).pack(side="right")

        self.dashboard_log_box = ctk.CTkTextbox(
            logs_card,
            fg_color=BG_INPUT,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=6,
            font=ctk.CTkFont(family=MONO_FONT, size=11),
            wrap="none",
        )
        self.dashboard_log_box.grid(row=1, column=0, sticky="nsew", padx=14, pady=(2, 12))
        self.dashboard_log_box.configure(state="disabled")

    def _create_alerts_treeview(self, parent: ctk.CTkFrame, row: int) -> ttk.Treeview:
        table_wrap = ctk.CTkFrame(parent, fg_color=BG_INPUT, corner_radius=6)
        table_wrap.grid(row=row, column=0, sticky="nsew", padx=14, pady=(2, 12))
        table_wrap.grid_columnconfigure(0, weight=1)
        table_wrap.grid_rowconfigure(0, weight=1)

        columns = ("timestamp", "event_type", "severity", "filename", "source", "details")
        tree = ttk.Treeview(
            table_wrap,
            columns=columns,
            show="headings",
            style="FIM.Treeview",
            selectmode="browse",
        )
        headings = [
            ("timestamp", "Timestamp", 145),
            ("event_type", "Event Type", 115),
            ("severity", "Severity", 80),
            ("filename", "File Name", 210),
            ("source", "Source", 85),
            ("details", "Details", 360),
        ]
        for col, text, width in headings:
            tree.heading(col, text=text, anchor="w")
            tree.column(col, width=width, minwidth=70, anchor="w", stretch=(col == "details"))

        tree.tag_configure("MODIFIED", foreground="#FCA5A5")
        tree.tag_configure("DELETED", foreground="#F87171")
        tree.tag_configure("CREATED", foreground="#FCD34D")
        tree.tag_configure("MOVED", foreground="#7DD3FC")
        tree.tag_configure("ACCESS_ERROR", foreground="#FDBA74")
        tree.tag_configure("BASELINE_CREATED", foreground="#6EE7B7")
        tree.tag_configure("BASELINE_UPDATED", foreground="#6EE7B7")

        v_scroll = ttk.Scrollbar(
            table_wrap, orient="vertical", command=tree.yview, style="FIM.Vertical.TScrollbar"
        )
        tree.configure(yscrollcommand=v_scroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        return tree

    # ------------------------------------------------------------------
    # View 2: Full Alert History
    # ------------------------------------------------------------------
    def _build_alerts_view(self) -> None:
        view = ctk.CTkFrame(self.content_container, fg_color="transparent")
        view.grid(row=0, column=0, sticky="nsew")
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        self._views["Alerts"] = view

        bar = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        ctk.CTkLabel(
            bar,
            text="Filter Event:",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            text_color=TEXT_SECONDARY,
        ).pack(side="left", padx=(14, 8), pady=12)

        self.alert_filter_var = tk.StringVar(value="ALL")
        self.alert_filter_menu = ctk.CTkOptionMenu(
            bar,
            variable=self.alert_filter_var,
            values=["ALL", "MODIFIED", "CREATED", "DELETED", "MOVED", "ACCESS_ERROR", "BASELINE_CREATED", "BASELINE_UPDATED"],
            fg_color=BG_INPUT,
            button_color=ACCENT_BLUE,
            button_hover_color=ACCENT_BLUE_HOVER,
            command=lambda _choice: self._refresh_alerts_tables(),
        )
        self.alert_filter_menu.pack(side="left", padx=4, pady=12)

        ctk.CTkButton(
            bar,
            text="Clear Alert History",
            height=34,
            fg_color="#7F1D1D",
            hover_color="#B91C1C",
            command=self._on_clear_alerts,
        ).pack(side="right", padx=14, pady=12)

        self.alert_count_label = ctk.CTkLabel(
            bar,
            text="0 alerts",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            text_color=TEXT_SECONDARY,
        )
        self.alert_count_label.pack(side="right", padx=10)

        card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Complete Security Alert History",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))

        self.full_alerts_tree = self._create_alerts_treeview(card, row=1)

    # ------------------------------------------------------------------
    # View 3: Baseline Manager
    # ------------------------------------------------------------------
    def _build_baseline_view(self) -> None:
        view = ctk.CTkFrame(self.content_container, fg_color="transparent")
        view.grid(row=0, column=0, sticky="nsew")
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        self._views["Baseline"] = view

        bar = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        ctk.CTkButton(
            bar,
            text="Create Initial Baseline",
            height=36,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            command=self._on_create_baseline,
        ).pack(side="left", padx=(14, 6), pady=12)

        ctk.CTkButton(
            bar,
            text="Authorize Baseline Update",
            height=36,
            fg_color="#B45309",
            hover_color="#D97706",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            command=self._on_update_baseline,
        ).pack(side="left", padx=6, pady=12)

        ctk.CTkButton(
            bar,
            text="Validate Baseline",
            height=36,
            fg_color=ACCENT_SLATE,
            hover_color=ACCENT_SLATE_HOVER,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            command=self._on_validate_baseline,
        ).pack(side="left", padx=6, pady=12)

        self.baseline_meta_label = ctk.CTkLabel(
            bar,
            text="No valid baseline loaded",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            text_color=TEXT_SECONDARY,
        )
        self.baseline_meta_label.pack(side="right", padx=14)

        card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Stored SHA-256 Baseline Entries (baseline.json)",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))

        wrap = ctk.CTkFrame(card, fg_color=BG_INPUT, corner_radius=6)
        wrap.grid(row=1, column=0, sticky="nsew", padx=14, pady=(2, 12))
        wrap.grid_columnconfigure(0, weight=1)
        wrap.grid_rowconfigure(0, weight=1)

        cols = ("path", "sha256", "size", "modified_time")
        self.baseline_tree = ttk.Treeview(wrap, columns=cols, show="headings", style="FIM.Treeview")
        for col, title, width in [
            ("path", "Relative File Path", 260),
            ("sha256", "SHA-256 Hash", 470),
            ("size", "Size (Bytes)", 100),
            ("modified_time", "Last Modified", 155),
        ]:
            self.baseline_tree.heading(col, text=title, anchor="w")
            self.baseline_tree.column(col, width=width, minwidth=80, anchor="w", stretch=(col == "sha256"))

        v_scroll = ttk.Scrollbar(
            wrap, orient="vertical", command=self.baseline_tree.yview, style="FIM.Vertical.TScrollbar"
        )
        self.baseline_tree.configure(yscrollcommand=v_scroll.set)
        self.baseline_tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")

    # ------------------------------------------------------------------
    # View 4: Reports Manager
    # ------------------------------------------------------------------
    def _build_reports_view(self) -> None:
        view = ctk.CTkFrame(self.content_container, fg_color="transparent")
        view.grid(row=0, column=0, sticky="nsew")
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        self._views["Reports"] = view

        bar = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        ctk.CTkButton(
            bar,
            text="Generate JSON & CSV Reports",
            height=36,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            command=self._on_export_report,
        ).pack(side="left", padx=(14, 6), pady=12)

        ctk.CTkButton(
            bar,
            text="Refresh List",
            height=36,
            fg_color=ACCENT_SLATE,
            hover_color=ACCENT_SLATE_HOVER,
            command=self._refresh_reports_list,
        ).pack(side="left", padx=6, pady=12)

        ctk.CTkButton(
            bar,
            text="Open Reports Folder",
            height=36,
            fg_color=ACCENT_SLATE,
            hover_color=ACCENT_SLATE_HOVER,
            command=self._on_open_reports_folder,
        ).pack(side="left", padx=6, pady=12)

        card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Generated Scan Reports (reports/)",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))

        wrap = ctk.CTkFrame(card, fg_color=BG_INPUT, corner_radius=6)
        wrap.grid(row=1, column=0, sticky="nsew", padx=14, pady=(2, 12))
        wrap.grid_columnconfigure(0, weight=1)
        wrap.grid_rowconfigure(0, weight=1)

        cols = ("name", "format", "size", "created")
        self.reports_tree = ttk.Treeview(wrap, columns=cols, show="headings", style="FIM.Treeview")
        for col, title, width in [
            ("name", "Report Filename", 380),
            ("format", "Format", 90),
            ("size", "Size (Bytes)", 120),
            ("created", "Generated At", 180),
        ]:
            self.reports_tree.heading(col, text=title, anchor="w")
            self.reports_tree.column(col, width=width, minwidth=80, anchor="w", stretch=(col == "name"))

        v_scroll = ttk.Scrollbar(
            wrap, orient="vertical", command=self.reports_tree.yview, style="FIM.Vertical.TScrollbar"
        )
        self.reports_tree.configure(yscrollcommand=v_scroll.set)
        self.reports_tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")

    # ------------------------------------------------------------------
    # View 5: Full Logs Viewer
    # ------------------------------------------------------------------
    def _build_logs_view(self) -> None:
        view = ctk.CTkFrame(self.content_container, fg_color="transparent")
        view.grid(row=0, column=0, sticky="nsew")
        view.grid_columnconfigure(0, weight=1)
        view.grid_rowconfigure(1, weight=1)
        self._views["Logs"] = view

        bar = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 12))

        ctk.CTkButton(
            bar,
            text="Reload Log File",
            height=34,
            fg_color=ACCENT_BLUE,
            hover_color=ACCENT_BLUE_HOVER,
            command=self._reload_full_log_view,
        ).pack(side="left", padx=(14, 6), pady=12)

        ctk.CTkButton(
            bar,
            text="Open Logs Folder",
            height=34,
            fg_color=ACCENT_SLATE,
            hover_color=ACCENT_SLATE_HOVER,
            command=lambda: self._open_directory(self.app_root / "logs"),
        ).pack(side="left", padx=6, pady=12)

        ctk.CTkLabel(
            bar,
            text="Log Path: logs/fim.log",
            font=ctk.CTkFont(family=MONO_FONT, size=11),
            text_color=TEXT_MUTED,
        ).pack(side="right", padx=14)

        card = ctk.CTkFrame(
            view,
            fg_color=BG_CARD,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(0, weight=1)

        self.full_log_box = ctk.CTkTextbox(
            card,
            fg_color=BG_INPUT,
            text_color=TEXT_PRIMARY,
            border_width=1,
            border_color=BORDER_COLOR,
            corner_radius=6,
            font=ctk.CTkFont(family=MONO_FONT, size=11),
            wrap="none",
        )
        self.full_log_box.grid(row=0, column=0, sticky="nsew", padx=14, pady=14)
        self.full_log_box.configure(state="disabled")

    # ------------------------------------------------------------------
    # State Initialization & Navigation
    # ------------------------------------------------------------------
    def _load_initial_state(self) -> None:
        baseline, message = self.baseline_manager.try_load()
        if baseline is not None:
            with self._baseline_lock:
                self._current_baseline = baseline
            saved_dir = self.baseline_manager.resolve_monitored_directory(baseline)
            if saved_dir.is_dir():
                self.selected_folder = saved_dir
            self._update_folder_label()
            self._update_kpi_cards(total=len(baseline["files"]), modified=0, new=0, deleted=0)
            self._set_security_status("SECURE", "BASELINE READY")
            logger.info("%s", message)
        else:
            self._update_folder_label()
            self._set_security_status("NO_BASELINE", "NO BASELINE")
            logger.info("No active baseline loaded yet: %s", message)

        self._refresh_baseline_table()
        self._refresh_alerts_tables()
        self._refresh_reports_list()
        self._update_monitoring_controls()

    def _select_view(self, view_name: str) -> None:
        self._current_view = view_name
        titles = {
            "Dashboard": "Dashboard Overview",
            "Alerts": "Security Alerts",
            "Baseline": "Baseline Management",
            "Reports": "Scan Reports",
            "Logs": "Activity Logs",
        }
        self.page_title_label.configure(text=titles.get(view_name, view_name))

        for name, frame in self._views.items():
            if name == view_name:
                frame.tkraise()

        for name, btn in self._nav_buttons.items():
            if name == view_name:
                btn.configure(fg_color=ACCENT_BLUE, text_color="#FFFFFF")
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_SECONDARY)

        if view_name == "Reports":
            self._refresh_reports_list()
        elif view_name == "Baseline":
            self._refresh_baseline_table()
        elif view_name == "Logs":
            self._reload_full_log_view()
        elif view_name == "Alerts":
            self._refresh_alerts_tables()

    def _get_baseline_copy(self) -> Optional[dict]:
        with self._baseline_lock:
            return self._current_baseline

    def _set_security_status(self, state: str, label_override: Optional[str] = None) -> None:
        mapping = {
            "SECURE": (STATUS_SECURE, "●  SECURE"),
            "ALERT": (STATUS_ALERT, "●  ALERT DETECTED"),
            "WARNING": (STATUS_WARNING, "●  WARNING"),
            "NO_BASELINE": (STATUS_WARNING, "●  NO BASELINE"),
        }
        color, default_text = mapping.get(state, (TEXT_SECONDARY, f"●  {state}"))
        display_text = f"●  {label_override}" if label_override else default_text
        self.status_dot_label.configure(text=display_text, text_color=color)
        self.status_badge.configure(border_color=color)

    def _update_folder_label(self) -> None:
        rel = to_relative_storage_path(self.selected_folder, self.app_root)
        self.folder_subtitle_label.configure(text=f"Target Folder: {rel}")

    def _update_kpi_cards(
        self, total: int, modified: int, new: int, deleted: int
    ) -> None:
        self._kpi_values["total"].configure(text=str(total))
        self._kpi_values["modified"].configure(text=str(modified))
        self._kpi_values["new"].configure(text=str(new))
        self._kpi_values["deleted"].configure(text=str(deleted))

    def _update_monitoring_controls(self) -> None:
        active = self.realtime_monitor.is_running
        if active:
            self.sidebar_monitor_label.configure(text="● ACTIVE", text_color=STATUS_SECURE)
            self._action_buttons["Start Monitoring"].configure(state="disabled")
            self._action_buttons["Stop Monitoring"].configure(state="normal")
        else:
            self.sidebar_monitor_label.configure(text="● IDLE", text_color=TEXT_SECONDARY)
            self._action_buttons["Start Monitoring"].configure(state="normal")
            self._action_buttons["Stop Monitoring"].configure(state="disabled")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        for label in ("Select Folder", "Create Baseline", "Scan Now", "Export Report"):
            self._action_buttons[label].configure(state=state)
        if not busy:
            self._update_monitoring_controls()

    # ------------------------------------------------------------------
    # Button Handlers & Workflows
    # ------------------------------------------------------------------
    def _on_select_folder(self) -> None:
        initial = str(self.selected_folder if self.selected_folder.is_dir() else self.app_root)
        chosen = filedialog.askdirectory(
            title="Select Folder to Monitor",
            initialdir=initial,
            mustexist=True,
        )
        if not chosen:
            return

        new_folder = Path(chosen).resolve()
        if self.realtime_monitor.is_running:
            self.realtime_monitor.stop()
            self._update_monitoring_controls()
            logger.info("Stopped active monitoring because target folder changed.")

        self.selected_folder = new_folder
        self._update_folder_label()
        rel = to_relative_storage_path(new_folder, self.app_root)
        logger.info("Selected monitoring directory: '%s'", rel)

        # Prompt awareness if selected folder differs from loaded baseline.
        baseline = self._get_baseline_copy()
        if baseline is not None:
            base_dir = self.baseline_manager.resolve_monitored_directory(baseline)
            if base_dir != new_folder:
                self._set_security_status("WARNING", "FOLDER CHANGED")
                messagebox.showinfo(
                    "Folder Changed",
                    "The selected folder differs from the stored baseline directory.\n"
                    "Click 'Create Baseline' (or authorize an update on the Baseline page) "
                    "to establish a trusted baseline for this folder.",
                )

    def _on_create_baseline(self) -> None:
        if self._busy:
            return
        if not self.selected_folder.is_dir():
            messagebox.showerror("Invalid Folder", "Please select a valid directory first.")
            return

        already_exists = self.baseline_manager.has_valid_baseline()
        if already_exists:
            confirmed = messagebox.askyesno(
                "Confirm Baseline Overwrite",
                "A valid baseline already exists in baseline.json.\n\n"
                "Do you explicitly authorize replacing it with a new baseline "
                "for the currently selected folder?\n\n"
                "Warning: Any unauthorized modifications currently on disk will be trusted "
                "if you proceed.",
                icon="warning",
            )
            if not confirmed:
                logger.info("Baseline creation cancelled by user.")
                return

        self._set_busy(True)
        folder = self.selected_folder

        def _worker() -> None:
            try:
                scan_result = scan_directory(folder, app_root=self.app_root)
                baseline = self.baseline_manager.create_baseline(
                    scan_result, allow_overwrite=already_exists
                )
                self._ui_queue.put(("baseline_saved", (baseline, scan_result, "BASELINE_CREATED")))
            except Exception as exc:
                self._ui_queue.put(("error", f"Failed to create baseline: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_baseline(self) -> None:
        if self._busy:
            return
        if not self.selected_folder.is_dir():
            messagebox.showerror("Invalid Folder", "Please select a valid directory first.")
            return

        confirmed = messagebox.askyesno(
            "Authorize Baseline Update",
            "Security Confirmation Required\n\n"
            "Updating the baseline will trust the current SHA-256 hashes of all files "
            "in the selected folder. Only proceed if you have verified that all recent "
            "changes are legitimate and authorized.\n\n"
            "Do you want to authorize this baseline update?",
            icon="warning",
        )
        if not confirmed:
            logger.info("Authorized baseline update declined by user.")
            return

        self._set_busy(True)
        folder = self.selected_folder

        def _worker() -> None:
            try:
                scan_result = scan_directory(folder, app_root=self.app_root)
                baseline = self.baseline_manager.update_baseline(scan_result, authorized=True)
                self._ui_queue.put(("baseline_saved", (baseline, scan_result, "BASELINE_UPDATED")))
            except Exception as exc:
                self._ui_queue.put(("error", f"Baseline update failed: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_validate_baseline(self) -> None:
        data, message = self.baseline_manager.try_load()
        if data is not None:
            with self._baseline_lock:
                self._current_baseline = data
            self._refresh_baseline_table()
            logger.info("Baseline validation passed: %s", message)
            messagebox.showinfo("Baseline Valid", message)
        else:
            logger.warning("Baseline validation failed: %s", message)
            messagebox.showwarning("Baseline Validation", message)

    def _on_scan_now(self) -> None:
        if self._busy:
            return
        if not self.selected_folder.is_dir():
            messagebox.showerror("Invalid Folder", "Please select a valid directory first.")
            return

        baseline, message = self.baseline_manager.try_load()
        if baseline is None:
            messagebox.showwarning(
                "Baseline Required",
                f"Cannot run integrity scan without a valid baseline.\n\nReason: {message}",
            )
            return

        with self._baseline_lock:
            self._current_baseline = baseline

        self._set_busy(True)
        folder = self.selected_folder

        def _worker() -> None:
            try:
                scan_result = scan_directory(folder, app_root=self.app_root)
                report = check_integrity(baseline, scan_result)
                self.alert_manager.record_integrity_report(report)
                self._ui_queue.put(("scan_done", report))
            except BaselineValidationError as exc:
                self._ui_queue.put(("error", f"Invalid baseline: {exc}"))
            except Exception as exc:
                self._ui_queue.put(("error", f"Scan failed: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_start_monitoring(self) -> None:
        if not self.selected_folder.is_dir():
            messagebox.showerror("Invalid Folder", "Please select a valid directory first.")
            return

        if not self.baseline_manager.has_valid_baseline():
            proceed = messagebox.askyesno(
                "No Baseline Loaded",
                "No valid baseline exists yet. Real-time events will still be logged, "
                "but hash comparisons require a baseline.\n\n"
                "Start monitoring anyway?",
            )
            if not proceed:
                return

        try:
            self.realtime_monitor.start(
                target_dir=self.selected_folder,
                app_root=self.app_root,
                baseline_provider=self._get_baseline_copy,
                alert_manager=self.alert_manager,
                on_event_callback=lambda alert: self._ui_queue.put(("realtime_alert", alert)),
            )
            self._update_monitoring_controls()
        except OSError as exc:
            logger.error("Could not start real-time monitoring: %s", exc)
            messagebox.showerror("Monitoring Error", f"Failed to start watcher:\n{exc}")

    def _on_stop_monitoring(self) -> None:
        self.realtime_monitor.stop()
        self._update_monitoring_controls()

    def _on_export_report(self) -> None:
        report = self.last_report
        if report is None:
            # Automatically run a fresh comparison if a baseline exists.
            baseline = self._get_baseline_copy()
            if baseline is None:
                messagebox.showinfo(
                    "Nothing to Export",
                    "Please create a baseline and run a scan before exporting reports.",
                )
                return
            try:
                scan_result = scan_directory(self.selected_folder, app_root=self.app_root)
                report = check_integrity(baseline, scan_result)
                self.last_report = report
            except Exception as exc:
                messagebox.showerror("Report Error", f"Could not generate report:\n{exc}")
                return

        try:
            json_path, csv_path = generate_reports(report, output_dir=self.app_root / "reports")
            self._refresh_reports_list()
            messagebox.showinfo(
                "Reports Exported",
                f"Reports generated successfully in reports/:\n\n"
                f"• {json_path.name}\n"
                f"• {csv_path.name}",
            )
        except OSError as exc:
            logger.error("Failed to export reports: %s", exc)
            messagebox.showerror("Export Error", f"Failed to write report files:\n{exc}")

    def _on_clear_alerts(self) -> None:
        confirmed = messagebox.askyesno(
            "Clear Alert History",
            "Are you sure you want to clear all stored security alerts?",
        )
        if not confirmed:
            return
        self.alert_manager.clear_history()
        self._refresh_alerts_tables()

    def _on_open_reports_folder(self) -> None:
        self._open_directory(self.app_root / "reports")

    def _open_directory(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        try:
            if sys.platform.startswith("win"):
                os.startfile(str(path))  # type: ignore[attr-defined]
            else:
                logger.info("Open folder requested: %s", path)
        except OSError as exc:
            messagebox.showerror("Error", f"Could not open folder:\n{exc}")

    # ------------------------------------------------------------------
    # Queue Polling & UI Refresh Helpers
    # ------------------------------------------------------------------
    def _poll_queues(self) -> None:
        # Drain log messages
        new_logs: list[str] = []
        while True:
            try:
                new_logs.append(self._log_queue.get_nowait())
            except queue.Empty:
                break
        if new_logs:
            self._append_log_lines(new_logs)

        # Drain worker/watchdog events
        while True:
            try:
                event_kind, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            self._handle_ui_event(event_kind, payload)

        self.after(150, self._poll_queues)

    def _handle_ui_event(self, kind: str, payload: object) -> None:
        if kind == "error":
            self._set_busy(False)
            message = str(payload)
            logger.error("%s", message)
            messagebox.showerror("Operation Failed", message)
            return

        if kind == "baseline_saved":
            baseline, scan_result, event_type = payload  # type: ignore[misc]
            with self._baseline_lock:
                self._current_baseline = baseline
            self.last_report = IntegrityReport(
                scan_time=scan_result.scanned_at,
                monitored_directory=scan_result.root_dir,
                total_files=len(scan_result.files),
                baseline_file_count=baseline["file_count"],
                unchanged_files=sorted(scan_result.files.keys()),
                errors=list(scan_result.errors),
                excluded_count=scan_result.excluded_count,
                status="WARNING" if scan_result.errors else "SECURE",
            )
            action_text = (
                "Initial baseline created"
                if event_type == "BASELINE_CREATED"
                else "Authorized baseline update completed"
            )
            self.alert_manager.add_alert(
                event_type=event_type,
                filename="baseline.json",
                details=f"{action_text} ({baseline['file_count']} files indexed)",
                source="SYSTEM",
                bypass_dedup=True,
            )
            self._update_kpi_cards(
                total=baseline["file_count"], modified=0, new=0, deleted=0
            )
            self._set_security_status("WARNING" if scan_result.errors else "SECURE")
            self.last_scan_label.configure(text=f"Baseline updated: {baseline['updated_at'].replace('T', ' ')}")
            self._refresh_baseline_table()
            self._refresh_alerts_tables()
            self._set_busy(False)
            return

        if kind == "scan_done":
            report = payload
            assert isinstance(report, IntegrityReport)
            self.last_report = report
            self._update_kpi_cards(
                total=report.total_files,
                modified=report.modified_count,
                new=report.new_count,
                deleted=report.deleted_count,
            )
            self._set_security_status(report.status)
            self.last_scan_label.configure(
                text=f"Last scan: {report.scan_time.replace('T', ' ')}"
            )
            self._refresh_alerts_tables()
            self._set_busy(False)
            return

        if kind == "realtime_alert":
            alert = payload
            assert isinstance(alert, SecurityAlert)
            if alert.event_type in {"MODIFIED", "DELETED", "CREATED", "MOVED"}:
                self._set_security_status("ALERT")
            self._refresh_alerts_tables()
            self._update_live_counters_from_alert(alert)

    def _update_live_counters_from_alert(self, alert: SecurityAlert) -> None:
        """Keep KPI counters responsive when watchdog detects live changes."""
        def _inc(key: str, delta: int) -> None:
            current = int(self._kpi_values[key].cget("text"))
            self._kpi_values[key].configure(text=str(max(0, current + delta)))

        if alert.event_type == "MODIFIED":
            _inc("modified", 1)
        elif alert.event_type == "CREATED":
            _inc("new", 1)
            _inc("total", 1)
        elif alert.event_type == "DELETED":
            _inc("deleted", 1)
            _inc("total", -1)

    def _append_log_lines(self, lines: list[str]) -> None:
        block = "\n".join(lines) + "\n"
        self.dashboard_log_box.configure(state="normal")
        self.dashboard_log_box.insert("end", block)
        # Cap visible lines in dashboard widget to keep UI fast.
        line_count = int(self.dashboard_log_box.index("end-1c").split(".")[0])
        if line_count > 300:
            self.dashboard_log_box.delete("1.0", f"{line_count - 250}.0")
        self.dashboard_log_box.see("end")
        self.dashboard_log_box.configure(state="disabled")

        if self._current_view == "Logs":
            self.full_log_box.configure(state="normal")
            self.full_log_box.insert("end", block)
            self.full_log_box.see("end")
            self.full_log_box.configure(state="disabled")

    def _reload_full_log_view(self) -> None:
        try:
            content = self.log_file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            content = "Log file is not available yet."
        self.full_log_box.configure(state="normal")
        self.full_log_box.delete("1.0", "end")
        self.full_log_box.insert("1.0", content)
        self.full_log_box.see("end")
        self.full_log_box.configure(state="disabled")

    def _refresh_alerts_tables(self) -> None:
        recent = self.alert_manager.get_alerts(limit=40, newest_first=True)
        self._populate_alert_tree(self.dashboard_alerts_tree, recent)

        filter_val = self.alert_filter_var.get()
        filtered = self.alert_manager.get_alerts(event_type=filter_val, newest_first=True)
        self._populate_alert_tree(self.full_alerts_tree, filtered)
        self.alert_count_label.configure(text=f"{len(filtered)} alert(s)")

    def _populate_alert_tree(self, tree: ttk.Treeview, alerts: list[SecurityAlert]) -> None:
        for item_id in tree.get_children():
            tree.delete(item_id)
        for alert in alerts:
            tree.insert(
                "",
                "end",
                values=(
                    alert.timestamp,
                    alert.event_type,
                    alert.severity,
                    alert.filename,
                    alert.source,
                    alert.details,
                ),
                tags=(alert.event_type,),
            )

    def _refresh_baseline_table(self) -> None:
        for item_id in self.baseline_tree.get_children():
            self.baseline_tree.delete(item_id)

        baseline = self._get_baseline_copy()
        if not baseline:
            self.baseline_meta_label.configure(text="No valid baseline loaded")
            return

        is_valid, _ = validate_baseline_data(baseline)
        if not is_valid:
            self.baseline_meta_label.configure(text="Baseline validation failed")
            return

        files = baseline.get("files", {})
        for rel_path in sorted(files.keys()):
            entry = files[rel_path]
            self.baseline_tree.insert(
                "",
                "end",
                values=(
                    rel_path,
                    entry.get("sha256", ""),
                    entry.get("size", ""),
                    str(entry.get("modified_time", "")).replace("T", " "),
                ),
            )
        updated = str(baseline.get("updated_at", "")).replace("T", " ")
        self.baseline_meta_label.configure(
            text=f"{len(files)} file(s) • Folder: {baseline.get('monitored_directory')} • Updated: {updated}"
        )

    def _refresh_reports_list(self) -> None:
        for item_id in self.reports_tree.get_children():
            self.reports_tree.delete(item_id)

        for report_path in list_reports(self.app_root / "reports"):
            try:
                stat = report_path.stat()
                created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stat.st_mtime))
                size_bytes = stat.st_size
            except OSError:
                continue
            self.reports_tree.insert(
                "",
                "end",
                values=(
                    report_path.name,
                    report_path.suffix.lstrip(".").upper(),
                    size_bytes,
                    created,
                ),
            )

    def _on_close(self) -> None:
        self.realtime_monitor.stop()
        logger.info("FIM Shield application closed cleanly.")
        self.destroy()


def main() -> None:
    """Launch the File Integrity Monitoring System desktop dashboard."""
    app = FIMDashboardApp()
    app.mainloop()


if __name__ == "__main__":
    main()
