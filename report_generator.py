"""JSON and CSV security scan report generator for the FIM application."""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

from file_scanner import get_app_root
from integrity_checker import IntegrityReport

logger = logging.getLogger(__name__)

CSV_FIELDNAMES = [
    "scan_date",
    "monitored_directory",
    "security_status",
    "total_files",
    "modified_count",
    "new_count",
    "deleted_count",
    "unchanged_count",
    "event_type",
    "file_path",
    "baseline_sha256",
    "current_sha256",
    "size_bytes",
    "modified_time",
    "notes",
]


def _resolve_output_dir(output_dir: Optional[str | Path]) -> Path:
    base = (
        Path(output_dir).resolve()
        if output_dir is not None
        else (get_app_root() / "reports").resolve()
    )
    base.mkdir(parents=True, exist_ok=True)
    return base


def _build_report_filename(extension: str, timestamp: Optional[datetime] = None) -> str:
    stamp = (timestamp or datetime.now()).strftime("%Y%m%d_%H%M%S")
    return f"fim_report_{stamp}.{extension.lstrip('.')}"


def _unique_path(directory: Path, filename: str) -> Path:
    """Avoid overwriting an existing report created within the same second."""
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        next_candidate = directory / f"{stem}_{counter}{suffix}"
        if not next_candidate.exists():
            return next_candidate
        counter += 1


def generate_json_report(
    report: IntegrityReport,
    output_dir: Optional[str | Path] = None,
    filename: Optional[str] = None,
) -> Path:
    """Write a structured JSON integrity scan report to the reports directory."""
    target_dir = _resolve_output_dir(output_dir)
    name = filename or _build_report_filename("json")
    output_path = _unique_path(target_dir, name) if filename is None else (target_dir / name)

    payload = {
        "report_generated_at": datetime.now().isoformat(timespec="seconds"),
        **report.to_dict(),
    }

    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    logger.info("JSON scan report saved to '%s'.", output_path.name)
    return output_path


def generate_csv_report(
    report: IntegrityReport,
    output_dir: Optional[str | Path] = None,
    filename: Optional[str] = None,
) -> Path:
    """Write a flat tabular CSV integrity scan report to the reports directory."""
    target_dir = _resolve_output_dir(output_dir)
    name = filename or _build_report_filename("csv")
    output_path = _unique_path(target_dir, name) if filename is None else (target_dir / name)

    common = {
        "scan_date": report.scan_time,
        "monitored_directory": report.monitored_directory,
        "security_status": report.status,
        "total_files": report.total_files,
        "modified_count": report.modified_count,
        "new_count": report.new_count,
        "deleted_count": report.deleted_count,
        "unchanged_count": report.unchanged_count,
    }

    rows: list[dict[str, object]] = []

    for item in report.modified_files:
        rows.append(
            {
                **common,
                "event_type": "MODIFIED",
                "file_path": item["path"],
                "baseline_sha256": item.get("baseline_hash") or "",
                "current_sha256": item.get("current_hash") or "",
                "size_bytes": item.get("size") if item.get("size") is not None else "",
                "modified_time": item.get("modified_time") or "",
                "notes": "File hash differs from baseline",
            }
        )

    for item in report.new_files:
        rows.append(
            {
                **common,
                "event_type": "CREATED",
                "file_path": item["path"],
                "baseline_sha256": "",
                "current_sha256": item.get("current_hash") or "",
                "size_bytes": item.get("size") if item.get("size") is not None else "",
                "modified_time": item.get("modified_time") or "",
                "notes": "New file not present in baseline",
            }
        )

    for item in report.deleted_files:
        rows.append(
            {
                **common,
                "event_type": "DELETED",
                "file_path": item["path"],
                "baseline_sha256": item.get("baseline_hash") or "",
                "current_sha256": "",
                "size_bytes": item.get("size") if item.get("size") is not None else "",
                "modified_time": item.get("modified_time") or "",
                "notes": "Baseline file is missing from monitored directory",
            }
        )

    for rel_path in report.unchanged_files:
        rows.append(
            {
                **common,
                "event_type": "UNCHANGED",
                "file_path": rel_path,
                "baseline_sha256": "",
                "current_sha256": "",
                "size_bytes": "",
                "modified_time": "",
                "notes": "Matches baseline SHA-256 hash",
            }
        )

    for err in report.errors:
        rows.append(
            {
                **common,
                "event_type": "ACCESS_ERROR",
                "file_path": err.get("path", ""),
                "baseline_sha256": "",
                "current_sha256": "",
                "size_bytes": "",
                "modified_time": "",
                "notes": err.get("error", ""),
            }
        )

    if not rows:
        rows.append(
            {
                **common,
                "event_type": "SUMMARY",
                "file_path": "",
                "baseline_sha256": "",
                "current_sha256": "",
                "size_bytes": "",
                "modified_time": "",
                "notes": "No files detected in monitored directory",
            }
        )

    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    logger.info("CSV scan report saved to '%s'.", output_path.name)
    return output_path


def generate_reports(
    report: IntegrityReport,
    output_dir: Optional[str | Path] = None,
) -> tuple[Path, Path]:
    """Generate both JSON and CSV reports with a matching timestamp."""
    stamp = datetime.now()
    json_path = generate_json_report(
        report, output_dir=output_dir, filename=_build_report_filename("json", stamp)
    )
    csv_path = generate_csv_report(
        report, output_dir=output_dir, filename=_build_report_filename("csv", stamp)
    )
    return json_path, csv_path


def list_reports(output_dir: Optional[str | Path] = None) -> list[Path]:
    """Return existing JSON and CSV reports sorted newest first."""
    target_dir = _resolve_output_dir(output_dir)
    files = [
        path
        for path in target_dir.iterdir()
        if path.is_file() and path.suffix.lower() in {".json", ".csv"}
    ]
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return files
