"""Integrity verification engine comparing live scans against stored baselines.

Detects modified, newly created, deleted, and unchanged files using
constant-time SHA-256 comparisons while avoiding false deletions for files
that could not be read due to permission or OS errors.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from baseline_manager import BaselineValidationError, validate_baseline_data
from file_scanner import ScanResult
from hash_generator import compare_hashes

logger = logging.getLogger(__name__)


@dataclass
class IntegrityReport:
    """Detailed result of comparing a live directory scan with a baseline."""

    scan_time: str
    monitored_directory: str
    total_files: int
    baseline_file_count: int
    modified_files: list[dict[str, Any]] = field(default_factory=list)
    new_files: list[dict[str, Any]] = field(default_factory=list)
    deleted_files: list[dict[str, Any]] = field(default_factory=list)
    unchanged_files: list[str] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    excluded_count: int = 0
    status: str = "SECURE"

    @property
    def modified_count(self) -> int:
        return len(self.modified_files)

    @property
    def new_count(self) -> int:
        return len(self.new_files)

    @property
    def deleted_count(self) -> int:
        return len(self.deleted_files)

    @property
    def unchanged_count(self) -> int:
        return len(self.unchanged_files)

    @property
    def alert_count(self) -> int:
        return self.modified_count + self.new_count + self.deleted_count

    def to_dict(self) -> dict[str, Any]:
        """Serialize the integrity report into a JSON-friendly dictionary."""
        return {
            "scan_date": self.scan_time,
            "monitored_directory": self.monitored_directory,
            "security_status": self.status,
            "summary": {
                "total_files": self.total_files,
                "baseline_files": self.baseline_file_count,
                "unchanged_files": self.unchanged_count,
                "modified_files": self.modified_count,
                "new_files": self.new_count,
                "deleted_files": self.deleted_count,
                "error_count": len(self.errors),
                "excluded_count": self.excluded_count,
            },
            "modified_files": list(self.modified_files),
            "new_files": list(self.new_files),
            "deleted_files": list(self.deleted_files),
            "unchanged_files": list(self.unchanged_files),
            "errors": list(self.errors),
        }


def check_integrity(
    baseline_data: dict[str, Any],
    scan_result: ScanResult,
) -> IntegrityReport:
    """Compare ``scan_result`` against a validated ``baseline_data`` dictionary.

    Raises:
        BaselineValidationError: If ``baseline_data`` fails schema validation.
    """
    is_valid, message = validate_baseline_data(baseline_data)
    if not is_valid:
        raise BaselineValidationError(message)

    baseline_files: dict[str, dict[str, Any]] = baseline_data["files"]
    current_files: dict[str, dict[str, Any]] = scan_result.files

    # Avoid falsely classifying unreadable baseline files as deleted.
    error_paths = {err.get("path", "") for err in scan_result.errors}

    modified: list[dict[str, Any]] = []
    new_items: list[dict[str, Any]] = []
    deleted: list[dict[str, Any]] = []
    unchanged: list[str] = []

    all_paths = sorted(set(baseline_files.keys()) | set(current_files.keys()))
    for rel_path in all_paths:
        in_baseline = rel_path in baseline_files
        in_current = rel_path in current_files

        if in_baseline and in_current:
            base_entry = baseline_files[rel_path]
            curr_entry = current_files[rel_path]
            base_hash = str(base_entry["sha256"])
            curr_hash = str(curr_entry.get("sha256") or "")

            if not compare_hashes(base_hash, curr_hash):
                modified.append(
                    {
                        "path": rel_path,
                        "event_type": "MODIFIED",
                        "baseline_hash": base_hash,
                        "current_hash": curr_hash,
                        "size": curr_entry.get("size"),
                        "modified_time": curr_entry.get("modified_time"),
                    }
                )
            else:
                unchanged.append(rel_path)
        elif in_current and not in_baseline:
            curr_entry = current_files[rel_path]
            new_items.append(
                {
                    "path": rel_path,
                    "event_type": "CREATED",
                    "baseline_hash": None,
                    "current_hash": str(curr_entry.get("sha256") or ""),
                    "size": curr_entry.get("size"),
                    "modified_time": curr_entry.get("modified_time"),
                }
            )
        elif in_baseline and not in_current:
            if rel_path in error_paths:
                continue
            base_entry = baseline_files[rel_path]
            deleted.append(
                {
                    "path": rel_path,
                    "event_type": "DELETED",
                    "baseline_hash": str(base_entry["sha256"]),
                    "current_hash": None,
                    "size": base_entry.get("size"),
                    "modified_time": base_entry.get("modified_time"),
                }
            )

    if modified or deleted or new_items:
        status = "ALERT"
    elif scan_result.errors:
        status = "WARNING"
    else:
        status = "SECURE"

    report = IntegrityReport(
        scan_time=scan_result.scanned_at,
        monitored_directory=scan_result.root_dir,
        total_files=len(current_files),
        baseline_file_count=len(baseline_files),
        modified_files=modified,
        new_files=new_items,
        deleted_files=deleted,
        unchanged_files=unchanged,
        errors=list(scan_result.errors),
        excluded_count=scan_result.excluded_count,
        status=status,
    )

    logger.info(
        "Integrity check [%s]: total=%d, unchanged=%d, modified=%d, new=%d, deleted=%d, errors=%d",
        report.status,
        report.total_files,
        report.unchanged_count,
        report.modified_count,
        report.new_count,
        report.deleted_count,
        len(report.errors),
    )
    return report
