"""Baseline storage, validation, and authorized update management for FIM.

Baselines store relative POSIX file paths and SHA-256 cryptographic hashes in
JSON format using atomic writes so an interruption never corrupts the file.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from file_scanner import ScanResult, get_app_root
from hash_generator import is_valid_sha256

logger = logging.getLogger(__name__)

BASELINE_VERSION = "1.0"
HASH_ALGORITHM = "SHA-256"
DEFAULT_BASELINE_FILENAME = "baseline.json"


class BaselineValidationError(ValueError):
    """Raised when a baseline JSON document fails integrity or schema checks."""


def _is_safe_relative_path(path_value: object) -> bool:
    """Reject empty, absolute, drive-qualified, or traversal (``..``) paths."""
    if not isinstance(path_value, str) or not path_value.strip():
        return False
    if "\\" in path_value:
        return False
    # Reject Windows drive letters like "C:/..."
    if len(path_value) >= 2 and path_value[1] == ":" and path_value[0].isalpha():
        return False
    pure = PurePosixPath(path_value)
    if pure.is_absolute():
        return False
    if ".." in pure.parts:
        return False
    return True


def validate_baseline_data(data: object) -> tuple[bool, str]:
    """Validate the structure and cryptographic hash entries of a baseline object.

    Returns:
        A ``(is_valid, message)`` tuple.
    """
    if not isinstance(data, dict):
        return False, "Baseline data must be a JSON object."

    if not data:
        return False, "Baseline is empty. Create an initial baseline first."

    required_keys = {"version", "algorithm", "monitored_directory", "files"}
    missing = sorted(required_keys - set(data.keys()))
    if missing:
        return False, f"Baseline is missing required field(s): {', '.join(missing)}."

    if data.get("algorithm") != HASH_ALGORITHM:
        return False, f"Unsupported hash algorithm: {data.get('algorithm')!r}. Expected {HASH_ALGORITHM}."

    if not isinstance(data.get("monitored_directory"), str) or not data["monitored_directory"].strip():
        return False, "Baseline 'monitored_directory' must be a non-empty string."

    files = data.get("files")
    if not isinstance(files, dict):
        return False, "Baseline 'files' field must be an object mapping paths to hashes."

    for rel_path, entry in files.items():
        if not _is_safe_relative_path(rel_path):
            return False, f"Invalid relative file path in baseline: {rel_path!r}."
        if not isinstance(entry, dict):
            return False, f"Baseline entry for '{rel_path}' must be an object."
        if not is_valid_sha256(entry.get("sha256")):
            return False, f"Invalid SHA-256 hash for '{rel_path}'."
        size = entry.get("size")
        if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size < 0):
            return False, f"Invalid file size for '{rel_path}'."

    return True, f"Baseline is valid ({len(files)} file(s) tracked)."


class BaselineManager:
    """Manages loading, validating, creating, and authorizing updates to ``baseline.json``."""

    def __init__(self, baseline_path: Optional[str | Path] = None) -> None:
        self.app_root = get_app_root()
        self.baseline_path = (
            Path(baseline_path).resolve()
            if baseline_path is not None
            else (self.app_root / DEFAULT_BASELINE_FILENAME).resolve()
        )

    def exists(self) -> bool:
        """Return True if the baseline file exists on disk."""
        return self.baseline_path.is_file()

    def load(self, validate: bool = True) -> dict[str, Any]:
        """Load baseline data from disk, optionally validating its schema."""
        if not self.exists():
            raise FileNotFoundError(f"Baseline file not found: {self.baseline_path}")

        try:
            raw_text = self.baseline_path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise BaselineValidationError(f"Baseline JSON is corrupted: {exc}") from exc
        except OSError as exc:
            raise BaselineValidationError(f"Unable to read baseline file: {exc}") from exc

        if validate:
            is_valid, message = validate_baseline_data(data)
            if not is_valid:
                raise BaselineValidationError(message)

        return data

    def try_load(self) -> tuple[Optional[dict[str, Any]], str]:
        """Load and validate the baseline safely without raising exceptions."""
        try:
            data = self.load(validate=True)
            return data, f"Loaded valid baseline ({len(data['files'])} files)."
        except (FileNotFoundError, BaselineValidationError) as exc:
            return None, str(exc)

    def has_valid_baseline(self) -> bool:
        """Return True if a readable, schema-valid baseline is present."""
        data, _ = self.try_load()
        return data is not None

    def resolve_monitored_directory(self, baseline_data: dict[str, Any]) -> Path:
        """Resolve the stored ``monitored_directory`` relative to the app root."""
        raw_dir = baseline_data.get("monitored_directory", "")
        candidate = Path(raw_dir)
        if candidate.is_absolute():
            return candidate.resolve()
        return (self.app_root / candidate).resolve()

    def save_atomic(self, data: dict[str, Any]) -> None:
        """Validate and atomically write baseline JSON to disk."""
        is_valid, message = validate_baseline_data(data)
        if not is_valid:
            raise BaselineValidationError(f"Refusing to save invalid baseline: {message}")

        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.baseline_path.with_suffix(f"{self.baseline_path.suffix}.tmp")
        serialized = json.dumps(data, indent=2, sort_keys=False)

        try:
            with temp_path.open("w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.baseline_path)
        except OSError:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise

    def build_baseline_from_scan(
        self,
        scan_result: ScanResult,
        existing_created_at: Optional[str] = None,
    ) -> dict[str, Any]:
        """Construct a validated baseline dictionary from a ``ScanResult``."""
        now = datetime.now().isoformat(timespec="seconds")
        files_payload: dict[str, dict[str, Any]] = {}
        for rel_path in sorted(scan_result.files.keys()):
            entry = scan_result.files[rel_path]
            digest = entry.get("sha256")
            if not is_valid_sha256(digest):
                continue
            files_payload[rel_path] = {
                "sha256": digest,
                "size": int(entry.get("size", 0)),
                "modified_time": entry.get("modified_time", now),
            }

        return {
            "version": BASELINE_VERSION,
            "algorithm": HASH_ALGORITHM,
            "created_at": existing_created_at or now,
            "updated_at": now,
            "monitored_directory": scan_result.root_dir,
            "file_count": len(files_payload),
            "files": files_payload,
        }

    def create_baseline(
        self,
        scan_result: ScanResult,
        allow_overwrite: bool = False,
    ) -> dict[str, Any]:
        """Create and persist a baseline from ``scan_result``.

        Refuses to overwrite an already-valid baseline unless
        ``allow_overwrite=True`` is explicitly passed after user confirmation.
        """
        if self.has_valid_baseline() and not allow_overwrite:
            raise PermissionError(
                "A valid baseline already exists. Explicit user confirmation is required to overwrite it."
            )

        data = self.build_baseline_from_scan(scan_result)
        self.save_atomic(data)
        logger.info(
            "Baseline created for '%s' with %d files at '%s'.",
            data["monitored_directory"],
            data["file_count"],
            self.baseline_path.name,
        )
        return data

    def update_baseline(
        self,
        scan_result: ScanResult,
        authorized: bool = False,
    ) -> dict[str, Any]:
        """Perform an authorized update of the existing baseline.

        Raises ``PermissionError`` unless ``authorized=True`` is supplied.
        """
        if not authorized:
            raise PermissionError(
                "Baseline update blocked: explicit user authorization is required."
            )

        existing_created_at: Optional[str] = None
        if self.has_valid_baseline():
            try:
                existing = self.load(validate=True)
                existing_created_at = existing.get("created_at")
            except (FileNotFoundError, BaselineValidationError):
                existing_created_at = None

        data = self.build_baseline_from_scan(
            scan_result, existing_created_at=existing_created_at
        )
        self.save_atomic(data)
        logger.info(
            "Authorized baseline update completed for '%s' (%d files).",
            data["monitored_directory"],
            data["file_count"],
        )
        return data
