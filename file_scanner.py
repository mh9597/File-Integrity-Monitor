"""Safe recursive directory scanner for the File Integrity Monitoring System.

Scans a target directory without modifying any files, computes SHA-256 hashes
for accessible files, handles permission/IO errors gracefully, and excludes
the application's own baseline, reports, and logs unless explicitly selected.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

from hash_generator import calculate_sha256

logger = logging.getLogger(__name__)

# Application artifacts excluded automatically when scanning the project tree.
DEFAULT_EXCLUDED_FILES = frozenset({"baseline.json", "baseline.json.tmp"})
DEFAULT_EXCLUDED_DIRS = frozenset({"reports", "logs"})


@dataclass
class ScanResult:
    """Structured outcome of a directory integrity scan."""

    root_dir: str
    scanned_at: str
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    excluded_count: int = 0


def get_app_root() -> Path:
    """Return the resolved directory containing the FIM application modules."""
    return Path(__file__).resolve().parent


def to_relative_storage_path(path: Path, base_dir: Path) -> str:
    """Format a path relative to ``base_dir`` when possible, using POSIX slashes."""
    resolved_path = path.resolve()
    resolved_base = base_dir.resolve()
    try:
        return resolved_path.relative_to(resolved_base).as_posix()
    except ValueError:
        return resolved_path.as_posix()


def build_exclusion_paths(
    app_root: Optional[Path] = None,
    monitored_root: Optional[Path] = None,
    extra_exclusions: Iterable[str | Path] = (),
) -> set[Path]:
    """Build normalized paths to exclude from monitoring.

    If the user explicitly selects ``reports/`` or ``logs/`` (or a subdirectory
    inside them) as ``monitored_root``, that directory is NOT excluded.
    """
    base = (app_root or get_app_root()).resolve()
    target = monitored_root.resolve() if monitored_root is not None else None

    candidates: set[Path] = {
        (base / name).resolve() for name in DEFAULT_EXCLUDED_FILES
    }
    candidates.update((base / name).resolve() for name in DEFAULT_EXCLUDED_DIRS)
    candidates.update(Path(item).resolve() for item in extra_exclusions)

    if target is None:
        return candidates

    filtered: set[Path] = set()
    for candidate in candidates:
        # Respect explicit user selection of an excluded folder (or child of it).
        if target == candidate or _is_subpath(target, candidate):
            continue
        filtered.add(candidate)
    return filtered


def _is_subpath(path: Path, parent: Path) -> bool:
    """Return True if ``path`` is located inside ``parent`` (case-safe on Windows)."""
    norm_path = os.path.normcase(os.path.normpath(str(path)))
    norm_parent = os.path.normcase(os.path.normpath(str(parent)))
    try:
        return os.path.commonpath([norm_path, norm_parent]) == norm_parent
    except ValueError:
        return False


def is_path_excluded(
    candidate_path: str | Path,
    excluded_paths: set[Path],
) -> bool:
    """Return True if ``candidate_path`` matches or resides inside an excluded path."""
    try:
        resolved = Path(candidate_path).resolve()
    except OSError:
        resolved = Path(os.path.abspath(str(candidate_path)))

    norm_candidate = os.path.normcase(os.path.normpath(str(resolved)))
    for excluded in excluded_paths:
        norm_excluded = os.path.normcase(os.path.normpath(str(excluded)))
        if norm_candidate == norm_excluded:
            return True
        if _is_subpath(resolved, excluded):
            return True
    return False


def _format_file_timestamp(epoch_seconds: float) -> str:
    """Convert an epoch timestamp to a readable ISO-8601 local timestamp."""
    return datetime.fromtimestamp(epoch_seconds).isoformat(timespec="seconds")


def scan_directory(
    target_dir: str | Path,
    app_root: Optional[Path] = None,
    extra_exclusions: Iterable[str | Path] = (),
    hash_files: bool = True,
) -> ScanResult:
    """Recursively scan ``target_dir`` and gather SHA-256 hashes and metadata.

    Symlinks are never followed to avoid infinite recursion or escaping the
    monitored directory boundary. Permission errors are logged and captured in
    ``ScanResult.errors`` rather than aborting the scan.
    """
    base_app_root = (app_root or get_app_root()).resolve()
    root_path = Path(target_dir).resolve()
    scanned_at = datetime.now().isoformat(timespec="seconds")

    result = ScanResult(
        root_dir=to_relative_storage_path(root_path, base_app_root),
        scanned_at=scanned_at,
    )

    if not root_path.exists():
        message = f"Directory does not exist: {root_path}"
        logger.error(message)
        result.errors.append({"path": result.root_dir, "error": message})
        return result

    if not root_path.is_dir():
        message = f"Selected path is not a directory: {root_path}"
        logger.error(message)
        result.errors.append({"path": result.root_dir, "error": message})
        return result

    excluded_paths = build_exclusion_paths(
        app_root=base_app_root,
        monitored_root=root_path,
        extra_exclusions=extra_exclusions,
    )

    def _on_walk_error(exc: OSError) -> None:
        err_path = Path(exc.filename) if exc.filename else root_path
        rel = to_relative_storage_path(err_path, root_path)
        logger.warning("Cannot access directory '%s': %s", err_path, exc)
        result.errors.append({"path": rel, "error": str(exc)})

    for dirpath, dirnames, filenames in os.walk(
        root_path, topdown=True, onerror=_on_walk_error, followlinks=False
    ):
        current_dir = Path(dirpath)

        # Prune excluded directories and symlinks in-place so os.walk skips them.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            full_dir = current_dir / dirname
            if full_dir.is_symlink():
                result.excluded_count += 1
                continue
            if is_path_excluded(full_dir, excluded_paths):
                result.excluded_count += 1
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            full_file = current_dir / filename
            if full_file.is_symlink():
                result.excluded_count += 1
                continue
            if is_path_excluded(full_file, excluded_paths):
                result.excluded_count += 1
                continue

            rel_path = full_file.relative_to(root_path).as_posix()

            try:
                stat_info = full_file.stat()
            except PermissionError as exc:
                logger.warning("Permission denied reading metadata for '%s': %s", full_file, exc)
                result.errors.append({"path": rel_path, "error": f"Permission denied: {exc}"})
                continue
            except OSError as exc:
                logger.warning("Error reading metadata for '%s': %s", full_file, exc)
                result.errors.append({"path": rel_path, "error": str(exc)})
                continue

            digest: Optional[str] = None
            if hash_files:
                digest = calculate_sha256(full_file)
                if digest is None:
                    result.errors.append(
                        {"path": rel_path, "error": "Unable to read file content for SHA-256 hashing"}
                    )
                    continue

            result.files[rel_path] = {
                "sha256": digest,
                "size": int(stat_info.st_size),
                "modified_time": _format_file_timestamp(stat_info.st_mtime),
            }

    logger.info(
        "Scan completed for '%s': %d files indexed, %d errors, %d excluded.",
        result.root_dir,
        len(result.files),
        len(result.errors),
        result.excluded_count,
    )
    return result
