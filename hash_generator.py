"""SHA-256 cryptographic hash generation utilities for the FIM system.

All file reads are strictly read-only and processed in fixed-size chunks
so large files can be hashed safely with low memory overhead.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Read 64 KiB chunks to keep memory usage bounded for large files.
CHUNK_SIZE = 65_536

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def is_valid_sha256(digest: object) -> bool:
    """Return True if ``digest`` is a valid lowercase 64-character SHA-256 hex string."""
    return isinstance(digest, str) and bool(_SHA256_HEX_RE.match(digest))


def calculate_sha256(
    file_path: str | Path,
    chunk_size: int = CHUNK_SIZE,
) -> Optional[str]:
    """Calculate the SHA-256 hash of a file using streaming binary reads.

    Args:
        file_path: Path to the file to hash. Never modified or deleted.
        chunk_size: Number of bytes to read per chunk.

    Returns:
        Lowercase 64-character SHA-256 hex digest, or ``None`` if the file
        cannot be read (e.g., permission denied, removed, or locked).
    """
    path = Path(file_path)
    hasher = hashlib.sha256()

    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except PermissionError:
        logger.warning("Permission denied while hashing file: %s", path)
        return None
    except FileNotFoundError:
        logger.warning("File not found while hashing: %s", path)
        return None
    except IsADirectoryError:
        logger.warning("Expected a file but found a directory: %s", path)
        return None
    except OSError as exc:
        logger.warning("OS error while hashing '%s': %s", path, exc)
        return None


def compare_hashes(expected_hash: str, actual_hash: str) -> bool:
    """Safely compare two SHA-256 hex digests using constant-time comparison."""
    if not isinstance(expected_hash, str) or not isinstance(actual_hash, str):
        return False
    return hmac.compare_digest(expected_hash.lower(), actual_hash.lower())
