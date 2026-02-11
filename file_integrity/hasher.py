"""
Hasher - Compute file hashes (MD5, SHA-1, SHA-256, SHA-512).
"""

import hashlib
from pathlib import Path
from typing import Optional, Union

SUPPORTED_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
DEFAULT_ALGORITHM = "sha256"
CHUNK_SIZE = 65536  # Read file in 64KB chunks (good for large files)


def compute_hash(data: bytes, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Compute hash of raw bytes."""
    algo = algorithm.lower()
    if algo not in SUPPORTED_ALGORITHMS:
        algo = DEFAULT_ALGORITHM
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def compute_file_hash(
    filepath: Union[str, Path],
    algorithm: str = DEFAULT_ALGORITHM,
) -> Optional[str]:
    """
    Compute hash of a file. Uses chunked reading for large files.
    Returns None if file cannot be read.
    """
    path = Path(filepath)
    if not path.exists() or not path.is_file():
        return None

    algo = algorithm.lower()
    if algo not in SUPPORTED_ALGORITHMS:
        algo = DEFAULT_ALGORITHM
    h = hashlib.new(algo)

    try:
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                h.update(chunk)
        return h.hexdigest()
    except (IOError, OSError):
        return None
