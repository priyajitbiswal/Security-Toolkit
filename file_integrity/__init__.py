"""
File Integrity Checker module.

Create baselines, verify file hashes, detect changes.
"""

from .hasher import compute_hash, compute_file_hash
from .manifest import create_manifest, verify_manifest

__all__ = [
    "compute_hash",
    "compute_file_hash",
    "create_manifest",
    "verify_manifest",
]
