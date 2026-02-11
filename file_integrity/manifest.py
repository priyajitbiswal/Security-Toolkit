"""
Manifest - Create and verify file integrity baselines.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional, Union

from .hasher import compute_file_hash, DEFAULT_ALGORITHM


def create_manifest(
    directory: Union[str, Path],
    algorithm: str = DEFAULT_ALGORITHM,
    exclude_patterns: Optional[List[str]] = None,
) -> Dict:
    """
    Create a manifest of all files in directory with their hashes.
    Returns dict: { "algorithm": str, "files": { "relative_path": { "hash", "size" } } }
    """
    base = Path(directory).resolve()
    if not base.exists() or not base.is_dir():
        return {"algorithm": algorithm, "files": {}}

    exclude = exclude_patterns or ["__pycache__", ".git", ".gitignore"]
    files = {}

    for path in base.rglob("*"):
        if path.is_file():
            rel = path.relative_to(base)
            if any(part in exclude for part in rel.parts):
                continue
            hash_val = compute_file_hash(path, algorithm)
            if hash_val:
                files[str(rel)] = {
                    "hash": hash_val,
                    "size": path.stat().st_size,
                }

    return {"algorithm": algorithm, "files": files}


def verify_manifest(
    directory: Union[str, Path],
    manifest: Dict,
) -> Dict:
    """
    Verify files in directory against manifest.
    Returns: { "ok": bool, "matched": [], "changed": [], "added": [], "missing": [] }
    """
    base = Path(directory).resolve()
    if not base.exists():
        return {"ok": False, "matched": [], "changed": [], "added": [], "missing": []}

    algorithm = manifest.get("algorithm", DEFAULT_ALGORITHM)
    baseline = manifest.get("files", {})
    matched = []
    changed = []
    missing = []
    added = []

    for rel_path, info in baseline.items():
        full_path = base / rel_path
        if not full_path.exists():
            missing.append(rel_path)
            continue
        current_hash = compute_file_hash(full_path, algorithm)
        if current_hash == info["hash"]:
            matched.append(rel_path)
        else:
            changed.append({"path": rel_path, "expected": info["hash"], "actual": current_hash})

    exclude = ["__pycache__", ".git", "manifest.json"]
    for path in base.rglob("*"):
        if path.is_file():
            rel = path.relative_to(base)
            if any(part in exclude for part in rel.parts):
                continue
            rel_str = str(rel)
            if rel_str not in baseline:
                added.append(rel_str)

    return {
        "ok": len(changed) == 0 and len(missing) == 0,
        "matched": matched,
        "changed": changed,
        "added": added,
        "missing": missing,
    }


def save_manifest(manifest: Dict, path: Union[str, Path]) -> bool:
    """Save manifest to JSON file."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return True
    except (IOError, OSError):
        return False


def load_manifest(path: Union[str, Path]) -> Optional[Dict]:
    """Load manifest from JSON file."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (IOError, OSError, json.JSONDecodeError):
        return None
