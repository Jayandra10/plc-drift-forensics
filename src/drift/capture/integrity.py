"""Cryptographic verification for normalized snapshots and sorted raw bundles."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional, Tuple

from drift.models import Snapshot


def hash_raw_bundle(raw_dir: Path) -> str:
    """Hash path names and file hashes in sorted order to expose bundle changes."""
    rollup = hashlib.sha256()
    for path in sorted(
        item for item in raw_dir.rglob("*") if item.is_file() and not item.is_symlink()
    ):
        relative = path.relative_to(raw_dir).as_posix().encode("utf-8")
        file_hash = hashlib.sha256(path.read_bytes()).digest()
        rollup.update(len(relative).to_bytes(8, "big"))
        rollup.update(relative)
        rollup.update(file_hash)
    return rollup.hexdigest()


def verify_snapshot(snapshot: Snapshot) -> Tuple[bool, Optional[bool]]:
    """Verify normalized evidence and, when available, its referenced raw bundle."""
    normalized = snapshot.verify_integrity()
    expected = snapshot.integrity.raw_bundle_sha256
    raw_path = snapshot.source.raw_output_path
    if expected is None or raw_path is None:
        return normalized, None
    path = Path(raw_path)
    raw_valid = path.is_dir() and hash_raw_bundle(path) == expected
    return normalized, raw_valid
