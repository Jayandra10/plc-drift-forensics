"""Configurable normalization of externally produced ICSpector output."""

from drift.adapters.base import SnapshotAdapter
from drift.adapters.codesys import CodesysAdapter
from drift.adapters.rockwell import RockwellAdapter
from drift.adapters.s7comm import S7CommAdapter

__all__ = ["SnapshotAdapter", "CodesysAdapter", "S7CommAdapter", "RockwellAdapter"]
