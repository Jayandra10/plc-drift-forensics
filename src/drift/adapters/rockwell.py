"""Rockwell assumptions: operator mapping points to JSON/YAML project and task exports.

CIP paths, tags, and ICSpector analyzer filenames vary by version and remain external data.
The adapter never performs CIP communication and records missing extraction fields.
"""

from drift.adapters.base import MappedSnapshotAdapter


class RockwellAdapter(MappedSnapshotAdapter):
    """Graceful Rockwell CIP normalizer with configurable field locations."""

    mapping_filename = "rockwell_mapping.yaml"
