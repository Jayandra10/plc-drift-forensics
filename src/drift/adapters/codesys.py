"""CODESYS assumptions: operator mapping points to JSON/YAML metadata, POU, and task exports.

ICSpector layouts and field names are not asserted here. The bundled mapping describes a
reviewable starting hypothesis only; missing author/timestamp fields become warnings and None.
"""

from drift.adapters.base import MappedSnapshotAdapter


class CodesysAdapter(MappedSnapshotAdapter):
    """Prioritized CODESYS V3 normalizer using an editable evidence map."""

    mapping_filename = "codesys_mapping.yaml"
