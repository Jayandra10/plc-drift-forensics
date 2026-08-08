"""S7 assumptions: operator mapping points to normalized JSON/YAML analyzer exports.

No Siemens rack, slot, block-file name, or ICSpector analyzer key is hard-coded. Operators
must update the bundled map after observing output from their authorized lab version.
"""

from drift.adapters.base import MappedSnapshotAdapter


class S7CommAdapter(MappedSnapshotAdapter):
    """Graceful S7Comm normalizer with no protocol implementation."""

    mapping_filename = "s7comm_mapping.yaml"
