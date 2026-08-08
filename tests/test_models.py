from datetime import datetime, timezone
from uuid import UUID

import pytest
from pydantic import ValidationError

from drift.models import (
    POU,
    ControllerMetadata,
    IntegrityRecord,
    POUType,
    Protocol,
    Snapshot,
    SourceProvenance,
    Target,
    source_sha256,
)

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SNAPSHOT_ID = UUID("12345678-1234-4234-9234-123456789abc")


def make_snapshot(**updates: object) -> Snapshot:
    source = "PROGRAM Main\nEND_PROGRAM\n"
    values = {
        "snapshot_id": SNAPSHOT_ID,
        "captured_at": NOW,
        "captured_by": "lab-operator",
        "case_id": "CASE-001",
        "target": Target(ip_address="192.0.2.10", protocol=Protocol.CODESYS_V3),
        "source": SourceProvenance(analyzer_names=["logic"]),
        "program_organization_units": [
            POU(
                name="Main",
                pou_type=POUType.PROGRAM,
                source_text=source,
                source_sha256=source_sha256(source),
                size_bytes=len(source.encode()),
            )
        ],
        "tasks": [],
        "metadata": ControllerMetadata(total_pou_count=1, total_task_count=0),
        "integrity": IntegrityRecord(computed_at=NOW),
    }
    values.update(updates)
    return Snapshot.model_validate(values)


def test_canonical_serialization_is_byte_identical_across_mapping_order() -> None:
    first = make_snapshot()
    reversed_payload = dict(reversed(list(first.model_dump(mode="json").items())))
    second = Snapshot.model_validate(reversed_payload)
    assert first.to_canonical_json().encode() == second.to_canonical_json().encode()
    assert first.to_canonical_json().endswith("\n")
    assert "\r\n" not in first.to_canonical_json()


def test_canonical_round_trip_is_lossless() -> None:
    snapshot = make_snapshot().seal()
    assert Snapshot.model_validate_json(snapshot.to_canonical_json()) == snapshot
    assert snapshot.verify_integrity()


def test_integrity_detects_change() -> None:
    snapshot = make_snapshot().seal()
    changed = snapshot.model_copy(update={"captured_by": "someone-else"})
    assert not changed.verify_integrity()


def test_datetime_must_be_timezone_aware() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        make_snapshot(captured_at=datetime(2026, 1, 2))


def test_target_must_be_an_ip_address() -> None:
    with pytest.raises(ValidationError):
        Target(ip_address="plc.local", protocol=Protocol.CODESYS_V3)
