"""Vendor-neutral evidence models and canonical serialization primitives."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    """Reject unknown evidence fields so schema drift is always visible."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Protocol(str, Enum):
    CODESYS_V3 = "codesys_v3"
    S7COMM = "s7comm"
    ROCKWELL_CIP = "rockwell_cip"


class POUType(str, Enum):
    PROGRAM = "program"
    FUNCTION_BLOCK = "function_block"
    FUNCTION = "function"
    DATA_BLOCK = "data_block"
    UNKNOWN = "unknown"


class Language(str, Enum):
    ST = "st"
    IL = "il"
    LD = "ld"
    FBD = "fbd"
    SFC = "sfc"
    STL = "stl"
    UNKNOWN = "unknown"


class TaskType(str, Enum):
    CYCLIC = "cyclic"
    EVENT = "event"
    FREEWHEELING = "freewheeling"
    STATUS = "status"
    INTERRUPT = "interrupt"
    UNKNOWN = "unknown"


class NetworkReferenceKind(str, Enum):
    PORT = "port"
    IP = "ip"
    LIBRARY = "library"
    SOCKET_CALL = "socket_call"


class Target(StrictModel):
    ip_address: str
    protocol: Protocol
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    vendor: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    rack: Optional[int] = Field(default=None, ge=0)
    slot: Optional[int] = Field(default=None, ge=0)

    @field_validator("ip_address")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        """Reject hostnames because capture targets must be explicitly enumerated IPs."""
        return str(ipaddress.ip_address(value))


class SourceProvenance(StrictModel):
    tool: str = "icspector"
    tool_version: Optional[str] = None
    plugin_name: Optional[str] = None
    analyzer_names: List[str] = Field(default_factory=list)
    raw_output_path: Optional[str] = None
    command_line: List[str] = Field(default_factory=list)
    command_lines: List[List[str]] = Field(default_factory=list)
    capture_duration_seconds: Optional[float] = Field(default=None, ge=0)


class NetworkReference(StrictModel):
    kind: NetworkReferenceKind
    value: str
    context: str


class POU(StrictModel):
    name: str
    pou_type: POUType = POUType.UNKNOWN
    language: Language = Language.UNKNOWN
    source_text: Optional[str] = None
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)
    author: Optional[str] = None
    created_at: Optional[datetime] = None
    modified_at: Optional[datetime] = None
    version: Optional[str] = None
    called_pous: List[str] = Field(default_factory=list)
    network_references: List[NetworkReference] = Field(default_factory=list)
    raw_attributes: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("created_at", "modified_at")
    @classmethod
    def normalize_optional_datetime(cls, value: Optional[datetime]) -> Optional[datetime]:
        """Normalize evidence times to UTC and reject ambiguous naive timestamps."""
        if value is None:
            return None
        return _utc(value)


class Task(StrictModel):
    name: str
    task_type: TaskType = TaskType.UNKNOWN
    interval_ms: Optional[int] = Field(default=None, ge=0)
    priority: Optional[int] = Field(default=None, ge=0)
    watchdog_ms: Optional[int] = Field(default=None, ge=0)
    assigned_pous: List[str] = Field(default_factory=list)
    raw_attributes: Dict[str, Any] = Field(default_factory=dict)


class ControllerMetadata(StrictModel):
    project_name: Optional[str] = None
    project_version: Optional[str] = None
    last_download_at: Optional[datetime] = None
    total_pou_count: int = Field(ge=0)
    total_task_count: int = Field(ge=0)
    raw_attributes: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("last_download_at")
    @classmethod
    def normalize_optional_datetime(cls, value: Optional[datetime]) -> Optional[datetime]:
        """Keep controller timestamps comparable across capture systems."""
        if value is None:
            return None
        return _utc(value)


class IntegrityRecord(StrictModel):
    snapshot_sha256: str = Field(default="0" * 64, pattern=r"^[0-9a-f]{64}$")
    raw_bundle_sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    computed_at: datetime

    @field_validator("computed_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        """Make integrity timestamps portable and canonical."""
        return _utc(value)


class Snapshot(StrictModel):
    snapshot_id: UUID = Field(default_factory=uuid4)
    captured_at: datetime
    captured_by: str
    case_id: Optional[str] = None
    target: Target
    source: SourceProvenance
    program_organization_units: List[POU] = Field(default_factory=list)
    tasks: List[Task] = Field(default_factory=list)
    metadata: ControllerMetadata
    integrity: IntegrityRecord
    adapter_warnings: List[str] = Field(default_factory=list)

    @field_validator("snapshot_id")
    @classmethod
    def require_uuid4(cls, value: UUID) -> UUID:
        """Ensure identifiers have the random UUID version promised by the schema."""
        if value.version != 4:
            raise ValueError("snapshot_id must be a UUID4")
        return value

    @field_validator("captured_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        """Reject ambiguous capture times and normalize valid values to UTC."""
        return _utc(value)

    def to_canonical_json(self) -> str:
        """Produce stable evidence bytes independent of mapping insertion order."""
        payload = self.model_dump(mode="json")
        return _canonical_json(payload)

    def integrity_payload_json(self) -> str:
        """Serialize the evidence while excluding the self-referential snapshot hash."""
        payload = self.model_dump(mode="json")
        del payload["integrity"]["snapshot_sha256"]
        return _canonical_json(payload)

    def compute_snapshot_sha256(self) -> str:
        """Hash exactly the canonical non-self-referential evidence payload."""
        return hashlib.sha256(self.integrity_payload_json().encode("utf-8")).hexdigest()

    def seal(self) -> Snapshot:
        """Return an immutable-style copy carrying the current evidence hash."""
        return self.model_copy(
            update={
                "integrity": self.integrity.model_copy(
                    update={"snapshot_sha256": self.compute_snapshot_sha256()}
                )
            },
            deep=True,
        )

    def verify_integrity(self) -> bool:
        """Detect any normalized evidence change after sealing."""
        return self.integrity.snapshot_sha256 == self.compute_snapshot_sha256()


def source_sha256(source_text: str) -> str:
    """Hash PLC source as UTF-8 without silently normalizing evidentiary content."""
    return hashlib.sha256(source_text.encode("utf-8")).hexdigest()


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(timezone.utc)


def _canonical_json(payload: Dict[str, Any]) -> str:
    return (
        json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).replace("\r\n", "\n")
        + "\n"
    )
