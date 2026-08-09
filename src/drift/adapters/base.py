"""Offline-only normalization helpers for retained Microsoft ICSpector evidence."""

from __future__ import annotations

import csv
import hashlib
import json
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from drift.models import (
    POU,
    ControllerMetadata,
    IntegrityRecord,
    Language,
    NetworkReference,
    POUType,
    Snapshot,
    SourceProvenance,
    Target,
    Task,
)


class SnapshotAdapter(ABC):
    """Normalize retained evidence without performing protocol or network work."""

    @abstractmethod
    def can_handle(self, raw_dir: Path) -> bool:
        """Return whether source-defined evidence markers are present."""

    @abstractmethod
    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        """Produce the richest conservative snapshot and record every omission."""


class ICSpectorSnapshotAdapter(SnapshotAdapter):
    """Shared safe readers and canonical model construction for ICSpector output."""

    @staticmethod
    def snapshot(
        raw_dir: Path,
        target: Target,
        provenance: SourceProvenance,
        pous: List[POU],
        tasks: List[Task],
        metadata: ControllerMetadata,
        warnings: List[str],
    ) -> Snapshot:
        now = datetime.now(timezone.utc)
        return Snapshot(
            captured_at=now,
            captured_by="unknown-adapter-operator",
            target=target,
            source=provenance.model_copy(update={"raw_output_path": str(raw_dir.resolve())}),
            program_organization_units=pous,
            tasks=tasks,
            metadata=metadata,
            integrity=IntegrityRecord(computed_at=now),
            adapter_warnings=warnings,
        ).seal()

    @staticmethod
    def read_json(path: Path, warnings: List[str]) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            warnings.append(f"could not parse {path.name}: {exc}")
            return None

    @staticmethod
    def read_csv(path: Path, warnings: List[str]) -> List[List[str]]:
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                return [list(row) for row in csv.reader(handle)]
        except (OSError, UnicodeError, csv.Error) as exc:
            warnings.append(f"could not parse {path.name}: {exc}")
            return []

    @staticmethod
    def read_graphs(
        paths: Iterable[Path], warnings: List[str]
    ) -> Tuple[Set[str], Dict[str, Set[str]]]:
        nodes: Set[str] = set()
        edges: Dict[str, Set[str]] = {}
        for path in sorted(paths):
            try:
                root = ET.parse(path).getroot()
            except (OSError, ET.ParseError) as exc:
                warnings.append(f"could not parse {path.name}: {exc}")
                continue
            identifiers: Dict[str, str] = {}
            for element in root.iter():
                if _local_name(element.tag) != "node":
                    continue
                identifier = element.attrib.get("id", "")
                label = element.attrib.get("label") or identifier
                if identifier and label:
                    identifiers[identifier] = label
                    nodes.add(label)
            for element in root.iter():
                if _local_name(element.tag) != "edge":
                    continue
                source = identifiers.get(element.attrib.get("source", ""))
                target = identifiers.get(element.attrib.get("target", ""))
                if source and target:
                    edges.setdefault(source, set()).add(target)
                    nodes.update((source, target))
        return nodes, edges

    @staticmethod
    def semantic_pou(
        name: str,
        semantic_payload: Mapping[str, Any],
        *,
        source_text: Optional[str] = None,
        pou_type: POUType = POUType.UNKNOWN,
        language: Language = Language.UNKNOWN,
        author: Optional[str] = None,
        version: Optional[str] = None,
        called_pous: Optional[Iterable[str]] = None,
        network_references: Optional[List[NetworkReference]] = None,
        raw_attributes: Optional[Dict[str, Any]] = None,
    ) -> POU:
        semantic_bytes = _canonical_bytes(semantic_payload)
        source_bytes = source_text.encode("utf-8") if source_text is not None else semantic_bytes
        return POU(
            name=name,
            pou_type=pou_type,
            language=language,
            source_text=source_text,
            source_sha256=hashlib.sha256(source_bytes).hexdigest(),
            size_bytes=len(source_bytes),
            author=author,
            version=version,
            called_pous=sorted(set(called_pous or [])),
            network_references=network_references or [],
            raw_attributes=raw_attributes or {},
        )


def aware_datetime(value: object, warnings: List[str], label: str) -> Optional[datetime]:
    if value is None or value == "":
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        warnings.append(f"{label} is not an ISO datetime and was retained only as raw evidence")
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        warnings.append(f"{label} has no timezone and was retained only as raw evidence")
        return None
    return parsed.astimezone(timezone.utc)


def optional_int(value: object) -> Optional[int]:
    try:
        return int(str(value)) if value is not None else None
    except (TypeError, ValueError):
        return None


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
