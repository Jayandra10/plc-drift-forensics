"""Abstract adapter contract and conservative mapping-driven extraction helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import yaml

from drift.models import (
    POU,
    ControllerMetadata,
    IntegrityRecord,
    Language,
    POUType,
    Snapshot,
    SourceProvenance,
    Target,
    Task,
    source_sha256,
)


class SnapshotAdapter(ABC):
    """Normalize one plugin family without performing protocol or network work."""

    @abstractmethod
    def can_handle(self, raw_dir: Path) -> bool:
        """Return whether configured evidence markers suggest this plugin family."""

    @abstractmethod
    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        """Produce the richest safe snapshot possible and record every omission."""


class MappedSnapshotAdapter(SnapshotAdapter):
    """Share forgiving extraction while keeping file assumptions in operator YAML."""

    mapping_filename: str

    def __init__(self, mapping_path: Optional[Path] = None) -> None:
        self.mapping_path = mapping_path or Path(__file__).with_name(self.mapping_filename)

    def can_handle(self, raw_dir: Path) -> bool:
        mapping = self._mapping([])
        return any(
            next(raw_dir.glob(pattern), None) is not None for pattern in mapping.get("markers", [])
        )

    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        warnings: List[str] = []
        mapping = self._mapping(warnings)
        metadata_data = self._read_mapped_file(raw_dir, mapping.get("metadata_file"), warnings)
        pou_data = self._read_mapped_file(raw_dir, mapping.get("pous_file"), warnings)
        task_data = self._read_mapped_file(raw_dir, mapping.get("tasks_file"), warnings)
        pous = self._extract_pous(pou_data, warnings)
        tasks = self._extract_tasks(task_data, warnings)
        metadata = self._extract_metadata(metadata_data, len(pous), len(tasks), warnings)
        now = datetime.now(timezone.utc)
        snapshot = Snapshot(
            captured_at=now,
            captured_by="unknown-adapter-operator",
            target=target,
            source=provenance.model_copy(update={"raw_output_path": str(raw_dir.resolve())}),
            program_organization_units=pous,
            tasks=tasks,
            metadata=metadata,
            integrity=IntegrityRecord(computed_at=now),
            adapter_warnings=warnings,
        )
        return snapshot.seal()

    def _mapping(self, warnings: List[str]) -> Dict[str, Any]:
        try:
            payload = yaml.safe_load(self.mapping_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("mapping root is not an object")
            return payload
        except (OSError, yaml.YAMLError, ValueError) as exc:
            warnings.append(f"adapter mapping unavailable or malformed: {exc}")
            return {}

    @staticmethod
    def _read_mapped_file(
        raw_dir: Path, relative_path: object, warnings: List[str]
    ) -> Mapping[str, Any]:
        if not isinstance(relative_path, str):
            warnings.append("adapter mapping does not declare an expected evidence file")
            return {}
        path = raw_dir / relative_path
        if not path.is_file():
            warnings.append(f"expected evidence file is missing: {relative_path}")
            return {}
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("evidence root is not an object")
            return payload
        except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
            warnings.append(f"could not parse {relative_path}: {exc}")
            return {}

    @staticmethod
    def _extract_pous(data: Mapping[str, Any], warnings: List[str]) -> List[POU]:
        raw_items = data.get("pous", [])
        if not isinstance(raw_items, list):
            warnings.append("POU collection is absent or not a list")
            return []
        results: List[POU] = []
        for index, item in enumerate(raw_items):
            if not isinstance(item, dict) or not item.get("name"):
                warnings.append(f"POU entry {index} is malformed")
                continue
            source = item.get("source_text")
            source_text = source if isinstance(source, str) else None
            if source_text is None:
                warnings.append(f"POU {item['name']} has no source text")
            results.append(
                POU(
                    name=str(item["name"]),
                    pou_type=_enum_or_unknown(POUType, item.get("pou_type")),
                    language=_enum_or_unknown(Language, item.get("language")),
                    source_text=source_text,
                    source_sha256=str(
                        item.get("source_sha256") or source_sha256(source_text or "")
                    ),
                    size_bytes=int(
                        item.get("size_bytes") or len((source_text or "").encode("utf-8"))
                    ),
                    author=_optional_str(item.get("author")),
                    created_at=item.get("created_at"),
                    modified_at=item.get("modified_at"),
                    version=_optional_str(item.get("version")),
                    called_pous=[str(value) for value in item.get("called_pous", [])],
                    network_references=[],
                )
            )
        return results

    @staticmethod
    def _extract_tasks(data: Mapping[str, Any], warnings: List[str]) -> List[Task]:
        raw_items = data.get("tasks", [])
        if not isinstance(raw_items, list):
            warnings.append("task collection is absent or not a list")
            return []
        results: List[Task] = []
        for index, item in enumerate(raw_items):
            if not isinstance(item, dict) or not item.get("name"):
                warnings.append(f"task entry {index} is malformed")
                continue
            try:
                results.append(Task.model_validate(item))
            except ValueError as exc:
                warnings.append(f"task entry {index} could not be normalized: {exc}")
        return results

    @staticmethod
    def _extract_metadata(
        data: Mapping[str, Any], pou_count: int, task_count: int, warnings: List[str]
    ) -> ControllerMetadata:
        raw = data.get("metadata", data)
        if not isinstance(raw, dict):
            warnings.append("controller metadata is absent or malformed")
            raw = {}
        known = {"project_name", "project_version", "last_download_at"}
        return ControllerMetadata(
            project_name=_optional_str(raw.get("project_name")),
            project_version=_optional_str(raw.get("project_version")),
            last_download_at=raw.get("last_download_at"),
            total_pou_count=pou_count,
            total_task_count=task_count,
            raw_attributes={str(key): value for key, value in raw.items() if key not in known},
        )


def _optional_str(value: object) -> Optional[str]:
    return str(value) if value is not None else None


def _enum_or_unknown(enum_type: Any, value: object) -> Any:
    try:
        return enum_type(value)
    except (ValueError, TypeError):
        return enum_type.UNKNOWN
