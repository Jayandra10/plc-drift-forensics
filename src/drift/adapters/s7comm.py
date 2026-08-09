"""Offline normalization of retained Microsoft ICSpector S7 analyzer output."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from drift.adapters.base import ICSpectorSnapshotAdapter
from drift.models import (
    POU,
    ControllerMetadata,
    Language,
    NetworkReference,
    NetworkReferenceKind,
    POUType,
    Snapshot,
    SourceProvenance,
    Target,
)


class S7CommAdapter(ICSpectorSnapshotAdapter):
    """Parse the JSON produced by S7RawFileParser without initiating an S7 scan."""

    def can_handle(self, raw_dir: Path) -> bool:
        return next(raw_dir.glob("**/S7/S7RawFileParser/*.json"), None) is not None

    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        warnings: List[str] = []
        expected_name = f"{target.ip_address.replace('.', '_')}.json"
        candidates = list(raw_dir.glob(f"**/S7/S7RawFileParser/{expected_name}"))
        if not candidates:
            warnings.append(f"no ICSpector S7 parsed JSON found for target {target.ip_address}")
            return self.snapshot(
                raw_dir,
                target,
                provenance,
                [],
                [],
                ControllerMetadata(total_pou_count=0, total_task_count=0),
                warnings,
            )
        payload = self.read_json(candidates[0], warnings)
        slots = payload if isinstance(payload, list) else []
        pous: List[POU] = []
        identities: List[Dict[str, Any]] = []
        for slot in slots:
            if not isinstance(slot, dict):
                warnings.append("S7 slot/rack entry is malformed")
                continue
            identity_value = slot.get("identity")
            identity: Dict[str, Any] = (
                dict(identity_value) if isinstance(identity_value, dict) else {}
            )
            identities.append(
                {"rack": slot.get("rack"), "slot": slot.get("slot"), "identity": identity}
            )
            blocks_value = slot.get("blocks")
            blocks: List[Any] = blocks_value if isinstance(blocks_value, list) else []
            for block in blocks:
                if isinstance(block, dict):
                    pous.append(self._block(block, warnings))
                else:
                    warnings.append("S7 block entry is malformed")
        metadata = ControllerMetadata(
            total_pou_count=len(pous),
            total_task_count=0,
            raw_attributes={"rack_slots": identities, "format": "icspector-s7"},
        )
        return self.snapshot(raw_dir, target, provenance, pous, [], metadata, warnings)

    def _block(self, block: Dict[str, Any], warnings: List[str]) -> POU:
        block_type = str(block.get("type") or "UNKNOWN")
        block_number = str(block.get("block_num") or "UNKNOWN")
        name = str(block.get("block_name") or f"{block_type}_{block_number}")
        source_lines: List[str] = []
        for key in sorted(block):
            if key.startswith("network_") and key.endswith("_mc7"):
                value = block[key]
                if isinstance(value, list):
                    source_lines.extend(str(item) for item in value)
        source_text = "\n".join(source_lines) + ("\n" if source_lines else "")
        calls = [str(value) for value in block.get("used_block", [])]
        references = _s7_network_references(block, name)
        semantic = {
            "type": block_type,
            "block_num": block_number,
            "data": block.get("data"),
            "body": block.get("body"),
            "used_block": calls,
            "check_sum": block.get("check_sum"),
        }
        raw_metadata = {
            key: value
            for key, value in block.items()
            if key not in {"data", "body", "segment", "interface", "local_data"}
        }
        if block.get("last_modified") and "+" not in str(block["last_modified"]):
            warnings.append(f"S7 block {name} timestamp has no timezone and remains raw evidence")
        return self.semantic_pou(
            name,
            semantic,
            source_text=source_text or None,
            pou_type=_s7_pou_type(block_type),
            language=_s7_language(block.get("language")),
            author=_optional_str(block.get("author_name")),
            version=_optional_str(block.get("block_version") or block.get("version")),
            called_pous=calls,
            network_references=references,
            raw_attributes=raw_metadata,
        )


def _s7_network_references(block: Dict[str, Any], name: str) -> List[NetworkReference]:
    header = block.get("db_ext_header")
    params = header.get("tcon_params") if isinstance(header, dict) else None
    if not isinstance(params, dict):
        return []
    references: List[NetworkReference] = []
    for key, kind in (
        ("rem_staddr", NetworkReferenceKind.IP),
        ("local_tsap_id", NetworkReferenceKind.PORT),
        ("rem_tsap_id", NetworkReferenceKind.PORT),
    ):
        if params.get(key) is not None:
            references.append(
                NetworkReference(kind=kind, value=str(params[key]), context=f"S7 block {name}")
            )
    return references


def _s7_pou_type(value: str) -> POUType:
    if value == "FB":
        return POUType.FUNCTION_BLOCK
    if value == "FC":
        return POUType.FUNCTION
    if value == "DB":
        return POUType.DATA_BLOCK
    if value == "OB":
        return POUType.PROGRAM
    return POUType.UNKNOWN


def _s7_language(value: object) -> Language:
    normalized = str(value or "").lower()
    mapping = {"stl": Language.STL, "lad": Language.LD, "fbd": Language.FBD, "scl": Language.ST}
    return mapping.get(normalized, Language.UNKNOWN)


def _optional_str(value: object) -> Optional[str]:
    return str(value) if value is not None and str(value) else None
