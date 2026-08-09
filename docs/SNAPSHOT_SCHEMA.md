# Normalized snapshot schema

The snapshot is the vendor-neutral contract between capture and analysis. Pydantic v2 rejects
unknown fields. All datetimes are timezone-aware and normalized to UTC.

## Root fields

| Field | Type | Meaning |
|---|---|---|
| `snapshot_id` | UUID4 | Random identifier assigned at capture |
| `captured_at` | UTC datetime | Evidence acquisition time |
| `captured_by` | string | Operator identity |
| `case_id` | string or null | Investigation grouping |
| `target` | `Target` | Explicit controller identity |
| `source` | `SourceProvenance` | Exact acquisition chain |
| `program_organization_units` | list of `POU` | Programs, blocks, and functions |
| `tasks` | list of `Task` | Scheduling and POU assignments |
| `metadata` | `ControllerMetadata` | Project summary and vendor attributes |
| `integrity` | `IntegrityRecord` | Normalized and raw evidence hashes |
| `adapter_warnings` | list of strings | Missing or degraded extraction details |

`Target` requires `ip_address` and `protocol` (`codesys_v3`, `s7comm`, or `rockwell_cip`). Port,
vendor, model, firmware, rack, and slot are nullable.

`SourceProvenance` records tool/version, plugin, analyzers, raw path, the first command for backward
compatibility, the complete ordered command sequence, and duration. Commands are argument lists,
never shell strings.

`POU` records name; type (`program`, `function_block`, `function`, `data_block`, `unknown`);
language (`st`, `il`, `ld`, `fbd`, `sfc`, `stl`, `unknown`); optional source; SHA-256; byte size;
optional author/times/version; called POU names; and typed network references (`port`, `ip`,
`library`, `socket_call`). `raw_attributes` preserves source-defined fields that have no safe
vendor-neutral interpretation.

`Task` records type (`cyclic`, `event`, `freewheeling`, `status`, `interrupt`, `unknown`), interval,
priority, watchdog, assigned POUs, and raw source attributes. A normalized configuration subset is
compared even when the upstream tool does not declare timing units.

`ControllerMetadata` contains project name/version, last download time, counts, and a vendor-specific
`raw_attributes` object.

`IntegrityRecord.snapshot_sha256` hashes canonical JSON containing every snapshot field except that
self-referential field. `raw_bundle_sha256` is a sorted relative-path/file-hash rollup. The
`computed_at` timestamp is part of the normalized hash.

## Canonical serialization

Keys are sorted, JSON separators are compact, non-ASCII text remains UTF-8, NaN is rejected, UTC
timestamps carry an explicit `+00:00`, line endings are LF, and the file ends with one newline.
Logical snapshots built from different mapping insertion orders therefore serialize identically.

## Worked JSON example

```json
{
  "adapter_warnings": [],
  "captured_at": "2026-01-05T14:00:00+00:00",
  "captured_by": "lab.operator",
  "case_id": "CASE-001",
  "integrity": {
    "computed_at": "2026-01-05T14:00:00+00:00",
    "raw_bundle_sha256": null,
    "snapshot_sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  },
  "metadata": {
    "last_download_at": "2026-01-05T13:00:00+00:00",
    "project_name": "TankPumpLab",
    "project_version": "1.0.0",
    "raw_attributes": {},
    "total_pou_count": 1,
    "total_task_count": 1
  },
  "program_organization_units": [{
    "author": "lab.operator",
    "called_pous": [],
    "created_at": "2025-10-01T14:00:00+00:00",
    "language": "st",
    "modified_at": "2026-01-05T13:00:00+00:00",
    "name": "MainControl",
    "network_references": [],
    "pou_type": "program",
    "raw_attributes": {},
    "size_bytes": 39,
    "source_sha256": "b3a351b0db0c4fb6581642a090b8432693112134b5f322e7a0ad584928721208",
    "source_text": "PROGRAM MainControl\nEND_PROGRAM\n",
    "version": "1.0.0"
  }],
  "snapshot_id": "12345678-1234-4234-9234-123456789abc",
  "source": {
    "analyzer_names": ["logic"],
    "capture_duration_seconds": 2.5,
    "command_line": ["icspector", "--ips", "ips.csv"],
    "command_lines": [["icspector", "--ips", "ips.csv"]],
    "plugin_name": "codesys",
    "raw_output_path": "CASE-001/raw/capture-1",
    "tool": "icspector",
    "tool_version": "operator-recorded-version"
  },
  "target": {
    "firmware_version": "3.5.x-lab",
    "ip_address": "192.0.2.10",
    "model": "Lab Runtime",
    "port": null,
    "protocol": "codesys_v3",
    "rack": null,
    "slot": null,
    "vendor": "CODESYS-compatible lab runtime"
  },
  "tasks": [{
    "assigned_pous": ["MainControl"],
    "interval_ms": 100,
    "name": "MainCycle",
    "priority": 5,
    "raw_attributes": {},
    "task_type": "cyclic",
    "watchdog_ms": 500
  }]
}
```

The all-zero example hash is a placeholder for readability; real snapshots are sealed by the
toolkit and will contain the computed SHA-256.
