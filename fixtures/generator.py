"""Deterministic, non-operational PLC evidence fixtures for offline validation."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple
from uuid import UUID

from drift.models import (
    POU,
    ControllerMetadata,
    IntegrityRecord,
    Language,
    POUType,
    Protocol,
    Snapshot,
    SourceProvenance,
    Target,
    Task,
    TaskType,
    source_sha256,
)

BASE_TIME = datetime(2026, 1, 5, 14, 0, tzinfo=timezone.utc)
DEFAULT_SEED = 2411

SOURCES: Dict[str, str] = {
    "MainControl": """PROGRAM MainControl
LevelSensor();
PumpController(Level := LevelSensor.Level, Setpoint := 65.0);
AlarmManager(Level := LevelSensor.Level);
END_PROGRAM
""",
    "LevelSensor": """FUNCTION_BLOCK LevelSensor
VAR_OUTPUT Level : REAL; END_VAR
Level := RawLevel * 0.1;
END_FUNCTION_BLOCK
""",
    "PumpController": """FUNCTION_BLOCK PumpController
VAR_INPUT Level : REAL; Setpoint : REAL; END_VAR
PumpSpeed := LIMIT(0.0, (Setpoint - Level) * 2.0, 100.0);
END_FUNCTION_BLOCK
""",
    "AlarmManager": """FUNCTION_BLOCK AlarmManager
VAR_INPUT Level : REAL; END_VAR
HighAlarm := Level > 90.0;
LowAlarm := Level < 10.0;
END_FUNCTION_BLOCK
""",
    "SafetyInterlock": """FUNCTION_BLOCK SafetyInterlock
Trip := EStop OR MotorOverload;
END_FUNCTION_BLOCK
""",
    "Diagnostics": """PROGRAM Diagnostics
RuntimeHours := RuntimeHours + T#100MS;
END_PROGRAM
""",
    "ScaleAnalog": """FUNCTION ScaleAnalog : REAL
ScaleAnalog := (Raw - RawMin) * (EngMax - EngMin) / (RawMax - RawMin);
END_FUNCTION
""",
}


def generate_pair(scenario: str, seed: int = DEFAULT_SEED) -> Tuple[Snapshot, Snapshot]:
    """Build a repeatable pair without requiring a PLC or ICSpector installation."""
    if scenario not in {"clean_baseline", "no_change"}:
        raise ValueError(f"unknown fixture scenario: {scenario}")
    rng = random.Random(seed)
    before = _baseline(rng, "A", BASE_TIME)
    after = _baseline(rng, "B", BASE_TIME + timedelta(days=7))
    return before, after


def write_pair(scenario: str, output_dir: Path, seed: int = DEFAULT_SEED) -> Tuple[Path, Path]:
    """Persist canonical A/B evidence and return the exact files written."""
    before, after = generate_pair(scenario, seed)
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = output_dir / "A.json", output_dir / "B.json"
    with paths[0].open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(before.to_canonical_json())
    with paths[1].open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(after.to_canonical_json())
    return paths


def _baseline(rng: random.Random, label: str, captured_at: datetime) -> Snapshot:
    created = BASE_TIME - timedelta(days=90)
    modified = BASE_TIME - timedelta(days=2)
    calls = {
        "MainControl": ["LevelSensor", "PumpController", "AlarmManager"],
        "AlarmManager": ["SafetyInterlock"],
    }
    pous: List[POU] = []
    for name, source in SOURCES.items():
        pou_type = (
            POUType.PROGRAM if name in {"MainControl", "Diagnostics"} else POUType.FUNCTION_BLOCK
        )
        if name == "ScaleAnalog":
            pou_type = POUType.FUNCTION
        pous.append(
            POU(
                name=name,
                pou_type=pou_type,
                language=Language.ST,
                source_text=source,
                source_sha256=source_sha256(source),
                size_bytes=len(source.encode("utf-8")),
                author="lab.operator",
                created_at=created,
                modified_at=modified,
                version="1.0.0",
                called_pous=calls.get(name, []),
            )
        )
    tasks = [
        Task(
            name="MainCycle",
            task_type=TaskType.CYCLIC,
            interval_ms=100,
            priority=5,
            watchdog_ms=500,
            assigned_pous=["MainControl"],
        ),
        Task(
            name="DiagnosticsCycle",
            task_type=TaskType.CYCLIC,
            interval_ms=1000,
            priority=15,
            watchdog_ms=2500,
            assigned_pous=["Diagnostics"],
        ),
    ]
    snapshot = Snapshot(
        snapshot_id=UUID(int=rng.getrandbits(128), version=4),
        captured_at=captured_at,
        captured_by="fixture.generator",
        case_id="demo",
        target=Target(
            ip_address="192.0.2.10",
            protocol=Protocol.CODESYS_V3,
            vendor="Synthetic Lab Controller",
            model="Virtual PLC",
            firmware_version="3.5.19",
        ),
        source=SourceProvenance(
            tool="fixture-generator",
            tool_version="1.0",
            plugin_name="synthetic",
            analyzer_names=["fixture"],
            raw_output_path=f"fixtures/{label}",
            command_line=["drift", "fixtures", "generate"],
            capture_duration_seconds=0,
        ),
        program_organization_units=pous,
        tasks=tasks,
        metadata=ControllerMetadata(
            project_name="TankPumpLab",
            project_version="1.0.0",
            last_download_at=modified,
            total_pou_count=len(pous),
            total_task_count=len(tasks),
            raw_attributes={"fixture": True},
        ),
        integrity=IntegrityRecord(computed_at=captured_at),
    )
    return snapshot.seal()
