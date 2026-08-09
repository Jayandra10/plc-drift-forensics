"""Offline normalization of retained Microsoft ICSpector Rockwell output."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple

from drift.adapters.base import ICSpectorSnapshotAdapter, optional_int
from drift.models import (
    POU,
    ControllerMetadata,
    POUType,
    Snapshot,
    SourceProvenance,
    Target,
    Task,
    TaskType,
)


class RockwellAdapter(ICSpectorSnapshotAdapter):
    """Parse Rockwell module, task, program, routine, and call-graph evidence."""

    def can_handle(self, raw_dir: Path) -> bool:
        return next(raw_dir.glob("**/RockwellRslogixRawFileParser/*/*.json"), None) is not None

    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        warnings: List[str] = []
        ip_directory = target.ip_address.replace(".", "_")
        candidates = list(
            raw_dir.glob(f"**/RockwellRslogixRawFileParser/{ip_directory}/{ip_directory}.json")
        )
        if not candidates:
            warnings.append(f"no ICSpector Rockwell JSON found for target {target.ip_address}")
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
        modules = payload if isinstance(payload, list) else []
        pous: List[POU] = []
        tasks: List[Task] = []
        identities: List[Dict[str, Any]] = []
        for module in modules:
            if not isinstance(module, dict):
                warnings.append("Rockwell module entry is malformed")
                continue
            identity_value = module.get("Identity")
            identity: Dict[str, Any] = (
                dict(identity_value) if isinstance(identity_value, dict) else {}
            )
            identities.append(identity)
            programs_value = module.get("programs")
            programs: List[Any] = programs_value if isinstance(programs_value, list) else []
            program_pous, programs_by_instance = self._programs(programs, warnings)
            pous.extend(program_pous)
            tasks_value = module.get("tasks")
            raw_tasks: List[Any] = tasks_value if isinstance(tasks_value, list) else []
            tasks.extend(self._tasks(raw_tasks, programs_by_instance, warnings))
        project_names = [
            str(item["project_name"]) for item in identities if item.get("project_name")
        ]
        metadata = ControllerMetadata(
            project_name="; ".join(project_names) or None,
            total_pou_count=len(pous),
            total_task_count=len(tasks),
            raw_attributes={"modules": identities, "format": "icspector-rockwell-rslogix"},
        )
        warnings.append(
            "Rockwell routine bytes remain base64 evidence; semantic hashes use the retained "
            "routine payload without claiming source-code recovery"
        )
        return self.snapshot(raw_dir, target, provenance, pous, tasks, metadata, warnings)

    def _programs(
        self, programs: List[Any], warnings: List[str]
    ) -> Tuple[List[POU], Dict[int, List[str]]]:
        pous: List[POU] = []
        by_instance: Dict[int, List[str]] = {}
        for index, program in enumerate(programs):
            if not isinstance(program, dict) or not program.get("name"):
                warnings.append(f"Rockwell program entry {index} is malformed")
                continue
            program_name = str(program["name"])
            instance = optional_int(program.get("instance"))
            routines_value = program.get("routines")
            routines: List[Any] = routines_value if isinstance(routines_value, list) else []
            routine_names: List[str] = []
            for routine in routines:
                if not isinstance(routine, dict) or not routine.get("name"):
                    warnings.append(f"Rockwell routine in {program_name} is malformed")
                    continue
                qualified = f"{program_name}/{routine['name']}"
                routine_names.append(qualified)
                semantic = {
                    "program": program_name,
                    "routine": routine.get("name"),
                    "type": routine.get("type"),
                    "address": routine.get("address"),
                    "size": routine.get("size"),
                    "code": routine.get("code"),
                }
                pous.append(
                    self.semantic_pou(
                        qualified,
                        semantic,
                        pou_type=POUType.FUNCTION,
                        raw_attributes={
                            key: value for key, value in semantic.items() if key != "code"
                        },
                    )
                )
            if instance is not None:
                by_instance[instance] = routine_names
        return pous, by_instance

    def _tasks(
        self,
        raw_tasks: List[Any],
        programs_by_instance: Mapping[int, List[str]],
        warnings: List[str],
    ) -> List[Task]:
        tasks: List[Task] = []
        for index, item in enumerate(raw_tasks):
            if not isinstance(item, dict) or not item.get("name"):
                warnings.append(f"Rockwell task entry {index} is malformed")
                continue
            instances = item.get("programs_instances", [])
            assigned = [
                routine
                for value in instances
                for routine in programs_by_instance.get(optional_int(value) or -1, [])
            ]
            tasks.append(
                Task(
                    name=str(item["name"]),
                    task_type=_rockwell_task_type(item.get("type")),
                    priority=optional_int(item.get("priority")),
                    assigned_pous=sorted(set(assigned)),
                    raw_attributes={
                        "configuration": {
                            key: item.get(key)
                            for key in (
                                "type",
                                "period",
                                "priority",
                                "watchdog",
                                "programs_instances",
                            )
                        },
                        "icspector": dict(item),
                    },
                )
            )
        return tasks


def _rockwell_task_type(value: object) -> TaskType:
    normalized = str(value or "").lower()
    if "period" in normalized or normalized == "0":
        return TaskType.CYCLIC
    if "event" in normalized or normalized == "1":
        return TaskType.EVENT
    return TaskType.UNKNOWN
