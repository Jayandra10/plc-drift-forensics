"""Normalize source-defined Microsoft ICSpector CODESYS V3 analyzer output."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from drift.adapters.base import ICSpectorSnapshotAdapter, aware_datetime, optional_int
from drift.models import (
    POU,
    ControllerMetadata,
    NetworkReference,
    NetworkReferenceKind,
    Snapshot,
    SourceProvenance,
    Target,
    Task,
    TaskType,
)

_NETWORK_MARKERS = ("socket", "tcp", "udp", "network", "ethernet", "mqtt", "opc")


class CodesysAdapter(ICSpectorSnapshotAdapter):
    """Parse project_info, taskinfo, symbols, APP hashes, and GEXF call graphs."""

    def can_handle(self, raw_dir: Path) -> bool:
        return next(raw_dir.glob("**/CS3RawFileParser/**/project_info.json"), None) is not None

    def parse(self, raw_dir: Path, target: Target, provenance: SourceProvenance) -> Snapshot:
        warnings: List[str] = []
        ip_directory = target.ip_address.replace(".", "_")
        project_files = [
            path
            for path in raw_dir.glob("**/CS3RawFileParser/**/project_info.json")
            if ip_directory in path.parts
        ]
        if not project_files:
            warnings.append(
                f"no ICSpector CODESYS project_info.json found for target {target.ip_address}"
            )
            return self.snapshot(
                raw_dir,
                target,
                provenance,
                [],
                [],
                ControllerMetadata(total_pou_count=0, total_task_count=0),
                warnings,
            )

        pous: List[POU] = []
        tasks: List[Task] = []
        applications: List[Dict[str, Any]] = []
        for project_path in sorted(project_files):
            app_dir = project_path.parent
            app_name = app_dir.name
            project_info = self.read_json(project_path, warnings)
            if not isinstance(project_info, dict):
                project_info = {}
            applications.append({"application": app_name, **project_info})
            app_pous, app_tasks = self._parse_application(app_dir, app_name, project_info, warnings)
            pous.extend(app_pous)
            tasks.extend(app_tasks)

        primary = applications[0] if applications else {}
        project_names = [
            str(item.get("name") or item["application"])
            for item in applications
            if item.get("name") or item.get("application")
        ]
        build_time = aware_datetime(
            primary.get("project_build_datetime"), warnings, "CODESYS project_build_datetime"
        )
        metadata = ControllerMetadata(
            project_name="; ".join(project_names) or None,
            project_version=_optional_str(primary.get("project_version")),
            last_download_at=build_time,
            total_pou_count=len(pous),
            total_task_count=len(tasks),
            raw_attributes={"applications": applications, "format": "icspector-codesys-v3"},
        )
        warnings.append(
            "CODESYS source text is not exported by this ICSpector analyzer; logic hashes are "
            "derived from retained symbols, APP files, and call-graph structure"
        )
        return self.snapshot(raw_dir, target, provenance, pous, tasks, metadata, warnings)

    def _parse_application(
        self,
        app_dir: Path,
        app_name: str,
        project_info: Mapping[str, Any],
        warnings: List[str],
    ) -> Tuple[List[POU], List[Task]]:
        symbol_rows = self.read_csv(app_dir / "symbols.csv", warnings)
        symbols = {
            row[1].strip(): row[0].strip()
            for row in symbol_rows
            if len(row) >= 2 and row[1].strip()
        }
        graph_paths = list((app_dir / "call_graph").glob("*.gexf"))
        graph_nodes, graph_edges = self.read_graphs(graph_paths, warnings)
        names = set(symbols) | graph_nodes
        app_files = sorted(app_dir.glob("*.app"))
        app_hashes = {path.name: _file_sha256(path, warnings) for path in app_files}
        author = _optional_str(project_info.get("author"))
        version = _optional_str(project_info.get("project_version"))

        pous: List[POU] = []
        for name in sorted(names):
            calls = graph_edges.get(name, set())
            network_references = _network_references(name, app_name)
            payload = {
                "application": app_name,
                "symbol_pointer": symbols.get(name),
                "called_pous": sorted(calls),
                "app_sha256": app_hashes,
            }
            pous.append(
                self.semantic_pou(
                    _qualified(app_name, name),
                    payload,
                    author=author,
                    version=version,
                    called_pous=[_qualified(app_name, call) for call in calls],
                    network_references=network_references,
                    raw_attributes={"symbol_pointer": symbols.get(name)},
                )
            )

        task_path = app_dir / "taskinfo.json"
        task_payload = self.read_json(task_path, warnings) if task_path.is_file() else []
        tasks = self._parse_tasks(task_payload, app_dir, app_name, warnings)
        if not names:
            warnings.append(f"CODESYS application {app_name} exposed no symbols or graph nodes")
        return pous, tasks

    def _parse_tasks(
        self, payload: Any, app_dir: Path, app_name: str, warnings: List[str]
    ) -> List[Task]:
        if not isinstance(payload, list):
            warnings.append(f"CODESYS taskinfo.json for {app_name} is not a list")
            return []
        tasks: List[Task] = []
        for index, item in enumerate(payload):
            if not isinstance(item, dict) or not item.get("name"):
                warnings.append(f"CODESYS task entry {index} in {app_name} is malformed")
                continue
            name = str(item["name"])
            raw_value = item.get("taskinfo")
            raw: Dict[str, Any] = dict(raw_value) if isinstance(raw_value, dict) else {}
            task_graph = app_dir / "call_graph" / f"{name}.gexf"
            graph_nodes, graph_edges = self.read_graphs(
                [task_graph] if task_graph.is_file() else [], warnings
            )
            assigned = graph_edges.get(name, set()) or {
                node for node in graph_nodes if node != name
            }
            tasks.append(
                Task(
                    name=_qualified(app_name, name),
                    task_type=_codesys_task_type(raw.get("KindOfTask")),
                    priority=optional_int(raw.get("nPriority")),
                    assigned_pous=[_qualified(app_name, value) for value in sorted(assigned)],
                    raw_attributes={
                        "configuration": {
                            key: raw.get(key)
                            for key in (
                                "dwVersion",
                                "nPriority",
                                "KindOfTask",
                                "bWatchdog",
                                "dwWatchdogSensitivity",
                                "dwInterval",
                                "dwWatchdogTime",
                                "bTimeSlicing",
                            )
                        },
                        "icspector": dict(raw),
                    },
                )
            )
        return tasks


def _network_references(symbol: str, application: str) -> List[NetworkReference]:
    if not any(marker in symbol.lower() for marker in _NETWORK_MARKERS):
        return []
    return [
        NetworkReference(
            kind=NetworkReferenceKind.LIBRARY,
            value=symbol,
            context=f"ICSpector CODESYS symbol in {application}",
        )
    ]


def _codesys_task_type(value: object) -> TaskType:
    mapping = {0: TaskType.CYCLIC, 1: TaskType.EVENT, 2: TaskType.FREEWHEELING, 3: TaskType.STATUS}
    parsed = optional_int(value)
    return mapping.get(parsed, TaskType.UNKNOWN) if parsed is not None else TaskType.UNKNOWN


def _qualified(application: str, name: str) -> str:
    return f"{application}/{name}"


def _optional_str(value: object) -> Optional[str]:
    return str(value) if value is not None and str(value) else None


def _file_sha256(path: Path, warnings: List[str]) -> Optional[str]:
    try:
        import hashlib

        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        warnings.append(f"could not hash {path.name}: {exc}")
        return None
