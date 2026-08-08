# PLC Logic Drift Forensics Report

Diff `diff-d59aabe8af7fb4c1`

## 1. Case header

- Case ID: demo
- Target: Synthetic Lab Controller Virtual PLC — `192.0.2.10` / `codesys_v3`
- Before: `94ae425e-3ac9-4d41-8321-35a11b2fc2fe` at 2026-01-05 14:00:00+00:00 by fixture.generator
  - Integrity: `b2795df8b69e2332a9cabdae241b8f0c91b9490c7edfce4803a89ac74a5d0c61` — PASS
- After: `ce497871-0354-4ceb-88ba-8b7c8395c2dd` at 2026-01-12 14:00:00+00:00 by fixture.generator
  - Integrity: `f76c003f5499ce48091f37b8fb3f395519ac2453a88467b426622da3a8457813` — PASS

## 2. Executive summary

The comparison identified 3 semantic configuration finding(s). The reviewed evidence scope includes call_graph, program_organization_units. Scores prioritize investigator attention and are not an overall risk percentage. ATT&amp;CK mappings are hypotheses that require corroboration and do not establish attribution.

- informational: 1
- medium: 2
## 3. Findings table

| ID | Category | Affected object | Score | Band | ATT&CK hypotheses |
|---|---|---|---:|---|---|
| finding-30c336014090f4f1 | POU_LOGIC_MODIFIED | program_organization_units/MainControl/source_sha256 | 55 | medium | T0889 |
| finding-e6869981b82d1d22 | CALL_GRAPH_CHANGED | call_graph | 45 | medium | T0889 |
| finding-62a7525908acd418 | POU_ADDED | program_organization_units/AuditRoutine | 0 | informational | T0843, T0889 |
## 4. Finding detail

### finding-30c336014090f4f1 — POU_LOGIC_MODIFIED

Affected object: `program_organization_units/MainControl/source_sha256`. Score: 55 (medium).

Before:

```json
"2df2f17d7f45ec7aa35ddf94ea51552336d0202790a23f8486136987ce976da9"
```

After:

```json
"553ce8fff61dc189f588f1e6d1c19d7d48e52f2d24f36faf9e0e0fd012b80a0f"
```
```diff
--- before/MainControl
+++ after/MainControl
@@ -2,4 +2,5 @@
 LevelSensor();
 PumpController(Level := LevelSensor.Level, Setpoint := 65.0);
 AlarmManager(Level := LevelSensor.Level);
+AuditRoutine();
 END_PROGRAM
```
Heuristics:
- `logic_without_metadata`: Logic changed without a corresponding timestamp or version update.
- `main_block_modification`: Logic changed in a primary cyclic program entry point.
Score breakdown:
- `logic_without_metadata`: +30
- `main_block_modification`: +25
ATT&CK hypotheses:
- **T0889 — Modify Program** (Persistence; verified: False): Changed controller instructions could be consistent with Modify Program, but may also reflect authorized engineering work.
### finding-e6869981b82d1d22 — CALL_GRAPH_CHANGED

Affected object: `call_graph`. Score: 45 (medium).

Before:

```json
[]
```

After:

```json
[
  [
    "MainControl",
    "AuditRoutine"
  ]
]
```
Heuristics:
- `newly_reachable_logic`: New logic became reachable from a task entry point: AuditRoutine.
Score breakdown:
- `newly_reachable_logic`: +45
ATT&CK hypotheses:
- **T0889 — Modify Program** (Persistence; verified: False): New or removed execution-flow edges could be consistent with program modification.
### finding-62a7525908acd418 — POU_ADDED

Affected object: `program_organization_units/AuditRoutine`. Score: 0 (informational).

Before:

```json
null
```

After:

```json
{
  "author": "lab.operator",
  "called_pous": [],
  "created_at": "2026-01-12T13:00:00Z",
  "language": "st",
  "modified_at": "2026-01-12T13:00:00Z",
  "name": "AuditRoutine",
  "network_references": [],
  "pou_type": "program",
  "size_bytes": 67,
  "source_sha256": "2f76493d947797a41ac77e7a4309d7361b83b421f1c8f11d6f35f8740831ca70",
  "source_text": "PROGRAM AuditRoutine\nAuditCounter := AuditCounter + 1;\nEND_PROGRAM\n",
  "version": "1.0.0-test"
}
```
Heuristics:
- No heuristic hit.
Score breakdown:
- No contributing weight.
ATT&CK hypotheses:
- **T0843 — Program Download** (Lateral Movement; verified: False): A new POU could have arrived through a program download or append; snapshot drift alone cannot prove the transfer mechanism.
- **T0889 — Modify Program** (Persistence; verified: False): A newly observed POU could be consistent with program addition, but does not establish cause or actor.
## 5. Call graph delta

Bold arrows indicate added edges; highlighted nodes became newly reachable.

```mermaid
flowchart LR
  n_AlarmManager[&#34;AlarmManager&#34;]
  n_AuditRoutine[&#34;AuditRoutine&#34;]:::new
  n_LevelSensor[&#34;LevelSensor&#34;]
  n_MainControl[&#34;MainControl&#34;]
  n_PumpController[&#34;PumpController&#34;]
  n_SafetyInterlock[&#34;SafetyInterlock&#34;]
  n_AlarmManager --&gt; n_SafetyInterlock
  n_MainControl --&gt; n_AlarmManager
  n_MainControl ==&gt; n_AuditRoutine
  n_MainControl --&gt; n_LevelSensor
  n_MainControl --&gt; n_PumpController
  classDef new fill:#fff2cc,stroke:#9a6700,stroke-width:2px
  linkStyle default stroke:#475569
```

## 6. Unchanged inventory

<details><summary>9 unchanged evidence objects</summary>

- program_organization_units/AlarmManager
- program_organization_units/Diagnostics
- program_organization_units/LevelSensor
- program_organization_units/PumpController
- program_organization_units/SafetyInterlock
- program_organization_units/ScaleAnalog
- tasks/DiagnosticsCycle
- tasks/MainCycle
- target/firmware_version
</details>

## 7. Provenance appendix

Before:

```json
{
  "analyzer_names": [
    "fixture"
  ],
  "capture_duration_seconds": 0.0,
  "command_line": [
    "drift",
    "fixtures",
    "generate"
  ],
  "plugin_name": "synthetic",
  "raw_output_path": "fixtures/A",
  "tool": "fixture-generator",
  "tool_version": "1.0"
}
```

After:

```json
{
  "analyzer_names": [
    "fixture"
  ],
  "capture_duration_seconds": 0.0,
  "command_line": [
    "drift",
    "fixtures",
    "generate"
  ],
  "plugin_name": "synthetic",
  "raw_output_path": "fixtures/B",
  "tool": "fixture-generator",
  "tool_version": "1.0"
}
```

Adapter warnings:
- None recorded.
## 8. Limitations

- ATT&amp;CK mapping T0889 is not operator-verified.
- ATT&amp;CK mapping T0843 is not operator-verified.
This report describes observations and investigative hypotheses. It does not establish malicious intent or attribution.
