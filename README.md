# PLC Drift Forensics

`plc-drift-forensics` is a local, defensive investigation layer over
[Microsoft ICSpector](https://github.com/microsoft/ics-forensics-tools). It captures or imports
PLC evidence, normalizes vendor output, detects semantic program drift, explains significance,
and produces a hash-verifiable report. Microsoft ICSpector is Microsoft's work; this independent
project invokes it as an external dependency and does not vendor or modify it.

> **Safety boundary:** this toolkit reads, normalizes, compares, scores, and reports. It has no PLC
> write capability, exploit, payload, fuzzer, denial-of-service behavior, unsolicited discovery, or
> network scanning. Capture refuses to start unless every explicitly enumerated target is within an
> operator-declared CIDR allowlist. Use it only on isolated equipment you own and control.

## Architecture

```mermaid
flowchart LR
  Operator["Operator-approved ips.csv + CIDR allowlist"] --> Gate["Capture safety gate"]
  Gate --> ICS["External Microsoft ICSpector subprocess"]
  ICS --> Raw["Hash-verified raw bundle"]
  Raw --> Adapter["Configurable vendor adapter"]
  Fixtures["Deterministic offline fixtures"] --> Schema["Normalized Snapshot schema"]
  Adapter --> Schema
  Schema --> Diff["Semantic differ"]
  Diff --> Score["Pure heuristics + explainable scoring"]
  Score --> Attack["Review-gated ATT&CK hypotheses"]
  Attack --> Report["Self-contained HTML + Markdown"]
```

Only the capture wrapper can start ICSpector. Everything after normalization is pure, offline
analysis. Adapter layouts and scoring weights are editable YAML data.

## Install

Python 3.9 or newer is required.

```console
python -m pip install -e .
```

For development checks:

```console
python -m pip install -e ".[dev]"
make check
```

## Hardware-free demonstration (under two minutes)

Run these commands from the repository root:

```console
drift fixtures generate --scenario logic_injection
drift diff --case demo --from A --to B
drift report --case demo --diff <diff-id-printed-above>
```

Open `cases/demo/reports/<diff-id>.html`. The report includes scored findings, rule-by-rule score
breakdowns, newly reachable logic, ATT&CK hypotheses, integrity status, unchanged evidence, and
provenance. Try `no_change`, `benign_maintenance`, `task_manipulation`, `stealth_edit`,
`network_capability`, `firmware_change`, or `noisy_recompile` in place of `logic_injection`.

Machine-readable output is available by placing `--json` before the command:

```console
drift --json diff --case demo --from A --to B
```

## Case lifecycle

```console
drift init CASE-2026-001
drift capture --config capture.yaml --case CASE-2026-001
drift list --case CASE-2026-001
drift diff --case CASE-2026-001 --from <snapshot-a> --to <snapshot-b>
drift report --case CASE-2026-001 --diff <diff-id>
drift verify --case CASE-2026-001
drift attack verify
```

The ICSpector path is mandatory in capture configuration. It must point to the reviewed executable
or launcher for the operator's installed version. The toolkit never downloads ICSpector and never
assumes its output layout.

Example capture policy:

```yaml
icspector_path: C:/lab/icspector/icspector.exe
ips_csv: C:/lab/cases/CASE-2026-001/ips.csv
allowlist: [192.0.2.0/28]
protocol: codesys_v3
captured_by: analyst.name
plugin_name: codesys
analyzer_names: [project, logic]
timeout_seconds: 300
# These are passed as a list with shell=False. Confirm them against your ICSpector version.
arguments: ["--ips", "{ips_csv}", "--output", "{raw_output}"]
```

`ips.csv` must have an `ip` column. No default CODESYS port is assumed; declare `port` only after
checking the lab controller and ICSpector configuration. If any IP falls outside `allowlist`, the
command exits before launching the subprocess and names the offending address.

## Configuration and evidence notes

- Snapshot JSON is canonical: sorted keys, compact separators, UTC offsets, LF endings, and a final
  newline. The normalized hash excludes only its self-referential `snapshot_sha256` field.
- Raw directory integrity is a sorted relative-path and file-hash rollup.
- Scoring weights are in `src/drift/config/scoring.yaml`; scores are per finding, monotonic, and
  fully explained. There is deliberately no overall risk percentage.
- Adapter assumptions are in `src/drift/adapters/*_mapping.yaml` and
  [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md).
- All ATT&CK entries ship as `verified: false`. Review with `drift attack verify`; strict report
  preparation rejects unverified mappings.

See [lab setup](docs/LAB_SETUP.md), [snapshot schema](docs/SNAPSHOT_SCHEMA.md), and
[ATT&CK mapping policy](docs/ATTACK_MAPPING.md).

