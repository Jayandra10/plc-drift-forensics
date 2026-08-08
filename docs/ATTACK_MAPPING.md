# ATT&CK for ICS mapping policy

Mappings are investigative hypotheses, never proof of a technique, malicious intent, actor, or
attribution. Authorized maintenance can create the same observations.

| ID | Name | Tactic | Observations mapped |
|---|---|---|---|
| T0889 | Modify Program | Persistence | POU additions/removals/logic, call graph, network logic |
| T0843 | Program Download | Lateral Movement | New POU where download/append is one possible transfer mechanism |
| T0821 | Modify Controller Tasking | Execution | Task additions/removals, timing, assignments, priority/watchdog/type |
| T0873 | Project File Infection | Persistence | Metadata, authorship, and timestamp anomalies |
| T1693.001 | Modify Firmware: System Firmware | Persistence / Inhibit Response Function / Impair Process Control | Firmware version drift |

The YAML source is `src/drift/attack/techniques.yaml`. Category entries include a short
observation-specific justification phrased as “could be consistent with.” Rule entries can add a
second path to the same technique without duplicating it in a finding.

These IDs were checked against official MITRE ATT&CK pages on 2026-08-08, but all entries ship with
`verified: false` because the operator owns the evidentiary review:

```console
drift attack verify
```

Review each official source URL, revision date, name, tactic, and local justification. Change
`verified` only through the organization's controlled review process. `drift diff --strict-attack`
fails if it would emit any mapping that remains unverified. Non-strict reports display verification
status and automatically list every unverified mapping as a limitation.

