# Microsoft ICSpector integration contract

## Reviewed upstream

| Item | Pinned value |
|---|---|
| Repository | `https://github.com/microsoft/ics-forensics-tools.git` |
| Commit | `8d950467a27cef33fdb838635418be2a19621ff5` |
| Python environment | Separate Python 3.10 virtual environment |
| Live acquisition profile | `CodeSysV3` only |
| Analyzers | `CS3RawFileParser`, then `CS3BlockLogic --logic_all` |

Microsoft's source remains external and unmodified. The lock, setup script, and launcher verify the
reviewed commit before use. The Windows environment records a pinned `netifaces2` compatibility
wheel because the unmaintained upstream `netifaces` release has no Python 3.10 Windows wheel.

## Source-defined output mapping

| ICSpector output | Normalized evidence |
|---|---|
| `project_info.json` | Project name, version, author, timestamp, raw metadata |
| `taskinfo.json` | Task identity, type, priority, assignments, raw static configuration |
| `symbols.csv` | Named program and library artifacts |
| `function_addresses.csv` | Retained and included in the raw-bundle integrity hash |
| `call_graph/*.gexf` | POU call edges and task reachability |
| downloaded `.app` files | Retained file hashes; never interpreted as editable source |
| S7 parsed JSON | Offline block, author, MC7/STL, identity, and network evidence |
| Rockwell parsed JSON | Offline module, task, program, routine, and base64 code evidence |

CODESYS source text is not emitted by this ICSpector analyzer. The adapter therefore hashes a
canonical semantic representation of symbols, APP hashes, and call-graph edges. Reports must not
describe those hashes as recovered IEC 61131-3 source.

## Safety decisions

- Capture accepts explicit IP addresses only; CIDR discovery input is rejected before ICSpector.
- Every IP must fall inside the operator's declared allowlist.
- Commands are fixed argument lists with `shell=False`; capture YAML cannot inject shell text.
- CODESYS CSV credential values are redacted from logs and failure JSON.
- Partial raw output is hashed and retained when a stage fails.
- Siemens and Rockwell live acquisition are disabled. Their evidence adapters are offline-only
  until target-narrow upstream execution profiles are reviewed.
- Adapter parsing performs no socket, subprocess, or PLC operation.

## Validation boundary

The committed fixtures reproduce source-defined paths and fields and validate normalization,
hashing, call-graph drift, and task drift. They do not replace the remaining CODESYS SoftPLC test.
End-to-end performance claims require retained before/after captures and documented ground truth.
