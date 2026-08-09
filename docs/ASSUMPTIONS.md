# Assumptions requiring lab verification

The software contract has been reconciled against Microsoft ICSpector commit
`8d950467a27cef33fdb838635418be2a19621ff5`. The contract fixtures reproduce the output paths and
field names written by that source. They are not represented as controller captures.

Items still requiring the isolated SoftPLC lab:

1. **CODESYS model and architecture coverage.** ICSpector's parser emits project metadata, symbols,
   tasks, and GEXF graphs only when it recognizes the retained `.app` structure and supported ARM
   layout. Missing artifacts remain explicit adapter warnings.
2. **CODESYS task timing units.** ICSpector retains fields such as `dwInterval` and
   `dwWatchdogTime` without declaring their units. The adapter preserves and compares the raw
   configuration but does not label those values as milliseconds.
3. **CODESYS timestamps.** A timestamp is normalized only when ICSpector supplies an explicit UTC
   offset. Naive or malformed values remain raw evidence and produce a warning.
4. **Live Siemens and Rockwell acquisition.** Their retained output can be imported offline, but
   live capture is disabled. The pinned S7 plugin iterates rack/slot ranges internally, so a
   target-narrow profile must be reviewed before it can satisfy this repository's safety boundary.
5. **ATT&CK for ICS IDs.** Best-effort IDs were checked against official MITRE pages on 2026-08-08.
   Every entry remains `verified: false` until an operator reviews the exact data and date.
   Observations are hypotheses, not attribution.
6. **End-to-end effectiveness.** Precision, recall, false positives, and runtime remain synthetic
   until two retained CODESYS SoftPLC captures are compared with a documented ground truth.
