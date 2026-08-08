# Assumptions requiring lab verification

This file records facts the implementation intentionally does not pretend to know. Update these
items after validating the exact ICSpector build and authorized controller in the isolated lab.

1. **ICSpector directory layouts and filenames.** The three adapters begin with hypothetical
   `project.yaml`, POU, and task exports. Their marker and file paths are editable in
   `src/drift/adapters/*_mapping.yaml`. Missing or malformed files produce reportable warnings.
2. **ICSpector metadata field names.** The initial map expects normalized keys such as
   `project_name`, `pous`, and `tasks`. Small extraction functions degrade to `None` or empty lists.
   Replace the YAML paths and extend extraction only after inspecting real, retained lab output.
3. **CODESYS author and timestamp availability.** Both remain nullable. Absence is displayed as an
   adapter limitation and must not be interpreted as evidence of tampering by itself.
4. **ATT&CK for ICS IDs.** Best-effort IDs were checked against official MITRE pages on 2026-08-08,
   including T0889, T0843, T0821, T0873, and T1693.001. Every entry remains `verified: false` until
   an operator reviews the repository's exact data and date. Observations are hypotheses, not
   attribution.
5. **CODESYS V3 communication port.** No default is encoded. The operator must supply a reviewed
   port if their ICSpector invocation requires one.
6. **ICSpector invocation syntax.** The operator supplies an argument list with `{ips_csv}` and
   `{raw_output}` placeholders. This avoids hard-coding flags that may differ between versions.

