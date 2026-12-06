# OCSF 1.10, trimmed

A trimmed copy of the Open Cybersecurity Schema Framework schema, for the tests of `internal/siemfmt`
and `internal/reconcile` (the validator is `internal/siemfmt/ocsfschema`). Nothing here is read by the
`agent-tag` binary.

| | |
| --- | --- |
| Source | https://github.com/ocsf/ocsf-schema |
| Release | `1.10` (`version.json`: `1.10.0`), published 2026-11-20 |
| Commit | `2d209039d9c476ab76e83fb58b6f99374d40a994` ("Release prep for v1.10.0 (#1836)") |
| License | Apache License 2.0, the `LICENSE` and `NOTICE` of the repository at that commit are in this directory |

## What was trimmed

- **Classes, objects and profiles** are copied byte for byte from the commit, and only those that the
  events of agent-tag use, directly or by `extends` and `$include`: the classes `file_activity` (1001),
  `process_activity` (1007), `detection_finding` (2004) and `api_activity` (6003) with `system`,
  `application`, `finding` and `base_event`; the profiles they include; the objects the events fill in
  and their parents. The test `TestOCSFSchema` fails for a file here that no event of the tests loads,
  so the copy cannot grow unnoticed.
- **`categories.json` and `version.json`** are copied as they are.
- **`dictionary.json`** keeps its caption, description, name and all of its `types`, and only those
  `attributes` whose name some copied file's `attributes` names (the rest of the 3000 attributes of the
  dictionary are of classes and objects that are not here). It is rewritten with two-space indentation;
  the entries are the commit's.

To move to another release: copy the same files from its commit, cut the dictionary the same way, run
`go test ./internal/siemfmt ./internal/reconcile -update` and read the diff of the golden files.
