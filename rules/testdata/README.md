# rules/testdata

`atlas-v2026.11.tsv` is the pinned list of the ids of MITRE ATLAS release **v2026.11**, the release
that `rules/frameworks.json` maps to. `go test ./rules ./internal/framework` fails when the mapping
names an id that is not in it, or a name or a tactic that differs from it.

- Source: release `v2026.11` of <https://github.com/mitre-atlas/atlas-data> (published 2026-11-27),
  asset `ATLAS-2026.11.yaml`, SHA-256
  `e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce` (the asset GitHub reports; it
  is what `dist/ATLAS-latest.yaml` pointed to on that day).
- Columns, tab separated: `kind` (`technique`, `mitigation` or `tactic`), `id`, `name`, and for a
  technique the ids of its tactics, comma separated (from the `achieves` relationships of the data).
- Counts: 235 techniques and sub-techniques, 44 mitigations, 16 tactics.

To move to a newer ATLAS release, download its YAML, rewrite the file with the same columns, change
`sources.atlas` in `rules/frameworks.json` and run `go test ./rules ./internal/framework`: an id that
the new release removed or renamed shows up as a failure.
