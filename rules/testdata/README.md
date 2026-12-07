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

## The OWASP lists

`owasp-agentic-2026.tsv`, `owasp-llm-2025.tsv` and `owasp-nhi-2025.tsv` pin the three OWASP lists that
`rules/frameworks.json` maps to, one `id<TAB>title` line per item (10 each). `go test ./rules -run
Frameworks` fails when the mapping has an item, a coverage entry or an id in any verdict, reason, finding or
rule that is not in them, when a title differs (OWASP writes "and" and "&" for the same title; the test
treats them alike), and when a listed id is missing from the mapping. They were copied on 2026-12-07 from:

- OWASP Top 10 for Agentic Applications 2026: ids and titles from
  <https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/>
  (published 2025-12-09; it names ASI01 to ASI10 and spells titles 2, 3 and 6 shorter or with "&") and
  the titles of ASI02, ASI03 and ASI06 as <https://www.techrepublic.com/article/news-owasp-ai-agent-risk-list/>
  (2025-12-19) and <https://learn.snyk.io/learning-paths/owasp-top-10-agentic/> (2026-06-19) write them. The
  PDF of the list itself was not read.
- OWASP Top 10 for LLM Applications 2025: <https://genai.owasp.org/llm-top-10/> (LLM01:2025 to LLM10:2025).
- OWASP Non-Human Identities Top 10 2025: <https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/>
  (NHI1:2025 to NHI10:2025).

To move to a newer edition, rewrite the file from its page, change `sources` in `rules/frameworks.json` and
run `go test ./rules ./internal/framework`.
