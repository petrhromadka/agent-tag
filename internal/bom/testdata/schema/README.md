# Pinned CycloneDX 1.6 JSON schema

The three files are copied unchanged from the CycloneDX specification repository
(<https://github.com/CycloneDX/specification>, directory `schema/`, commit
`268705713f7096049b94bff0ad7a069ed693c350`, fetched 2026-12-06). They are published under the
Apache License 2.0, as their `$comment` says.

| File | SHA-256 |
| --- | --- |
| `bom-1.6.schema.json` | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | `4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359` |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

`bom-1.6.schema.json` refers to the other two. `TestSchemaFilesArePinned` checks the hashes, so a
changed schema is a deliberate edit of this file too; `TestBOMSchema` validates every BOM the package
writes against it, with the small validator in `schema_test.go` (the repository takes no module for it).
