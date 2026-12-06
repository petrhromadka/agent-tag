// Package rules holds the detection content of agent-tag (KQL, Sigma,
// Falcon, Elastic, osquery, Sysmon and Wazuh files) and embeds the files the
// connectors use. Its tests check the content against the agent catalog and
// run it where CI can (Kusto emulator, Sigma, Wazuh).
package rules

import "embed"

// FS holds the rule files the connectors of 'agent-tag reconcile --from' and
// '--push' use as they are shipped: the export queries they run by default,
// the Defender verdict rules they deploy and the Elastic lookup index they
// create, and frameworks.json (the mapping to threat frameworks, see package
// internal/framework). Paths are relative to this directory, e.g.
// "kql/reconcile-export.kql".
//
//go:embed frameworks.json kql/*.kql kql/verdicts/*.kql elastic/*.json elastic/*.ndjson crowdstrike/*.txt
var FS embed.FS

// File returns a shipped rule file by its path relative to this directory. It
// panics for a path that is not embedded: callers name files of this tree.
func File(path string) []byte {
	b, err := FS.ReadFile(path)
	if err != nil {
		panic("rules: " + err.Error())
	}
	return b
}
