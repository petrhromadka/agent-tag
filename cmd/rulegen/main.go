// Command rulegen rewrites the agent lists of the detection rules in rules/
// from the agent catalog (catalog/agents.json).
//
//	go run ./cmd/rulegen          rewrite the rule files in place
//	go run ./cmd/rulegen -check   list the files that are out of date; exit status 1 if any
//
// Run it from the repository root, or pass -root. -catalog reads another
// catalog file, for a fork that keeps its own agent list.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/rulegen"
)

func main() {
	root := flag.String("root", ".", "repository root (the directory that holds rules/)")
	file := flag.String("catalog", "", "agent catalog to read (default: catalog/agents.json below -root)")
	check := flag.Bool("check", false, "do not write; list the files that differ and exit with status 1")
	flag.Parse()

	path := *file
	if path == "" {
		path = *root + "/catalog/agents.json"
	}
	cat, err := catalog.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rulegen:", err)
		os.Exit(2)
	}
	changed, err := rulegen.Sync(*root, cat, !*check)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rulegen:", err)
		os.Exit(2)
	}
	for _, f := range changed {
		if *check {
			fmt.Println("out of date:", f)
		} else {
			fmt.Println("updated", f)
		}
	}
	if *check && len(changed) > 0 {
		fmt.Fprintln(os.Stderr, "rulegen: run 'go run ./cmd/rulegen' to rewrite them")
		os.Exit(1)
	}
}
