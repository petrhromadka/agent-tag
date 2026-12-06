// Command gen writes the files that carry the verdict language of
// internal/ui: 'go generate ./internal/ui' runs it. With -check it only
// reports the files that are out of date, and exits 1 when there are any.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

func main() {
	check := flag.Bool("check", false, "report the generated files that are out of date instead of writing them")
	root := flag.String("root", filepath.Join("..", ".."), "the root of the repository (go generate runs in internal/ui)")
	flag.Parse()
	stale, err := ui.Generate(*root, !*check)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	for _, f := range stale {
		if *check {
			fmt.Fprintln(os.Stderr, "out of date:", f)
		} else {
			fmt.Println("wrote", f)
		}
	}
	if *check && len(stale) > 0 {
		os.Exit(1)
	}
}
