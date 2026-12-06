// Command docsite prepares and checks the documentation site (docs/development.md#documentation-site).
//
// The site is built from the Markdown the repository already has: docs/ (read on GitHub as it is),
// the pages those link to outside docs/ (README, CONTRIBUTING, examples, rules, ...) and the manual
// pages of docs/man. Nothing in the source tree is changed. "stage" writes the generator's input to
// a directory: a copy of the pages with their relative links rewritten for the site, the manual
// pages as Markdown, and zensical.toml with the navigation of docs/README.md. "check" opens the HTML
// the generator wrote and fails on a broken link or anchor, a missing search index, or anything
// that would need the network to display.
//
// Usage:
//
//	go run ./scripts/docsite stage [-out dir]   (default dist/docsite)
//	go run ./scripts/docsite check [-site dir]  (default dist/docsite/site)
//
// scripts/build-docs.sh runs both around the generator (Zensical, pinned in scripts/requirements).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "stage":
		fs := flag.NewFlagSet("stage", flag.ExitOnError)
		out := fs.String("out", "", "output directory (default dist/docsite under the repository root)")
		_ = fs.Parse(os.Args[2:])
		err = runStage(*out)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		site := fs.String("site", "", "built site directory (default dist/docsite/site under the repository root)")
		_ = fs.Parse(os.Args[2:])
		err = runCheck(*site)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "docsite:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: docsite stage [-out dir] | docsite check [-site dir]")
	os.Exit(2)
}

// findRoot returns the repository root: the directory with go.mod above the working directory.
func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod above the working directory; run it inside the repository")
		}
		dir = parent
	}
}
