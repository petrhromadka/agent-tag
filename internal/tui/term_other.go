//go:build !windows

package tui

import "os"

// prepareOutput readies the output terminal; Unix terminals need nothing.
// The returned function undoes it.
func prepareOutput(out *os.File) (func(), error) { return func() {}, nil }
