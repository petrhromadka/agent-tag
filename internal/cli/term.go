package cli

import (
	"io"
	"os"
)

// isTerminal reports whether r is an interactive terminal: a console or a
// tty, not a pipe, a file or the null device, which are character devices
// too.
func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && fdIsTerminal(f.Fd())
}
