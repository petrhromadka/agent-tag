package forward

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// MaxBehindCount is where Behind stops counting.
const MaxBehindCount = 100_000

// ErrCursorLost reports a cursor whose line is not in the log any more.
var ErrCursorLost = errors.New("the cursor's line is not in the log")

// Behind counts the records of the log after the cursor: what a forwarder
// would send now (checkpoint lines and blank lines are no records). It stops at
// MaxBehindCount and says so with capped. The log that does not exist has none.
func Behind(logPath string, ls *LogState) (n int, capped bool, err error) {
	files := chain.Discover(logPath)
	if len(files) == 0 {
		return 0, false, nil
	}
	idx := 0
	var off int64
	if !ls.Fresh() {
		i, o, ok := resume(files, logPath, ls.Position)
		if !ok {
			return 0, false, ErrCursorLost
		}
		idx, off = i, o
	}
	for ; idx < len(files); idx++ {
		f, err := os.Open(files[idx])
		if err != nil {
			return n, false, err
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return n, false, err
		}
		off = 0
		r := bufio.NewReaderSize(f, 256<<10)
		for {
			line, rerr := r.ReadBytes('\n')
			complete := len(line) > 0 && line[len(line)-1] == '\n'
			if t := bytes.TrimSpace(line); len(t) > 0 && (complete || idx < len(files)-1) && !chain.IsCheckpoint(t) {
				if n++; n >= MaxBehindCount {
					f.Close()
					return n, true, nil
				}
			}
			if rerr != nil {
				break
			}
		}
		f.Close()
	}
	return n, false, nil
}
