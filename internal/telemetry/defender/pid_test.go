package defender_test

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
)

// TestProcessIDRange pins the fix of CodeQL go/incorrect-integer-conversion: a
// process id column that does not fit the int a process id is kept in is an
// error that names the column, never a number that wrapped around.
func TestProcessIDRange(t *testing.T) {
	read := func(pid string) (pids []int, err error) {
		doc := `[{"Timestamp":"2026-12-01T10:00:30Z","DeviceName":"build-1","ActionType":"ProcessCreated",` +
			`"ProcessCreationTime":"2026-12-01T10:00:29Z","ProcessId":` + pid + `}]`
		err = defender.Read(strings.NewReader(doc), func(e telemetry.ProcessEvent) error {
			pids = append(pids, e.PID)
			return nil
		})
		return pids, err
	}
	for _, tt := range []struct {
		pid     string
		want    int
		wantErr bool
	}{
		{pid: "4300", want: 4300},
		{pid: `"4300"`, want: 4300},
		{pid: "4300.0", want: 4300},
		{pid: "2147483647", want: 2147483647},
		{pid: "2147483648", wantErr: true},          // one past the largest int32
		{pid: "4294967296", wantErr: true},          // 2^32: wraps to 0 on a 32-bit int
		{pid: "9223372036854775807", wantErr: true}, // the largest int64
		{pid: "9223372036854775808", wantErr: true}, // does not fit an int64
		{pid: "1e300", wantErr: true},
		{pid: "-1", wantErr: true},
		{pid: "-4294967295", wantErr: true},
		{pid: "4300.5", wantErr: true},
		{pid: `"abc"`, wantErr: true},
	} {
		pids, err := read(tt.pid)
		switch {
		case tt.wantErr && err == nil:
			t.Errorf("ProcessId %s: read %v, want an error", tt.pid, pids)
		case tt.wantErr && !strings.Contains(err.Error(), "ProcessId") || tt.wantErr && !strings.Contains(err.Error(), "is not a process id"):
			t.Errorf("ProcessId %s: error %q does not name the column and say it is not a process id", tt.pid, err)
		case !tt.wantErr && err != nil:
			t.Errorf("ProcessId %s: %v", tt.pid, err)
		case !tt.wantErr && (len(pids) != 1 || pids[0] != tt.want):
			t.Errorf("ProcessId %s: pids %v, want [%d]", tt.pid, pids, tt.want)
		}
	}
}
