package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// writeVerdictRecords writes one agent-verdict record per agent of a scan or
// reconcile report, in the format of the launch log (one JSON object per
// line, the members of the 'agent-start' records of 'watch'), so that a log
// shipper reads them like the launch log: the Wazuh rules and the other
// SIEM content for 'watch' records apply to them. path is a file the records
// are appended to (mode 0600, rotated at 10 MiB like the launch log), or "-"
// for standard output. device names the machine for a scan (the same name
// 'watch' writes); empty takes each agent's device from the report, as the
// reconciler normalized it.
func (a *App) writeVerdictRecords(path string, rep *reconcile.Report, source, device string, now time.Time) error {
	for i := range rep.Processes {
		row := &rep.Processes[i]
		if row.Role != reconcile.RoleAgent {
			continue
		}
		d := device
		if d == "" {
			d = row.Device
		}
		rec := watchRecord(row, d, now)
		rec.Event, rec.Source = launchlog.AgentVerdict, source
		if path == "-" {
			rec.V = launchlog.Version
			line, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			fmt.Fprintln(a.Stdout, string(line))
			continue
		}
		if err := launchlog.Append(path, rec); err != nil {
			return err
		}
	}
	return nil
}
