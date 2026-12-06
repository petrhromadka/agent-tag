// Command fleetgen writes a synthetic fleet directory: snapshots of many hosts
// over many days, in the form 'agent-tag snapshot' writes, for trying the
// fleet pages of the dashboard ('agent-tag dashboard --fleet <dir>') and for
// their screenshots and performance check.
//
//	go run ./scripts/fleetgen --out /tmp/fleet --hosts 500 --days 30
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
)

func main() {
	out := flag.String("out", "", "directory to write into (required)")
	hosts := flag.Int("hosts", 500, "number of hosts")
	days := flag.Int("days", 30, "number of days")
	seed := flag.Uint64("seed", 1, "seed: the same seed gives the same fleet")
	end := flag.String("end", "", "end of the last day, RFC 3339 (default now)")
	gw := flag.Bool("gateway", true, "also write a gateway log")
	hourly := flag.Bool("hourly", false, "four snapshots per host and day instead of one")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "fleetgen: --out is required")
		os.Exit(2)
	}
	cfg := synth.Config{Hosts: *hosts, Days: *days, Seed: *seed, Gateway: *gw, Hourly: *hourly}
	if *end != "" {
		t, err := time.Parse(time.RFC3339, *end)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fleetgen: --end:", err)
			os.Exit(2)
		}
		cfg.End = t
	}
	if err := synth.Generate(*out, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "fleetgen:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d hosts over %d days to %s\n", *hosts, *days, *out)
}
