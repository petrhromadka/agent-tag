// Command stubagent does nothing for a while. scripts/wazuh/record-events.sh and the active response
// checks build it as "claude": a real executable the agent catalog knows by its process name, without
// the tag a launcher would give it.
package main

import (
	"os"
	"strconv"
	"time"
)

func main() {
	d := 10 * time.Minute
	if len(os.Args) > 1 {
		if n, err := strconv.Atoi(os.Args[1]); err == nil {
			d = time.Duration(n) * time.Second
		}
	}
	time.Sleep(d)
}
