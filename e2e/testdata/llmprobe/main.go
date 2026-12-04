// Command llmprobe stands for a custom agent that nobody tagged, in the
// Sysmon end-to-end test: it resolves one host name through the operating
// system's resolver, which on Windows is GetAddrInfoW and so the DNS Client
// service that Sysmon reads for its DNS query event (event 22), and exits.
// The test passes the host of a model API. A failed lookup is fine: Sysmon
// records the query either way. Usage: llmprobe <host>
package main

import (
	"fmt"
	"net"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: llmprobe <host>")
		os.Exit(2)
	}
	addrs, err := net.LookupHost(os.Args[1])
	fmt.Println(os.Getpid(), os.Args[1], addrs, err)
}
