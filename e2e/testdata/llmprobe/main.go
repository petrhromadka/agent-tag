// Command llmprobe stands for a custom agent that nobody tagged, in the
// Sysmon end-to-end test: it resolves one host name through the operating
// system's resolver, which on Windows is GetAddrInfoW and so the DNS Client
// service that Sysmon reads for its DNS query event (event 22), and exits.
// The test passes the host of a model API. A failed lookup is fine: Sysmon
// records the query either way. Usage: llmprobe <host>
//
// After the lookup it stays alive until its standard input is closed. Sysmon
// reads DNS queries from an event trace that can deliver them seconds after
// the lookup, and an event for a process that has exited by then is logged
// with an all-zero ProcessGuid and the Image "<unknown process>", which no
// rule can attribute. The test closes the input once Sysmon has logged the
// query.
package main

import (
	"fmt"
	"io"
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
	_, _ = io.Copy(io.Discard, os.Stdin)
}
