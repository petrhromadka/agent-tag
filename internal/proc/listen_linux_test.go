package proc

import (
	"encoding/binary"
	"testing"
)

// The samples are as a little-endian kernel prints them.
func littleEndianOnly(t *testing.T) {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the samples are little-endian")
	}
}

func TestParseProcNetTCP(t *testing.T) {
	littleEndianOnly(t)
	tcp := []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   996        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:E1A4 0100007F:2CAA 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 100 0 0 10 0
`)
	got := parseProcNetTCP(tcp)
	if len(got) != 2 {
		t.Fatalf("parseProcNetTCP = %+v, want the two listening sockets", got)
	}
	if got[1].addr != "0.0.0.0" || got[1].port != 8080 || got[1].inode != 22222 {
		t.Errorf("wildcard socket = %+v", got[1])
	}
	if got[0].addr != "127.0.0.1" || got[0].port != 11434 || got[0].inode != 12345 {
		t.Errorf("first socket = %+v", got[0])
	}
}

func TestParseProcNetTCP6(t *testing.T) {
	littleEndianOnly(t)
	// ::1 and :: as the kernel prints them on a little-endian machine.
	tcp6 := []byte(`  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 44444 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:2328 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 100 0 0 10 0
`)
	got := parseProcNetTCP(tcp6)
	if len(got) != 2 {
		t.Fatalf("parseProcNetTCP = %+v", got)
	}
	if got[1].addr != "::" || got[1].port != 9000 {
		t.Errorf("wildcard v6 socket = %+v", got[1])
	}
	if got[0].addr != "::1" || got[0].port != 8080 {
		t.Errorf("v6 socket = %+v", got[0])
	}
}
