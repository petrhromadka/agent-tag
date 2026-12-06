package syslog_test

// Tests of the "syslog" target against local TCP, UDP and TLS listeners that
// parse what they receive: RFC 5424 messages, framed by octet counting
// (RFC 6587 section 3.4.1, RFC 5425 section 4.3) over TCP and TLS and one to a
// datagram (RFC 5426) over UDP.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/syslog"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// message is a parsed RFC 5424 message.
type message struct {
	Raw                                     string
	Pri, Version                            int
	Timestamp, Host, App, ProcID, MsgID, SD string
	Payload                                 string
}

func (m message) Facility() int { return m.Pri / 8 }
func (m message) Severity() int { return m.Pri % 8 }

// parse reads <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG.
func parse(t *testing.T, raw string) message {
	t.Helper()
	m := message{Raw: raw}
	if !strings.HasPrefix(raw, "<") {
		t.Fatalf("no PRI in %q", raw)
	}
	end := strings.IndexByte(raw, '>')
	pri, err := strconv.Atoi(raw[1:end])
	if err != nil || end > 4 {
		t.Fatalf("bad PRI in %q", raw)
	}
	m.Pri = pri
	f := strings.SplitN(raw[end+1:], " ", 8)
	if len(f) != 8 || f[0] != "1" {
		t.Fatalf("not an RFC 5424 message: %q", raw)
	}
	m.Version = 1
	m.Timestamp, m.Host, m.App, m.ProcID, m.MsgID, m.SD, m.Payload = f[1], f[2], f[3], f[4], f[5], f[6], f[7]
	if _, err := time.Parse(time.RFC3339Nano, m.Timestamp); err != nil {
		t.Errorf("TIMESTAMP %q: %v", m.Timestamp, err)
	}
	return m
}

// readFrames reads octet-counted frames until the connection ends.
func readFrames(r io.Reader, emit func(string)) {
	br := bufio.NewReader(r)
	for {
		var n int
		var b byte
		var err error
		for {
			if b, err = br.ReadByte(); err != nil {
				return
			}
			if b == ' ' {
				break
			}
			if b < '0' || b > '9' {
				emit(fmt.Sprintf("!bad length byte %q", b))
				return
			}
			n = n*10 + int(b-'0')
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			emit("!short frame")
			return
		}
		emit(string(buf))
	}
}

// listener collects what it receives.
type listener struct {
	addr string
	ln   net.Listener
	pc   net.PacketConn

	mu    sync.Mutex
	msgs  []string
	conns int
	// closeAfter closes each connection after this many frames (0: never).
	closeAfter int
}

func (l *listener) messages() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.msgs...)
}

func (l *listener) wait(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := l.messages(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("got %d messages, want %d: %q", len(l.messages()), n, l.messages())
	return nil
}

func (l *listener) add(s string) {
	l.mu.Lock()
	l.msgs = append(l.msgs, s)
	l.mu.Unlock()
}

func listenTCP(t *testing.T) *listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{ln: ln, addr: ln.Addr().String()}
	go l.serve(t, ln)
	t.Cleanup(func() { ln.Close() })
	return l
}

func (l *listener) serve(t *testing.T, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		l.mu.Lock()
		l.conns++
		limit := l.closeAfter
		l.mu.Unlock()
		go func() {
			defer c.Close()
			n := 0
			readFrames(c, func(s string) {
				l.add(s)
				if n++; limit > 0 && n >= limit {
					c.Close()
				}
			})
		}()
	}
}

func listenUDP(t *testing.T) *listener {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{pc: pc, addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 70000)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			l.add(string(buf[:n]))
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return l
}

// pki makes a CA and a server certificate for 127.0.0.1 and writes the CA as
// ca.pem into dir.
func pki(t *testing.T, dir string) tls.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent-tag test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "syslog.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"syslog.test"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
}

func listenTLS(t *testing.T, cert tls.Certificate) *listener {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	l := &listener{ln: ln, addr: ln.Addr().String()}
	go l.serve(t, ln)
	t.Cleanup(func() { ln.Close() })
	return l
}

func target(t *testing.T, dir string, cfg map[string]any) (connector.EventTarget, *connector.Env) {
	t.Helper()
	env, _ := connectortest.Env(t, "syslog")
	env.Dir = dir
	env.Version = "0.36.0"
	raw, _ := json.Marshal(cfg)
	tg, err := syslog.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := tg.(io.Closer); ok {
		t.Cleanup(func() { c.Close() })
	}
	return tg, env
}

func TestSyslogTCPOctetCountingAndRFC5424Header(t *testing.T) {
	l := listenTCP(t)
	tg, _ := target(t, t.TempDir(), map[string]any{"address": l.addr, "transport": "tcp", "format": "cef"})
	events := connectortest.Events(6)
	events[0].Agent = "Zoë-é" // multi-byte: the length counts bytes
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 6 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	got := l.wait(t, 6)
	for i, raw := range got {
		if strings.HasPrefix(raw, "!") {
			t.Fatalf("frame %d: %s", i, raw)
		}
		m := parse(t, raw)
		if m.App != "agent-tag" || m.ProcID != "-" || m.SD != "-" || m.Facility() != 16 {
			t.Errorf("message %d header: %+v", i, m)
		}
		if m.Host != events[i].Device {
			t.Errorf("message %d hostname %q, want the device %q", i, m.Host, events[i].Device)
		}
		if want := string(events[i].Kind); m.MsgID != want {
			t.Errorf("message %d MSGID %q, want %q", i, m.MsgID, want)
		}
		if want := events[i].Time.UTC().Format("2006-01-02T15:04:05.000Z"); m.Timestamp != want {
			t.Errorf("message %d TIMESTAMP %q, want %q", i, m.Timestamp, want)
		}
		if !strings.HasPrefix(m.Payload, "CEF:0|agent-tag|agent-tag|0.36.0|") || !strings.Contains(m.Payload, " externalId="+events[i].ID()) {
			t.Errorf("message %d payload %q", i, m.Payload)
		}
	}
	// severity: verified verdict informational (6), claim that does not hold error (3),
	// unsafe-mode finding warning (4), allowed call informational, denied call warning, rejected gateway request warning
	var sev []int
	for _, raw := range got {
		sev = append(sev, parse(t, raw).Severity())
	}
	if fmt.Sprint(sev) != "[6 3 4 6 4 4]" {
		t.Errorf("severities %v, want [6 3 4 6 4 4]", sev)
	}
}

func TestSyslogPayloadFormats(t *testing.T) {
	for format, check := range map[string]func(t *testing.T, payload string){
		"cef":  func(t *testing.T, p string) { mustPrefix(t, p, "CEF:0|") },
		"leef": func(t *testing.T, p string) { mustPrefix(t, p, "LEEF:2.0|agent-tag|agent-tag|0.36.0|") },
		"ocsf": func(t *testing.T, p string) {
			var m map[string]any
			if err := json.Unmarshal([]byte(p), &m); err != nil {
				t.Fatalf("not JSON: %v: %q", err, p)
			}
			if m["class_uid"] == nil || m["metadata"].(map[string]any)["version"] != siemfmt.OCSFVersion {
				t.Errorf("not an OCSF event: %v", m)
			}
		},
	} {
		t.Run(format, func(t *testing.T) {
			l := listenUDP(t)
			tg, _ := target(t, t.TempDir(), map[string]any{"address": l.addr, "transport": "udp", "format": format, "facility": "auth", "hostname": "forwarder-1"})
			if d, err := tg.Send(t.Context(), connectortest.Events(6)); err != nil || d.Done != 6 {
				t.Fatalf("delivery %+v, err %v", d, err)
			}
			for _, raw := range l.wait(t, 6) {
				m := parse(t, raw)
				if m.Host != "forwarder-1" || m.Facility() != 4 {
					t.Errorf("header %+v", m)
				}
				check(t, m.Payload)
			}
		})
	}
}

func mustPrefix(t *testing.T, s, prefix string) {
	t.Helper()
	if !strings.HasPrefix(s, prefix) {
		t.Errorf("%q does not start with %q", s, prefix)
	}
}

// The OCSF payload, with a line break in an argument, stays one frame.
func TestSyslogPayloadWithLineBreaksIsOneMessage(t *testing.T) {
	l := listenTCP(t)
	tg, _ := target(t, t.TempDir(), map[string]any{"address": l.addr, "format": "ocsf"})
	events := connectortest.Events(2)
	events[0].Summary = "rm -rf /\n<134>1 2026-12-06T00:00:00.000Z forged host - - - forged line"
	events[0].Detail = "x\r\ny"
	if _, err := tg.Send(t.Context(), events); err != nil {
		t.Fatal(err)
	}
	got := l.wait(t, 2)
	if len(got) != 2 {
		t.Fatalf("%d frames", len(got))
	}
	for _, raw := range got {
		if strings.ContainsAny(raw, "\r\n") {
			t.Errorf("a line break in %q", raw)
		}
	}
}

func TestSyslogUDPOneMessagePerDatagram(t *testing.T) {
	l := listenUDP(t)
	tg, _ := target(t, t.TempDir(), map[string]any{"address": l.addr, "transport": "udp"})
	if _, err := tg.Send(t.Context(), connectortest.Events(4)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range l.wait(t, 4) {
		m := parse(t, raw)
		if strings.ContainsAny(m.Payload, "\n") {
			t.Errorf("payload %q", m.Payload)
		}
	}
	if err := tg.Check(t.Context()); err == nil || !errors.Is(err, connector.ErrUnverifiable) {
		t.Errorf("a UDP check says it cannot verify: %v", err)
	}
}

func TestSyslogTLSWithAGeneratedCertificate(t *testing.T) {
	dir := t.TempDir()
	l := listenTLS(t, pki(t, dir))
	tg, _ := target(t, dir, map[string]any{"address": l.addr, "transport": "tls", "format": "leef", "tls": map[string]any{"ca_file": "ca.pem"}})
	if err := tg.Check(t.Context()); err != nil {
		t.Fatalf("check: %v", err)
	}
	if d, err := tg.Send(t.Context(), connectortest.Events(5)); err != nil || d.Done != 5 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	for _, raw := range l.wait(t, 5) {
		if m := parse(t, raw); !strings.HasPrefix(m.Payload, "LEEF:2.0|") {
			t.Errorf("payload %q", m.Payload)
		}
	}
	// the connection is kept for the next batch
	if _, err := tg.Send(t.Context(), connectortest.Events(2)); err != nil {
		t.Fatal(err)
	}
	l.wait(t, 7)
	l.mu.Lock()
	conns := l.conns
	l.mu.Unlock()
	if conns != 2 { // one for Check, one kept
		t.Errorf("%d connections", conns)
	}
}

func TestSyslogTLSRefusesAServerItDoesNotTrust(t *testing.T) {
	dir := t.TempDir()
	l := listenTLS(t, pki(t, dir))
	// no ca_file: the system roots do not know the test CA
	tg, _ := target(t, dir, map[string]any{"address": l.addr, "transport": "tls"})
	_, err := tg.Send(t.Context(), connectortest.Events(1))
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err %v", err)
	}
	if len(l.messages()) != 0 {
		t.Error("an event reached a server that is not trusted")
	}
	// the right name is checked too
	tg, _ = target(t, dir, map[string]any{"address": l.addr, "transport": "tls", "server_name": "other.test", "tls": map[string]any{"ca_file": "ca.pem"}})
	if _, err := tg.Send(t.Context(), connectortest.Events(1)); err == nil {
		t.Error("a certificate for another name was accepted")
	}
	tg, _ = target(t, dir, map[string]any{"address": l.addr, "transport": "tls", "server_name": "syslog.test", "tls": map[string]any{"ca_file": "ca.pem"}})
	if _, err := tg.Send(t.Context(), connectortest.Events(1)); err != nil {
		t.Errorf("the certificate's own name: %v", err)
	}
}

// A collector that closes the connection is found before the next batch: it is
// opened again and nothing is written into the dead one.
func TestSyslogReconnectsAfterTheCollectorClosed(t *testing.T) {
	l := listenTCP(t)
	l.mu.Lock()
	l.closeAfter = 3
	l.mu.Unlock()
	tg, _ := target(t, t.TempDir(), map[string]any{"address": l.addr})
	if _, err := tg.Send(t.Context(), connectortest.Events(3)); err != nil {
		t.Fatal(err)
	}
	l.wait(t, 3)
	time.Sleep(100 * time.Millisecond) // the FIN arrives
	if _, err := tg.Send(t.Context(), connectortest.Events(3)); err != nil {
		t.Fatal(err)
	}
	if got := l.wait(t, 6); len(got) != 6 {
		t.Fatalf("%d messages", len(got))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns != 2 {
		t.Errorf("%d connections, want a second one after the close", l.conns)
	}
}

func TestSyslogDropsAMessageOverTheLimitAndSaysSo(t *testing.T) {
	l := listenTCP(t)
	tg, env := target(t, t.TempDir(), map[string]any{"address": l.addr, "max_message_bytes": 600})
	var logged []string
	env.Logf = func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	events := connectortest.Events(3)
	events[1].Detail = strings.Repeat("x", 900)
	d, err := tg.Send(t.Context(), events)
	if err != nil || d.Done != 3 || d.Dropped != 1 {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if got := l.wait(t, 2); len(got) != 2 {
		t.Errorf("%d messages", len(got))
	}
	if len(logged) != 1 || !strings.Contains(logged[0], events[1].ID()) {
		t.Errorf("log %q", logged)
	}
}

func TestSyslogConnectionFailureIsAnErrorAndCheckSaysSo(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	tg, _ := target(t, t.TempDir(), map[string]any{"address": addr})
	d, err := tg.Send(t.Context(), connectortest.Events(2))
	if err == nil || d.Done != 0 || !strings.Contains(err.Error(), "connect to "+addr) {
		t.Fatalf("delivery %+v, err %v", d, err)
	}
	if err := tg.Check(t.Context()); err == nil {
		t.Error("check of a closed port")
	}
}

func TestSyslogConfiguration(t *testing.T) {
	env, _ := connectortest.Env(t, "syslog")
	for name, cfg := range map[string]string{
		"no address":          `{}`,
		"no port":             `{"address":"syslog.example.com"}`,
		"a bad transport":     `{"address":"syslog.example.com:514","transport":"sctp"}`,
		"a bad format":        `{"address":"syslog.example.com:514","format":"json"}`,
		"a bad facility":      `{"address":"syslog.example.com:514","facility":"local9"}`,
		"tls options on tcp":  `{"address":"syslog.example.com:514","transport":"tcp","server_name":"x"}`,
		"a half client cert":  `{"address":"syslog.example.com:6514","transport":"tls","client_cert_file":"c.pem"}`,
		"a tiny message size": `{"address":"syslog.example.com:514","max_message_bytes":10}`,
		"unknown option":      `{"address":"syslog.example.com:514","verify":false}`,
	} {
		if _, err := syslog.NewTarget([]byte(cfg), env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, cfg := range []string{
		`{"address":"syslog.example.com:514"}`,
		`{"address":"[::1]:514","transport":"udp","format":"ocsf","facility":"local7"}`,
		`{"address":"syslog.example.com:6514","transport":"tls","facility":"19"}`,
	} {
		if _, err := syslog.NewTarget([]byte(cfg), env); err != nil {
			t.Errorf("%s: %v", cfg, err)
		}
	}
}
