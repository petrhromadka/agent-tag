// Package syslog sends the events of 'agent-tag forward' to a syslog
// collector (target type "syslog"): RFC 5424 messages over UDP (RFC 5426), TCP
// with octet counting (RFC 6587) or TLS (RFC 5425), whose payload is a CEF or
// LEEF line or an OCSF JSON object (docs/siem-formats.md).
//
// The message is
//
//	<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
//
// where PRI is facility * 8 + severity (the facility is configurable, local0
// by default; the severity follows the event's: informational is 6, low 5,
// medium 4, high 3, critical 2), TIMESTAMP is the event's time in RFC 3339 UTC
// with milliseconds, HOSTNAME is the device the event is about (or the
// configured name), APP-NAME is agent-tag, PROCID is "-", MSGID is the event's
// kind (verdict, finding, enforcement, action, approval, gateway), the
// structured data is "-" and MSG is the payload. The payload has no byte order
// mark: RFC 5424 allows MSG-ANY, and a CEF or LEEF parser that looks for the
// prefix "CEF:" or "LEEF:" would miss it behind one.
//
// TCP and TLS use octet counting: "<length> <message>" with the length in
// bytes, so a payload with a line break needs no escape and a reader never
// guesses where a message ends. UDP sends one message per datagram. TLS
// verifies the server's certificate against the system roots and ca_file (there
// is no option to skip verification), at TLS 1.2 or later, and presents a client
// certificate when client_cert_file and client_key_file are set.
//
// A connection is kept between batches; one that the collector closed is found
// by a read before the next batch and opened again, and so is one that fails a
// write. Syslog has no acknowledgement, in any transport: what Send wrote into a
// connection that breaks in the same moment, or into a datagram that the network
// drops, is lost without an error, and a message that was written when the error
// came is written again, so it may arrive twice. A sink that must not lose events
// needs a target with an acknowledgement (splunk-hec, sentinel-logs, otlp-http).
//
// Contract-tested against local TCP, UDP and TLS listeners that parse the
// frames; not tested against a live collector.
package syslog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Type is the target type.
const Type = "syslog"

// Defaults.
const (
	// DefaultMaxMessage is the largest message sent, in bytes: the largest
	// UDP payload that fits a datagram. A collector that takes less (rsyslog
	// and syslog-ng default to 8192) needs a lower max_message_bytes.
	DefaultMaxMessage = 65000
	// DefaultAppName is the APP-NAME field.
	DefaultAppName = "agent-tag"
	ioTimeout      = 15 * time.Second
)

type config struct {
	Address       string `json:"address"`
	Transport     string `json:"transport"`
	Format        string `json:"format"`
	Facility      string `json:"facility"`
	Hostname      string `json:"hostname"`
	AppName       string `json:"app_name"`
	MaxMessage    int    `json:"max_message_bytes"`
	ServerName    string `json:"server_name"`
	ClientCert    string `json:"client_cert_file"`
	ClientKey     string `json:"client_key_file"`
	connector.TLS `json:"tls"`
}

type target struct {
	env       *connector.Env
	cfg       config
	format    siemfmt.Format
	facility  int
	transport string
	tlsConf   *tls.Config
	dial      func(ctx context.Context) (net.Conn, error)

	mu   sync.Mutex
	conn net.Conn
}

var facilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8,
	"cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13, "alert": 14, "clock": 15,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// NewTarget builds the "syslog" target.
func NewTarget(raw json.RawMessage, env *connector.Env) (connector.EventTarget, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	t := &target{env: env, cfg: cfg, transport: strings.ToLower(cfg.Transport), facility: 16}
	switch t.transport {
	case "":
		t.transport = "tcp"
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("%s: transport %q: want udp, tcp or tls", env.Name, cfg.Transport)
	}
	host, port, err := net.SplitHostPort(cfg.Address)
	if err != nil || host == "" {
		def := map[string]string{"udp": "514", "tcp": "514", "tls": "6514"}[t.transport]
		return nil, fmt.Errorf("%s: address %q: want host:port such as syslog.example.com:%s", env.Name, cfg.Address, def)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("%s: address %q: %q is not a port", env.Name, cfg.Address, port)
	}
	f := cfg.Format
	if f == "" {
		f = "cef"
	}
	if t.format, err = siemfmt.ParseFormat(f); err != nil {
		return nil, fmt.Errorf("%s: format: %w", env.Name, err)
	}
	if cfg.Facility != "" {
		fac := strings.ToLower(cfg.Facility)
		n, ok := facilities[fac]
		if !ok {
			var perr error
			if n, perr = strconv.Atoi(fac); perr != nil || n < 0 || n > 23 {
				return nil, fmt.Errorf("%s: facility %q: want a name such as local0 or auth, or a number 0 to 23", env.Name, cfg.Facility)
			}
		}
		t.facility = n
	}
	if t.cfg.AppName == "" {
		t.cfg.AppName = DefaultAppName
	}
	if t.cfg.MaxMessage == 0 {
		t.cfg.MaxMessage = DefaultMaxMessage
	}
	if t.cfg.MaxMessage < 480 || t.cfg.MaxMessage > 1<<20 {
		return nil, fmt.Errorf("%s: max_message_bytes %d: want 480 to 1048576", env.Name, t.cfg.MaxMessage)
	}
	if t.transport != "tls" && (cfg.CAFile != "" || cfg.ServerName != "" || cfg.ClientCert != "" || cfg.ClientKey != "") {
		return nil, fmt.Errorf("%s: ca_file, server_name, client_cert_file and client_key_file apply to transport tls only", env.Name)
	}
	if t.transport == "tls" {
		if t.tlsConf, err = t.tlsConfig(host); err != nil {
			return nil, err
		}
	}
	d := net.Dialer{Timeout: ioTimeout}
	network := map[string]string{"udp": "udp", "tcp": "tcp", "tls": "tcp"}[t.transport]
	t.dial = func(ctx context.Context) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, cfg.Address)
		if err != nil || t.tlsConf == nil {
			return c, err
		}
		tc := tls.Client(c, t.tlsConf)
		_ = tc.SetDeadline(time.Now().Add(ioTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		return tc, nil
	}
	return t, nil
}

func (t *target) tlsConfig(host string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if t.cfg.ServerName != "" {
		c.ServerName = t.cfg.ServerName
	}
	if t.cfg.CAFile != "" {
		pem, err := os.ReadFile(t.env.Path(t.cfg.CAFile))
		if err != nil {
			return nil, fmt.Errorf("%s: ca_file: %w", t.env.Name, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: ca_file %s: no PEM certificate in it", t.env.Name, t.cfg.CAFile)
		}
		c.RootCAs = pool
	}
	if (t.cfg.ClientCert == "") != (t.cfg.ClientKey == "") {
		return nil, fmt.Errorf("%s: client_cert_file and client_key_file go together", t.env.Name)
	}
	if t.cfg.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(t.env.Path(t.cfg.ClientCert), t.env.Path(t.cfg.ClientKey))
		if err != nil {
			return nil, fmt.Errorf("%s: client certificate: %w", t.env.Name, err)
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

// syslogSeverity maps an OCSF severity id to a syslog severity.
func syslogSeverity(id int) int {
	switch {
	case id >= 5:
		return 2 // critical
	case id == 4:
		return 3 // error
	case id == 3:
		return 4 // warning
	case id == 2:
		return 5 // notice
	}
	return 6 // informational
}

// header cleans a header field: printable ASCII without spaces (RFC 5424
// section 6), cut at limit, "-" when nothing is left.
func header(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if r > ' ' && r < 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= limit {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// Message returns the RFC 5424 message of an event, without framing.
func (t *target) Message(e *siemfmt.Event) ([]byte, error) {
	payload, err := siemfmt.Line(t.format, e, siemfmt.Options{Version: t.env.Version})
	if err != nil {
		return nil, err
	}
	host := t.cfg.Hostname
	if host == "" {
		host = e.Device
	}
	ts := "-"
	if !e.Time.IsZero() {
		ts = e.Time.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	pri := t.facility*8 + syslogSeverity(e.Severity())
	var b []byte
	b = append(b, '<')
	b = strconv.AppendInt(b, int64(pri), 10)
	b = append(b, ">1 "...)
	b = append(b, ts...)
	b = append(b, ' ')
	b = append(b, header(host, 255)...)
	b = append(b, ' ')
	b = append(b, header(t.cfg.AppName, 48)...)
	b = append(b, " - "...)
	b = append(b, header(string(e.Kind), 32)...)
	b = append(b, " - "...)
	b = append(b, payload...)
	return b, nil
}

// frame wraps a message for the transport.
func (t *target) frame(msg []byte) []byte {
	if t.transport == "udp" {
		return msg
	}
	return append([]byte(strconv.Itoa(len(msg))+" "), msg...)
}

// Send writes the events, one message each. It returns after the last write;
// on an error Done says how many messages were written before it.
func (t *target) Send(ctx context.Context, events []siemfmt.Event) (connector.Delivery, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropIfClosed()
	var d connector.Delivery
	for i := range events {
		msg, err := t.Message(&events[i])
		if err != nil {
			return d, fmt.Errorf("%s: encode event %s: %w", t.env.Name, events[i].ID(), err)
		}
		if len(msg) > t.cfg.MaxMessage {
			t.env.Log("dropped event %s: a message of %d bytes, over the %d bytes of max_message_bytes", events[i].ID(), len(msg), t.cfg.MaxMessage)
			d.Done, d.Dropped = i+1, d.Dropped+1
			continue
		}
		if err := t.write(ctx, t.frame(msg)); err != nil {
			t.closeLocked()
			return d, fmt.Errorf("%s: %w", t.env.Name, err)
		}
		d.Done = i + 1
	}
	return d, nil
}

// dropIfClosed forgets a kept connection that the collector has closed: a write
// to such a connection still succeeds (the data goes into the socket buffer) and
// is lost, so a stream that is at its end is found out by a read before the next
// batch is written. Anything that can still be read is a collector that talks,
// which this client does not expect and ignores.
func (t *target) dropIfClosed() {
	if t.conn == nil || t.transport == "udp" {
		return
	}
	_ = t.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	var one [1]byte
	_, err := t.conn.Read(one[:])
	_ = t.conn.SetReadDeadline(time.Time{})
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		return
	}
	t.closeLocked()
}

// write sends one frame, opening the connection when there is none and once
// more when a kept connection turns out to be closed.
func (t *target) write(ctx context.Context, frame []byte) error {
	var err error
	for range 2 {
		if err = ctx.Err(); err != nil {
			return err
		}
		if t.conn == nil {
			if t.conn, err = t.dial(ctx); err != nil {
				return fmt.Errorf("connect to %s: %s", t.cfg.Address, t.env.Redactor.Redact(err.Error()))
			}
		}
		_ = t.conn.SetWriteDeadline(time.Now().Add(ioTimeout))
		if _, err = t.conn.Write(frame); err == nil {
			return nil
		}
		t.closeLocked()
	}
	return fmt.Errorf("write to %s: %s", t.cfg.Address, t.env.Redactor.Redact(err.Error()))
}

func (t *target) closeLocked() {
	if t.conn != nil {
		t.conn.Close()
		t.conn = nil
	}
}

// Close closes the connection.
func (t *target) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeLocked()
	return nil
}

// Check connects. A UDP address can only be resolved: the protocol has no
// handshake, so whether anything listens cannot be known.
func (t *target) Check(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, err := t.dial(ctx)
	if err != nil {
		return fmt.Errorf("%s: connect to %s: %s", t.env.Name, t.cfg.Address, t.env.Redactor.Redact(err.Error()))
	}
	c.Close()
	if t.transport == "udp" {
		return fmt.Errorf("%s: %s resolves, but UDP has no handshake: %w", t.env.Name, t.cfg.Address, connector.ErrUnverifiable)
	}
	return nil
}
