package dashboard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
)

// MinTokenLen is the shortest access token accepted from a file: the random
// tokens the dashboard makes itself are 22 characters (128 bits).
const MinTokenLen = 22

// NewToken returns a random access token: 128 bits, URL safe.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CheckToken reports whether a token supplied by the operator is usable:
// long enough, and made of characters that need no escaping in a URL, a
// cookie or a header.
func CheckToken(t string) error {
	if len(t) < MinTokenLen {
		return fmt.Errorf("the access token must be at least %d characters (try: agent-tag dashboard prints a random one)", MinTokenLen)
	}
	for _, c := range t {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
		default:
			return errors.New("the access token may only contain letters, digits and - _ . ~")
		}
	}
	return nil
}

// tokenEqual compares two tokens without leaking where they differ.
func tokenEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ErrBadAddress is returned for a listen address that is not host:port.
var ErrBadAddress = errors.New("not a host:port address")

// ErrNotLoopback is returned for a listen address that is not on the
// loopback interface when remote access was not allowed.
var ErrNotLoopback = errors.New("not a loopback address")

// Listen opens the listener for addr ("127.0.0.1:0", "[::1]:8080",
// "localhost:9000"). Without allowRemote it refuses every address that is
// not on the loopback interface, including an empty host and the unspecified
// addresses 0.0.0.0 and [::], which listen on every interface; it also
// checks the address the listener really got, so a name that resolves
// elsewhere cannot get past it. "localhost" is bound as 127.0.0.1.
func Listen(addr string, allowRemote bool) (net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--listen %q: want host:port, such as 127.0.0.1:8080 (%w)", addr, ErrBadAddress)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if !allowRemote {
		switch {
		case host == "":
			return nil, fmt.Errorf("--listen %q: an empty host listens on every interface (%w); use 127.0.0.1:%s, or --allow-remote with --token-file", addr, ErrNotLoopback, port)
		case ip == nil:
			return nil, fmt.Errorf("--listen %q: %q is not an IP address or localhost (%w)", addr, host, ErrNotLoopback)
		case !ip.IsLoopback():
			return nil, fmt.Errorf("--listen %q: %s is not on the loopback interface (%w); the dashboard shows what runs on this machine, so it listens only on 127.0.0.1 or [::1] unless you pass --allow-remote and --token-file", addr, host, ErrNotLoopback)
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if !allowRemote && !IsLoopback(ln.Addr()) {
		ln.Close()
		return nil, fmt.Errorf("--listen %q: got %s, which is not on the loopback interface (%w)", addr, ln.Addr(), ErrNotLoopback)
	}
	return ln, nil
}

// IsLoopback reports whether a is a TCP address on the loopback interface.
func IsLoopback(a net.Addr) bool {
	t, ok := a.(*net.TCPAddr)
	return ok && t.IP.IsLoopback()
}

// loopbackHosts returns the Host header values a browser sends to a
// dashboard listening on port of a loopback address.
func loopbackHosts(port string) []string {
	return []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port}
}
