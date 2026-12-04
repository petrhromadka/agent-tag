package connector

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Redacted is what a secret is printed as.
const Redacted = "[redacted]"

// SecretRef is how the connector configuration names a secret: "env:NAME"
// reads the environment variable NAME, "file:PATH" reads a file (a relative
// path is relative to the configuration file; $VAR and ${VAR} in it are
// taken from the environment, e.g. "file:${CREDENTIALS_DIRECTORY}/secret"
// for a systemd credential). A trailing newline is not part of the secret.
// A secret is never written into the configuration itself.
type SecretRef string

// Secret is a resolved secret. It prints, formats and marshals as
// "[redacted]" whichever way it is printed; only Reveal returns the value.
type Secret struct{ v string }

// NewSecret wraps a value. Connectors use it for credentials they obtain at
// run time (access tokens); register those with the Redactor too.
func NewSecret(v string) Secret { return Secret{v} }

// Reveal returns the secret value, to put on the wire.
func (s Secret) Reveal() string { return s.v }

// IsZero reports an unset secret.
func (s Secret) IsZero() bool { return s.v == "" }

func (s Secret) String() string   { return Redacted }
func (s Secret) GoString() string { return Redacted }

// Format prints Redacted for every verb, so %v, %+v, %#v, %s and %q of a
// struct holding a Secret never print the value.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, Redacted) }

// MarshalJSON writes Redacted.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + Redacted + `"`), nil }

// MarshalText writes Redacted.
func (s Secret) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// errLiteralSecret is the error for a secret written into the configuration.
var errLiteralSecret = errors.New(`secrets are read only from the environment or a file: write "env:NAME" or "file:PATH", not the secret itself`)

// ResolveSecret reads the secret ref names. dir is the directory relative
// file paths are relative to. An empty ref is an error: a caller that allows
// an optional secret checks for "" first.
func ResolveSecret(ref SecretRef, dir string) (Secret, error) {
	kind, arg, ok := strings.Cut(string(ref), ":")
	switch {
	case ref == "":
		return Secret{}, errors.New("missing")
	case !ok || arg == "":
		return Secret{}, errLiteralSecret
	}
	switch kind {
	case "env":
		v, set := os.LookupEnv(arg)
		if !set {
			return Secret{}, fmt.Errorf("the environment variable %s is not set", arg)
		}
		if v = strings.TrimSpace(v); v == "" {
			return Secret{}, fmt.Errorf("the environment variable %s is empty", arg)
		}
		return Secret{v}, nil
	case "file":
		var unset []string
		p := os.Expand(arg, func(name string) string {
			v, ok := os.LookupEnv(name)
			if !ok || v == "" {
				unset = append(unset, name)
			}
			return v
		})
		if len(unset) > 0 {
			return Secret{}, fmt.Errorf("the path %s uses $%s, which is not set", arg, strings.Join(unset, ", $"))
		}
		b, err := os.ReadFile(resolvePath(dir, p))
		if err != nil {
			// The path is not secret; the error says which file failed.
			return Secret{}, err
		}
		v := strings.TrimRight(string(b), "\r\n")
		if strings.TrimSpace(v) == "" {
			return Secret{}, fmt.Errorf("the file %s is empty", arg)
		}
		return Secret{v}, nil
	}
	return Secret{}, errLiteralSecret
}

// resolvePath makes a path of the configuration relative to dir, the
// directory of the configuration file.
func resolvePath(dir, p string) string {
	if p == "" || filepath.IsAbs(p) || dir == "" {
		return p
	}
	return filepath.Join(dir, p)
}

// minRedact is the shortest value the Redactor replaces: shorter values
// (a one-character password) would turn ordinary text into noise.
const minRedact = 4

// Redactor replaces every secret it knows with "[redacted]" in text that is
// about to be printed or written. Connectors register every secret they
// resolve and every credential they obtain; the command line passes all its
// output through it, as the last line of defence behind Secret's own
// formatting.
type Redactor struct {
	mu     sync.RWMutex
	values []string // longest first, so a secret that contains another is replaced whole
}

// Add registers secret values, and the forms they take on the wire: URL
// escaped, base64 (HTTP basic credentials) and, for a URL, its query
// parameter values.
func (r *Redactor) Add(values ...string) {
	if r == nil {
		return
	}
	var add []string
	for _, v := range values {
		if len(v) < minRedact {
			continue
		}
		add = append(add, v, url.QueryEscape(v), url.PathEscape(v), base64.StdEncoding.EncodeToString([]byte(v)))
		if u, err := url.Parse(v); err == nil && u.RawQuery != "" {
			add = append(add, u.RawQuery, u.String())
			for _, vs := range u.Query() {
				for _, q := range vs {
					if len(q) >= 8 {
						add = append(add, q, url.QueryEscape(q))
					}
				}
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	for _, v := range r.values {
		seen[v] = true
	}
	for _, v := range add {
		if len(v) >= minRedact && !seen[v] {
			seen[v] = true
			r.values = append(r.values, v)
		}
	}
	sort.SliceStable(r.values, func(i, j int) bool { return len(r.values[i]) > len(r.values[j]) })
}

// AddBasic registers the base64 form of HTTP basic credentials.
func (r *Redactor) AddBasic(user, password string) {
	if r == nil || password == "" {
		return
	}
	r.Add(password, base64.StdEncoding.EncodeToString([]byte(user+":"+password)))
}

// Redact returns s with every registered secret replaced.
func (r *Redactor) Redact(s string) string {
	if r == nil {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, v := range r.values {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, Redacted)
		}
	}
	return s
}

// Writer returns a writer that redacts what it writes to w. Each Write is
// redacted on its own, so a secret must not be split across two writes:
// print whole lines.
func (r *Redactor) Writer(w io.Writer) io.Writer { return &redactWriter{r: r, w: w} }

type redactWriter struct {
	r *Redactor
	w io.Writer
}

func (rw *redactWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(rw.w, rw.r.Redact(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
