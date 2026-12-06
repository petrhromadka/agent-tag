package authzen

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// OnError values: what the PEP does when the PDP cannot be asked or its answer
// cannot be used.
const (
	OnErrorDeny  = "deny"
	OnErrorAllow = "allow"
)

// Limits of the configuration.
const (
	DefaultTimeout = 2 * time.Second
	MaxTimeout     = 30 * time.Second
	MaxCacheTTL    = time.Hour
)

// Duration is a time.Duration that a policy file writes as a string
// ("2s", "500ms", "5m").
type Duration time.Duration

// UnmarshalJSON reads "2s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("a duration is a string such as \"2s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes "2s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Config is the "authzen" member of the hook policy and of the gateway
// policy: where the PDP is and what to do when it cannot answer.
type Config struct {
	// URL is the base URL of the PDP (its policy_decision_point identifier);
	// the endpoint paths of the spec are added to it. It must be https; http
	// is accepted for a PDP on the loopback interface only.
	URL string `json:"url"`
	// Timeout bounds one request to the PDP (default 2s, at most 30s).
	Timeout Duration `json:"timeout,omitempty"`
	// OnError is "deny" (default: fail closed) or "allow": what happens when
	// the PDP is unreachable, answers late, or answers with something that is
	// not a decision. The outcome is recorded either way.
	OnError string `json:"on_error,omitempty"`
	// CacheTTL keeps a decision for this long, keyed on the whole request
	// (default 0: no cache, at most 1h). Failures are never cached.
	CacheTTL Duration `json:"cache_ttl,omitempty"`
	// TokenEnv names the environment variable that holds the bearer token the
	// PDP expects. The token itself never goes into a policy file.
	TokenEnv string `json:"token_env,omitempty"`
	// Launch makes 'agent-tag run' and 'wrap' ask the PDP before they start an
	// agent (hook policy only).
	Launch bool `json:"launch,omitempty"`
}

// Normalize checks the configuration and fills the defaults.
func (c *Config) Normalize() error {
	u, err := url.Parse(c.URL)
	switch {
	case c.URL == "":
		return errors.New("authzen: url is required")
	case err != nil || u.Host == "":
		return fmt.Errorf("authzen: url %q is not a URL", c.URL)
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return errors.New("authzen: url has credentials, a query or a fragment")
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return fmt.Errorf("authzen: url %q must be https (http only for a PDP on the loopback interface)", c.URL)
	}
	if time.Duration(c.Timeout) < 0 || time.Duration(c.Timeout) > MaxTimeout {
		return fmt.Errorf("authzen: timeout must be between 0 and %s", MaxTimeout)
	}
	if c.Timeout == 0 {
		c.Timeout = Duration(DefaultTimeout)
	}
	switch c.OnError {
	case "":
		c.OnError = OnErrorDeny
	case OnErrorDeny, OnErrorAllow:
	default:
		return fmt.Errorf("authzen: on_error must be %q or %q, not %q", OnErrorDeny, OnErrorAllow, c.OnError)
	}
	if time.Duration(c.CacheTTL) < 0 || time.Duration(c.CacheTTL) > MaxCacheTTL {
		return fmt.Errorf("authzen: cache_ttl must be between 0 and %s", MaxCacheTTL)
	}
	if c.TokenEnv != "" && strings.ContainsAny(c.TokenEnv, "= \t\r\n") {
		return fmt.Errorf("authzen: token_env %q is not an environment variable name", c.TokenEnv)
	}
	return nil
}

// Endpoint returns the URL of an endpoint path below the PDP's base URL. A
// base URL that already ends with the evaluation path is taken as it is.
func (c Config) Endpoint(path string) string {
	base := strings.TrimRight(c.URL, "/")
	base = strings.TrimSuffix(base, PathEvaluations)
	base = strings.TrimSuffix(base, PathEvaluation)
	return base + path
}

// Token returns the bearer token the environment holds, or "".
func (c Config) Token() string {
	if c.TokenEnv == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(c.TokenEnv))
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
