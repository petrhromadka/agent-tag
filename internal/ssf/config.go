package ssf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ConfigVersion is the version of the configuration file format.
const ConfigVersion = 1

// ConfigFile is the name of the configuration file in the state directory.
const ConfigFile = "ssf.json"

// Home is where the state of the Shared Signals side lives: the store root
// holds ssf.json, and its ssf directory the keys, the queues of the
// receivers, the SETs that were received and the jti of those that were seen.
type Home struct{ Root string }

// ConfigPath is the configuration file.
func (h Home) ConfigPath() string { return filepath.Join(h.Root, ConfigFile) }

// Dir is the state directory.
func (h Home) Dir() string { return filepath.Join(h.Root, "ssf") }

// KeysDir holds the RSA keys of 'agent-tag keygen --ssf-rsa'.
func (h Home) KeysDir() string { return filepath.Join(h.Dir(), "keys") }

// OutDir is the queue of one receiver: the SETs that wait for it to poll them
// or for a file transport to pick them up.
func (h Home) OutDir(receiver string) string { return filepath.Join(h.Dir(), "out", receiver) }

// ReceivedDir holds the SETs that were accepted, as they were received.
func (h Home) ReceivedDir() string { return filepath.Join(h.Dir(), "received") }

// SeenDir holds a marker for each jti that was seen, to refuse a replay.
func (h Home) SeenDir() string { return filepath.Join(h.Dir(), "seen") }

// Config is the Shared Signals configuration (ssf.json): what this machine
// transmits and who it receives from.
type Config struct {
	V       int    `json:"v"`
	Comment string `json:"_comment,omitempty"`
	// Transmitter is the sending side, nil when this machine sends nothing.
	Transmitter *Transmitter `json:"transmitter,omitempty"`
	// Receiver is the receiving side, nil when this machine accepts nothing.
	Receiver *ReceiverConfig `json:"receiver,omitempty"`

	dir string
}

// Transmitter configures the SETs that revoke, watch and enforce emit.
type Transmitter struct {
	// Issuer is the iss of the SETs: an https URL without query or fragment.
	// When 'agent-tag publish' writes the transmitter configuration metadata
	// it is the base URL they are served from.
	Issuer string `json:"issuer"`
	// Alg is EdDSA (default) or RS256 (the CAEP Interoperability Profile
	// requires RS256 of a transmitter).
	Alg string `json:"alg,omitempty"`
	// Key names the signing key: for EdDSA an owner key (key id, fingerprint
	// or file; default the only one in the store), for RS256 the key id (the
	// thumbprint) or the file of an RSA key made by 'agent-tag keygen
	// --ssf-rsa' (default the only one).
	Key string `json:"key,omitempty"`
	// SubjectFormat is opaque (the tag id, default) or complex (the tag as
	// the application and the launch as the session).
	SubjectFormat string `json:"subject_format,omitempty"`
	// CredentialType is the credential_type of credential-change and
	// credential-compromise; default agent-tag.
	CredentialType string `json:"credential_type,omitempty"`
	// Connectors is the connector configuration the push receivers' targets
	// are in (default connectors.json next to this file).
	Connectors string `json:"connectors,omitempty"`
	// JWKSURI is the jwks_uri of the transmitter configuration metadata, for
	// a JWKS you serve yourself; default {issuer}/.well-known/ssf-jwks.json,
	// the file 'publish' writes.
	JWKSURI string `json:"jwks_uri,omitempty"`
	// Receivers are the streams: each gets its own SET, with its own aud.
	Receivers []Stream `json:"receivers"`
}

// Stream is one receiver of the transmitter.
type Stream struct {
	// Name identifies the receiver in the launch log, and names its queue.
	Name string `json:"name"`
	// Audience is the aud of the SETs sent to it.
	Audience string `json:"audience"`
	// Delivery is push, poll or file.
	Delivery string `json:"delivery"`
	// Target is, for push, the name of the ssf-push target in the connector
	// configuration.
	Target string `json:"target,omitempty"`
	// Bearer is, for poll, the secret reference of the bearer token the
	// receiver polls with (env:NAME or file:PATH).
	Bearer string `json:"bearer,omitempty"`
	// Dir is, for file, the directory the SET files are written to (default
	// the receiver's queue below the state directory).
	Dir string `json:"dir,omitempty"`
	// Profile is caep (default) or wise: a wise stream gets the WISE draft's
	// events (credential-revoked and workload-disabled) instead of the CAEP
	// and RISC ones, with a uri subject.
	Profile string `json:"profile,omitempty"`
	// Events limits the stream to these events (short names such as
	// credential-change); default every event the profile has.
	Events []string `json:"events,omitempty"`
}

// ReceiverConfig configures what 'agent-tag ssf receive' accepts.
type ReceiverConfig struct {
	// Transmitters are the issuers that are trusted, each with its keys.
	Transmitters []Trusted `json:"transmitters"`
	// WISE accepts the events of the WISE draft (credential-revoked,
	// workload-disabled) as revocations, besides CAEP and RISC.
	WISE bool `json:"wise,omitempty"`
	// MaxAge is how old the iat of a SET may be (default 168h).
	MaxAge string `json:"max_age,omitempty"`
}

// Trusted is a transmitter that is trusted.
type Trusted struct {
	// Name identifies it in output.
	Name string `json:"name"`
	// Issuer is the iss its SETs carry.
	Issuer string `json:"issuer"`
	// Audience is the aud its SETs carry for this receiver.
	Audience string `json:"audience"`
	// Keys is the JWKS file with its signing keys (never fetched; a relative
	// path is relative to the configuration file).
	Keys string `json:"keys"`
	// Algs are the signature algorithms accepted from it (default EdDSA and
	// RS256). none and the HMAC algorithms are refused whatever this says.
	Algs []string `json:"algs,omitempty"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// LoadConfig reads a configuration file. A file that does not exist is
// (nil, nil): this machine is not set up for Shared Signals.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.V != ConfigVersion {
		return nil, fmt.Errorf("%s: unsupported version %d (want \"v\": %d)", path, c.V, ConfigVersion)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	c.dir = filepath.Dir(abs)
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Dir is the directory of the configuration file, which relative paths in it
// are relative to.
func (c *Config) Dir() string { return c.dir }

// Path resolves a path of the configuration.
func (c *Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

func (c *Config) validate() error {
	if t := c.Transmitter; t != nil {
		if err := checkIssuer(t.Issuer); err != nil {
			return fmt.Errorf("transmitter: issuer: %w", err)
		}
		switch t.Alg {
		case "", AlgEdDSA, AlgRS256:
		default:
			return fmt.Errorf("transmitter: alg %q: want EdDSA or RS256", t.Alg)
		}
		switch t.SubjectFormat {
		case "", FormatOpaque, FormatComplex:
		default:
			return fmt.Errorf("transmitter: subject_format %q: want opaque or complex", t.SubjectFormat)
		}
		if len(t.Receivers) == 0 {
			return errors.New("transmitter: receivers: name at least one")
		}
		seen := map[string]bool{}
		for i, r := range t.Receivers {
			where := fmt.Sprintf("transmitter: receivers[%d]", i)
			if !nameRe.MatchString(r.Name) {
				return fmt.Errorf("%s: name %q: want lowercase letters, digits, . _ - (at most 64)", where, r.Name)
			}
			if seen[r.Name] {
				return fmt.Errorf("%s: name %q is used twice", where, r.Name)
			}
			seen[r.Name] = true
			if r.Audience == "" {
				return fmt.Errorf("%s (%s): audience is missing", where, r.Name)
			}
			switch r.Delivery {
			case DeliverPush:
				if r.Target == "" {
					return fmt.Errorf("%s (%s): push needs a target, the name of an ssf-push target in the connector configuration", where, r.Name)
				}
			case DeliverPoll:
				if r.Bearer == "" {
					return fmt.Errorf("%s (%s): poll needs a bearer, an env:NAME or file:PATH reference to the token the receiver polls with", where, r.Name)
				}
			case DeliverFile:
			default:
				return fmt.Errorf("%s (%s): delivery %q: want push, poll or file", where, r.Name, r.Delivery)
			}
			switch r.Profile {
			case "", ProfileCAEP, ProfileWISE:
			default:
				return fmt.Errorf("%s (%s): profile %q: want caep or wise", where, r.Name, r.Profile)
			}
			for _, e := range r.Events {
				if !knownEvent(e) {
					return fmt.Errorf("%s (%s): event %q: want one of %s", where, r.Name, e, strings.Join(eventNames, ", "))
				}
			}
		}
	}
	if r := c.Receiver; r != nil {
		if len(r.Transmitters) == 0 {
			return errors.New("receiver: transmitters: name at least one")
		}
		if r.MaxAge != "" {
			if d, err := time.ParseDuration(r.MaxAge); err != nil || d <= 0 {
				return fmt.Errorf("receiver: max_age %q: want a duration such as 168h", r.MaxAge)
			}
		}
		seen := map[string]bool{}
		for i, tr := range r.Transmitters {
			where := fmt.Sprintf("receiver: transmitters[%d]", i)
			if err := checkIssuer(tr.Issuer); err != nil {
				return fmt.Errorf("%s: issuer: %w", where, err)
			}
			if tr.Audience == "" || tr.Keys == "" {
				return fmt.Errorf("%s (%s): audience and keys are both needed", where, tr.Issuer)
			}
			if seen[tr.Issuer] {
				return fmt.Errorf("%s: issuer %s is listed twice", where, tr.Issuer)
			}
			seen[tr.Issuer] = true
		}
	}
	if c.Transmitter == nil && c.Receiver == nil {
		return errors.New("neither a transmitter nor a receiver section")
	}
	return nil
}

// checkIssuer requires what SSF requires of an issuer: https, with no query
// or fragment.
func checkIssuer(iss string) error {
	if !strings.HasPrefix(iss, "https://") || len(iss) <= len("https://") {
		return fmt.Errorf("%q: want an https URL", iss)
	}
	if strings.ContainsAny(iss, "?#") {
		return fmt.Errorf("%q: an issuer has no query or fragment", iss)
	}
	return nil
}

// Profiles of a stream.
const (
	ProfileCAEP = "caep"
	ProfileWISE = "wise"
)

var eventNames = []string{NameCredentialChange, NameCredentialCompromise, NameSessionRevoked, NameWISECredentialRevoke, NameWISEWorkloadDisabled}

func knownEvent(name string) bool {
	for _, n := range eventNames {
		if n == name {
			return true
		}
	}
	return false
}

// Age is the receiver's MaxAge as a duration.
func (r *ReceiverConfig) Age() time.Duration {
	if d, err := time.ParseDuration(r.MaxAge); err == nil && d > 0 {
		return d
	}
	return DefaultMaxAge
}
