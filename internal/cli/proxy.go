package cli

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/sidecar"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// proxyPlaceholder is replaced with the sidecar's base URL in the agent's
// arguments when --proxy is given, for agents that take their API base URL
// from an option and not from the environment (Codex).
const proxyPlaceholder = "{agent-tag-proxy}"

// proxyEnvNames are the variables --proxy sets for the agent, replacing any
// inherited value.
var proxyEnvNames = []string{"AGENT_TAG_PROXY", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GOOGLE_GEMINI_BASE_URL"}

// proxyUsage is the usage text about --proxy, for run and wrap.
const proxyUsage = "With --proxy <gateway URL>, a loopback signing proxy starts before the agent and the agent's\n" +
	"ANTHROPIC_BASE_URL, OPENAI_BASE_URL, GOOGLE_GEMINI_BASE_URL and AGENT_TAG_PROXY point at it. It signs\n" +
	"every request (RFC 9421) with a per-launch key certified by this device's delegation, or by the owner key\n" +
	"(personal mode), and sends it to the gateway with the tag. In the agent's arguments, " + proxyPlaceholder + "\n" +
	"is replaced by the proxy's base URL, e.g. -- codex -c 'openai_base_url=" + proxyPlaceholder + "/openai/v1'.\n\n"

// proxyFlags are the sidecar flags of run and wrap.
type proxyFlags struct {
	gateway, ca, ttl, listen, maxBody *string
}

func addProxyFlags(fs *flag.FlagSet) *proxyFlags {
	return &proxyFlags{
		gateway: fs.String("proxy", "", "sign the agent's model API requests and send them through this gateway URL (https, or http to a loopback host): starts a loopback signing proxy and points ANTHROPIC_BASE_URL, OPENAI_BASE_URL and GOOGLE_GEMINI_BASE_URL at it"),
		ca:      fs.String("proxy-ca", "", "PEM file with extra CA certificates for the gateway, added to the system roots (needs --proxy)"),
		ttl:     fs.String("proxy-cert-ttl", "1h", "lifetime of the launch certificate, 1m to 24h; the proxy renews it while the agent runs (needs --proxy)"),
		listen:  fs.String("proxy-listen", sidecar.DefaultListen, "loopback address the signing proxy listens on (needs --proxy)"),
		maxBody: fs.String("proxy-max-body", "64MiB", "largest request body the signing proxy signs, in bytes or with a KiB/MiB/GiB suffix (needs --proxy)"),
	}
}

// proxyOptions are the validated proxy flags.
type proxyOptions struct {
	gateway string
	caPEM   []byte
	ttl     time.Duration
	listen  string
	maxBody int64
}

// options validates the flags; nil without --proxy.
func (p *proxyFlags) options(fs *flag.FlagSet) (*proxyOptions, error) {
	if *p.gateway == "" {
		var stray []string
		fs.Visit(func(f *flag.Flag) {
			if strings.HasPrefix(f.Name, "proxy-") {
				stray = append(stray, "--"+f.Name)
			}
		})
		if len(stray) > 0 {
			return nil, fmt.Errorf("%s needs --proxy", strings.Join(stray, ", "))
		}
		return nil, nil
	}
	gw, err := sidecar.ParseGateway(*p.gateway)
	if err != nil {
		return nil, fmt.Errorf("--proxy: %w", err)
	}
	o := &proxyOptions{gateway: gw.String(), listen: *p.listen}
	if err := sidecar.CheckListen(o.listen); err != nil {
		return nil, fmt.Errorf("--proxy-listen: %w", err)
	}
	if o.ttl, err = parseTTL(*p.ttl); err != nil || o.ttl < sidecar.MinCertTTL || o.ttl > sidecar.MaxCertTTL {
		return nil, fmt.Errorf("--proxy-cert-ttl %q: want a duration from %s to %s", *p.ttl, sidecar.MinCertTTL, sidecar.MaxCertTTL)
	}
	if o.maxBody, err = parseProxyMaxBody(*p.maxBody); err != nil {
		return nil, fmt.Errorf("--proxy-max-body: %w", err)
	}
	if *p.ca != "" {
		if o.caPEM, err = os.ReadFile(*p.ca); err != nil {
			return nil, fmt.Errorf("--proxy-ca: %w", err)
		}
	}
	return o, nil
}

// parseProxyMaxBody parses a byte count with an optional K/KiB/M/MiB/G/GiB
// suffix (powers of 1024).
func parseProxyMaxBody(s string) (int64, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"kb", 1 << 10}, {"mb", 1 << 20}, {"gb", 1 << 30}, {"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30}} {
		if n, ok := strings.CutSuffix(t, u.suffix); ok {
			t, mult = strings.TrimSpace(n), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("invalid size %q: want a positive number of bytes, such as 1048576 or 64MiB", s)
	}
	return n * mult, nil
}

// proxySigner chooses who signs the launch certificate (spec section 14.3):
// the newest valid delegation of this device that covers the tag on this
// host; otherwise, in personal mode, the tag's owner key from the store.
// d is nil in personal mode. personalNote says why a device was not used.
func proxySigner(s *store.Store, v *verifier, t *tag.Tag, host string, now time.Time) (signer ed25519.PrivateKey, d *tag.Delegation, note string, err error) {
	if !tag.IDPatternV2.MatchString(t.ID) {
		return nil, nil, "", fmt.Errorf("--proxy needs a format 2 tag (%s is not one): issue a new tag", t.ID)
	}
	dev, devErr := s.LoadDevice()
	if devErr != nil && !errors.Is(devErr, store.ErrNoDevice) {
		return nil, nil, "", devErr
	}
	if devErr == nil {
		entries, err := loadDelegations(s, v)
		if err != nil {
			return nil, nil, "", err
		}
		for _, e := range entries {
			if e.D == nil || e.D.KID != t.KID || !e.D.Covers(t.ID) {
				continue
			}
			if delegationStatus(e, v, dev.Public().(ed25519.PublicKey), host, now) != statusValid {
				continue
			}
			if d == nil || e.D.ExpiresAt > d.ExpiresAt {
				d = e.D
			}
		}
		if d != nil {
			return dev, d, "", nil
		}
	}
	reason := fmt.Sprintf("no delegation for this device covers tag %s on host %s", t.ID, host)
	if devErr != nil {
		reason = fmt.Sprintf("this machine has no device key, so no delegation covers tag %s on host %s", t.ID, host)
	}
	owner, err := s.LoadPrivate(t.KID)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%s, and the owner key %s is not on this machine; ask the owner to run 'agent-tag delegate --device <device.pub> --host %s' for this device (create its key with 'agent-tag device init') and install the result with 'agent-tag device install'",
			reason, tag.ShortKeyID(t.KID), host)
	}
	return owner, nil, reason + "; signing with the owner key of the tag (personal mode)", nil
}

// startProxy creates and starts the sidecar of a launch.
func startProxy(o *proxyOptions, t *tag.Tag, chain *tag.Chain, d *tag.Delegation, signer ed25519.PrivateKey, host, mode, launchID string, logf func(string, ...any)) (*sidecar.Sidecar, error) {
	notAfter := t.Expires()
	cert := tag.LaunchCert{Tag: t.ID, LaunchID: launchID, Host: host, Launch: mode}
	var receipts []string
	if chain != nil && chain.Leaf() != nil {
		cert.Chain, receipts = chain.Hash(), chain.Tokens()
		if chain.Expires().Before(notAfter) {
			notAfter = chain.Expires()
		}
	}
	deleg := ""
	if d != nil {
		cert.Delegation, deleg = d.ID, d.Token
		if d.Expires().Before(notAfter) {
			notAfter = d.Expires()
		}
	}
	sc, err := sidecar.New(sidecar.Config{
		Gateway: o.gateway, Listen: o.listen, CAPEM: o.caPEM, MaxBody: o.maxBody,
		Signer: signer, Cert: cert, TagToken: t.Token, DelegationToken: deleg, ReceiptTokens: receipts,
		CertTTL: o.ttl, NotAfter: notAfter, Logf: logf,
	})
	if err != nil {
		return nil, err
	}
	sc.Start()
	return sc, nil
}

// proxyEnv is the environment --proxy gives the agent.
func proxyEnv(base string) []string {
	return []string{
		"AGENT_TAG_PROXY=" + base,
		"ANTHROPIC_BASE_URL=" + base + "/anthropic",
		"OPENAI_BASE_URL=" + base + "/openai/v1",
		"GOOGLE_GEMINI_BASE_URL=" + base + "/gemini",
	}
}

// replaceProxyPlaceholder substitutes the base URL for the placeholder in
// args.
func replaceProxyPlaceholder(args []string, base string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, proxyPlaceholder, base)
	}
	return out
}

// gatewayHost returns the host of a gateway URL, for messages.
func gatewayHost(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return raw
}
