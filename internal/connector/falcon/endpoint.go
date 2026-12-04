package falcon

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
)

// DefaultRepository is the Next-Gen SIEM repository ("view") that searches
// every Falcon and third-party repository.
const DefaultRepository = "search-all"

// Endpoint is the part of a connector's configuration that says where the
// Falcon API is and how to sign in. Two forms are accepted, exactly one per
// connector:
//
//   - the CrowdStrike API (Falcon Next-Gen SIEM): api_url, client_id,
//     client_secret and optionally member_cid;
//   - a standalone Falcon LogScale cluster: logscale_url and token.
type Endpoint struct {
	// APIURL is the CrowdStrike cloud base URL: https://api.crowdstrike.com
	// (US-1), https://api.us-2.crowdstrike.com, https://api.eu-1.crowdstrike.com
	// or https://api.laggar.gcw.crowdstrike.com (US-GOV-1).
	APIURL       string              `json:"api_url,omitempty"`
	ClientID     string              `json:"client_id,omitempty"`
	ClientSecret connector.SecretRef `json:"client_secret,omitempty"`
	// MemberCID is the child CID of a Flight Control parent's API client.
	MemberCID string `json:"member_cid,omitempty"`
	// LogScaleURL is the base URL of a standalone LogScale cluster.
	LogScaleURL string `json:"logscale_url,omitempty"`
	// Token is a LogScale API token (personal or view/organization token).
	Token connector.SecretRef `json:"token,omitempty"`
	// Repository is the repository or view the query runs in, or the
	// repository a lookup file is uploaded to. Default search-all on the
	// CrowdStrike API; required for LogScale.
	Repository string `json:"repository,omitempty"`
	// TLS holds the transport options (a private CA for LogScale).
	TLS connector.TLS `json:"tls,omitempty"`
}

// resolved is an endpoint ready to use.
type resolved struct {
	client *connector.Client
	auth   connector.Auth
	base   string // without a trailing slash
	ngsiem bool   // the CrowdStrike API; false is a LogScale cluster
	repo   string
}

// resolve checks the endpoint and builds the HTTP client and credentials.
func (e Endpoint) resolve(env *connector.Env) (*resolved, error) {
	name := env.Name
	switch {
	case e.APIURL != "" && e.LogScaleURL != "":
		return nil, fmt.Errorf("%s: set either api_url (CrowdStrike API) or logscale_url (standalone LogScale), not both", name)
	case e.APIURL == "" && e.LogScaleURL == "":
		return nil, fmt.Errorf("%s: set api_url (CrowdStrike API, with client_id and client_secret) or logscale_url (standalone LogScale, with token)", name)
	}
	r := &resolved{ngsiem: e.APIURL != "", repo: e.Repository}
	raw := e.LogScaleURL
	if r.ngsiem {
		raw = e.APIURL
	}
	base, err := cleanBase(raw)
	if err != nil {
		field := "logscale_url"
		if r.ngsiem {
			field = "api_url"
		}
		return nil, fmt.Errorf("%s: %s: %w", name, field, err)
	}
	r.base = base
	if r.repo == "" {
		if !r.ngsiem {
			return nil, fmt.Errorf("%s: repository is required with logscale_url", name)
		}
		r.repo = DefaultRepository
	}
	if r.ngsiem {
		if e.Token != "" {
			return nil, fmt.Errorf("%s: token is for logscale_url; api_url takes client_id and client_secret", name)
		}
		if e.ClientID == "" {
			return nil, fmt.Errorf("%s: client_id is required with api_url", name)
		}
		secret, err := env.Secret(e.ClientSecret, "client_secret")
		if err != nil {
			return nil, err
		}
		if r.client, err = env.Client(e.TLS); err != nil {
			return nil, err
		}
		cc := &connector.ClientCredentials{Client: r.client, TokenURL: r.base + "/oauth2/token", ClientID: e.ClientID, Secret: secret}
		if e.MemberCID != "" {
			cc.Extra = url.Values{"member_cid": {e.MemberCID}}
		}
		bearer := cc.Bearer()
		bearer.Now = env.Clock
		r.auth = bearer
		return r, nil
	}
	if e.ClientID != "" || e.ClientSecret != "" || e.MemberCID != "" {
		return nil, fmt.Errorf("%s: client_id, client_secret and member_cid are for api_url; logscale_url takes token", name)
	}
	tok, err := env.Secret(e.Token, "token")
	if err != nil {
		return nil, err
	}
	if r.client, err = env.Client(e.TLS); err != nil {
		return nil, err
	}
	r.auth = connector.HeaderAuth{Name: "Authorization", Prefix: "Bearer ", Value: tok}
	return r, nil
}

// cleanBase checks a base URL: https, or http for a loopback host (a test
// server or a local port forward), no credentials in it.
func cleanBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL", connector.SafeURL(raw))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q must not carry credentials, a query or a fragment", connector.SafeURL(raw))
	}
	switch u.Scheme {
	case "https":
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return "", fmt.Errorf("%q: credentials are sent to this host, so it must be https", connector.SafeURL(raw))
		}
	default:
		return "", fmt.Errorf("%q: the scheme must be https", connector.SafeURL(raw))
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// reposPath is the path of a repository's API: Next-Gen SIEM exposes the
// LogScale API under /humio, a LogScale cluster at its root.
func (r *resolved) reposPath() string {
	p := "/api/v1/repositories/"
	if r.ngsiem {
		p = "/humio/api/v1/repositories/"
	}
	return r.base + p + url.PathEscape(r.repo)
}
