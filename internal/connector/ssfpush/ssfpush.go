// Package ssfpush delivers Security Event Tokens to a Shared Signals receiver
// by push (target type "ssf-push"): the transmitter side of RFC 8935.
//
// What it sends, and what the specifications say about it (RFC 8935, read
// 2026-12-06; OpenID Shared Signals Framework 1.0):
//
//   - POST {url} with Content-Type application/secevent+jwt and Accept
//     application/json, the body one SET in the compact JWS serialization, and,
//     when "token" is set, Authorization: Bearer <token>. One request carries
//     one token.
//   - The receiver answers 202 Accepted when it has the token. A 400 carries
//     {"err": "invalid_request" | "invalid_key" | "invalid_issuer" |
//     "invalid_audience" | "authentication_failed" | "access_denied",
//     "description": ...}: the token was refused, a retry cannot change it, so
//     the target does not retry and the error says the receiver's words. 401
//     and 403 are not retried either.
//   - 429, 502, 503, 504 and every other 5xx are retried after the back-off of
//     the connector client, honouring Retry-After, with the same token (the
//     same jti): a receiver that did process the first try and lost the answer
//     refuses the second as a replay, which the receiver's side of the
//     protocol allows.
//
// The connector is contract-tested against an httptest server replaying the
// RFC 8935 shapes; it has not been tested against a live receiver.
package ssfpush

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/petrhromadka/agent-tag/internal/connector"
)

// Type is the target type.
const Type = "ssf-push"

type config struct {
	URL   string              `json:"url"`
	Token connector.SecretRef `json:"token"`
	TLS   connector.TLS       `json:"tls"`
}

type target struct {
	env    *connector.Env
	client *connector.Client
	auth   connector.Auth
	url    string
}

// NewTarget builds the "ssf-push" target.
func NewTarget(raw json.RawMessage, env *connector.Env) (connector.SignalTarget, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%s: url %q: want the receiver's push endpoint such as https://receiver.example.com/ssf/events", env.Name, connector.SafeURL(cfg.URL))
	}
	if err := connector.CheckScheme(cfg.URL); err != nil {
		return nil, fmt.Errorf("%s: url: %w", env.Name, err)
	}
	t := &target{env: env, url: cfg.URL}
	if cfg.Token != "" {
		secret, err := env.Secret(cfg.Token, "token")
		if err != nil {
			return nil, err
		}
		t.auth = connector.HeaderAuth{Name: "Authorization", Prefix: "Bearer ", Value: secret}
	}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	return t, nil
}

// Deliver posts one SET.
func (t *target) Deliver(ctx context.Context, set []byte, jti string) error {
	_, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.url, Body: set, Auth: t.auth,
		Header:   http.Header{"Content-Type": {"application/secevent+jwt"}, "Accept": {"application/json"}},
		Retry5xx: true,
		OK:       []int{http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent},
	})
	if err != nil {
		return fmt.Errorf("push of %s: %w", jti, err)
	}
	t.env.Log("pushed %s", jti)
	return nil
}

// Check says what can be known without delivering a token: the URL and the
// credential are usable, and that is all. RFC 8935 has no request that probes
// a receiver without handing it an event.
func (t *target) Check(context.Context) error {
	return fmt.Errorf("%w: RFC 8935 has no request that probes a push endpoint without delivering a token; the URL and the token are valid", connector.ErrUnverifiable)
}
