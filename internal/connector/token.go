package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// tokenMargin is how long before its expiry a cached token is replaced.
const tokenMargin = 2 * time.Minute

// Token is a bearer credential and how long it lasts.
type Token struct {
	Value     string
	ExpiresIn time.Duration // zero: unknown, used until the server rejects it
}

// Bearer authenticates with "Authorization: Bearer <token>", fetching the
// token with Fetch and caching it until shortly before it expires or the
// server rejects it.
type Bearer struct {
	// Fetch obtains a new token.
	Fetch func(ctx context.Context) (Token, error)
	// Redactor learns every token fetched.
	Redactor *Redactor
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (b *Bearer) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// Apply sets the Authorization header.
func (b *Bearer) Apply(ctx context.Context, h http.Header) error {
	tok, err := b.Token(ctx)
	if err != nil {
		return err
	}
	h.Set("Authorization", "Bearer "+tok)
	return nil
}

// Token returns the cached token, or fetches one.
func (b *Bearer) Token(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.token != "" && (b.expires.IsZero() || b.now().Before(b.expires)) {
		return b.token, nil
	}
	t, err := b.Fetch(ctx)
	if err != nil {
		return "", err
	}
	if t.Value == "" {
		return "", errors.New("the token endpoint returned no token")
	}
	b.Redactor.Add(t.Value)
	b.token, b.expires = t.Value, time.Time{}
	if t.ExpiresIn > 0 {
		margin := min(tokenMargin, t.ExpiresIn/4)
		b.expires = b.now().Add(t.ExpiresIn - margin)
	}
	return b.token, nil
}

// Invalidate drops the cached token.
func (b *Bearer) Invalidate() {
	b.mu.Lock()
	b.token, b.expires = "", time.Time{}
	b.mu.Unlock()
}

// ClientCredentials fetches OAuth 2.0 access tokens with the client
// credentials grant (RFC 6749 section 4.4): the Microsoft identity platform
// (TokenURL https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token, Scope
// "<resource>/.default") and the CrowdStrike API (TokenURL
// https://api.crowdstrike.com/oauth2/token, no scope) both take it.
type ClientCredentials struct {
	Client   *Client
	TokenURL string
	ClientID string
	Secret   Secret
	Scope    string
	// Extra holds more form fields (CrowdStrike's member_cid).
	Extra url.Values
}

// Bearer returns a caching Bearer for these credentials.
func (cc *ClientCredentials) Bearer() *Bearer {
	return &Bearer{Fetch: cc.Fetch, Redactor: cc.Client.Redactor}
}

// tokenResponse is the RFC 6749 section 5.1 response; expires_in is a
// number of seconds, which some servers send as a string.
type tokenResponse struct {
	AccessToken string          `json:"access_token"`
	ExpiresIn   json.RawMessage `json:"expires_in"`
	Error       string          `json:"error"`
	Description string          `json:"error_description"`
}

// Fetch requests a new token.
func (cc *ClientCredentials) Fetch(ctx context.Context) (Token, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", cc.ClientID)
	form.Set("client_secret", cc.Secret.Reveal())
	if cc.Scope != "" {
		form.Set("scope", cc.Scope)
	}
	for k, vs := range cc.Extra {
		for _, v := range vs {
			form.Add(k, v)
		}
	}
	resp, err := cc.Client.Do(ctx, &Request{
		Method: http.MethodPost, URL: cc.TokenURL, Idempotent: true,
		Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}},
		Body:   []byte(form.Encode()),
	})
	if err != nil {
		return Token{}, fmt.Errorf("token request: %w", err)
	}
	var tr tokenResponse
	if err := json.Unmarshal(resp.Body, &tr); err != nil {
		return Token{}, fmt.Errorf("token response of %s: %v", SafeURL(cc.TokenURL), err)
	}
	if tr.AccessToken == "" {
		return Token{}, fmt.Errorf("token response of %s has no access_token: %s %s", SafeURL(cc.TokenURL), tr.Error, tr.Description)
	}
	cc.Client.Redactor.Add(tr.AccessToken)
	return Token{Value: tr.AccessToken, ExpiresIn: seconds(tr.ExpiresIn)}, nil
}

func seconds(raw json.RawMessage) time.Duration {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	var n float64
	if _, err := fmt.Sscan(s, &n); err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n * float64(time.Second))
}
