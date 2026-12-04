// Package httpcsv uploads lookup.csv, the verdicts of 'agent-tag reconcile',
// with an HTTP PUT to a URL (target type "https-csv"). It is the file that the
// externaldata() rules of rules/kql/verdicts/*.externaldata.kql read in
// Microsoft Defender XDR advanced hunting.
//
// The URL is a secret: a writable upload URL such as an Azure Blob Storage
// SAS URL carries its signature in the query. It comes from a SecretRef, is
// registered with the redactor, and never appears in an error (messages hold
// the URL without its query, and the redactor removes the rest).
//
// Azure Blob Storage "Put Blob" (read 2026-12-04) needs the header
// x-ms-blob-type (BlockBlob) on the request, and requires x-ms-version for
// requests that are authorized with a key or token (a request with a SAS URL
// does not have to send it). Content-Type is optional and defaults to
// application/octet-stream; the target sends text/csv. A success is 201
// Created. Set these in the "headers" option; they are not secret. The
// blob is replaced as a whole by every PUT. The read side, the URL the rules
// carry, should be a different, read-only SAS URL (target
// defender-detections option lookup_url).
//
// Sources followed (read 2026-12-04):
//
//   - https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob
//   - https://learn.microsoft.com/en-us/kusto/query/externaldata-operator
//
// The connector is contract-tested against an httptest server; it has not
// been tested against a live storage account.
package httpcsv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
)

type config struct {
	URL     connector.SecretRef `json:"url"`
	Headers map[string]string   `json:"headers"`
	TLS     connector.TLS       `json:"tls"`
}

type target struct {
	env    *connector.Env
	client *connector.Client
	url    string
	header http.Header
}

// NewTarget builds the "https-csv" target.
func NewTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	u, err := env.Secret(cfg.URL, "url")
	if err != nil {
		return nil, err
	}
	if pu, err := url.Parse(u.Reveal()); err != nil || pu.Scheme != "https" || pu.Host == "" {
		return nil, fmt.Errorf("%s: url: want an https URL", env.Name)
	}
	t := &target{env: env, url: u.Reveal(), header: http.Header{}}
	for k, v := range cfg.Headers {
		if k == "" || strings.ContainsAny(k, " :\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("%s: headers: %q is not a valid header", env.Name, k)
		}
		switch strings.ToLower(k) {
		case "authorization", "cookie", "x-api-key":
			return nil, fmt.Errorf("%s: headers: %s is a credential: the URL is the only secret this target takes", env.Name, k)
		}
		t.header.Set(k, v)
	}
	if t.header.Get("Content-Type") == "" {
		t.header.Set("Content-Type", "text/csv")
	}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	return t, nil
}

// Push uploads the CSV of v, byte for byte.
func (t *target) Push(ctx context.Context, v *connector.Verdicts) error {
	_, err := t.client.Do(ctx, &connector.Request{Method: http.MethodPut, URL: t.url, Header: t.header, Body: v.CSV})
	if err != nil {
		return fmt.Errorf("%s: upload lookup.csv: %w", t.env.Name, err)
	}
	t.env.Log("uploaded lookup.csv (%d bytes)", len(v.CSV))
	return nil
}
