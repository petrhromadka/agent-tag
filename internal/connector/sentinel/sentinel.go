// Package sentinel pushes the verdicts of 'agent-tag reconcile' into a
// Microsoft Sentinel watchlist (target type "sentinel-watchlist"), the
// lookup that rules/kql/verdicts/*.watchlist.kql read with
// _GetWatchlist('agent-tag-verdicts').
//
// It uses the Azure Resource Manager API
//
//	PUT    https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/
//	       Microsoft.OperationalInsights/workspaces/{ws}/providers/Microsoft.SecurityInsights/watchlists/{alias}?api-version=2025-09-01
//	GET    (same URL)
//	DELETE (same URL)
//
// with an app registration and the client credentials grant (scope
// https://management.azure.com/.default). The app needs the role "Microsoft
// Sentinel Contributor" on the workspace (or a custom role with
// Microsoft.SecurityInsights/watchlists/read, write and delete).
//
// How a push works, and what the API says about it (read 2026-12-04):
//
//   - The lookup is the current state, so the push replaces the watchlist: it
//     deletes the existing one, waits until the delete has finished (the API
//     answers 202 and the watchlist disappears later; 204 means there was
//     none), creates it again with the whole CSV in rawContent (contentType
//     text/csv, SearchKey "device", the header row of lookup.csv as the
//     columns) and waits until properties.uploadStatus is Complete. A watchlist
//     whose upload is still InProgress cannot be deleted, so the push waits for
//     that first. The documentation does not say that a PUT with rawContent on
//     an existing alias replaces its items rather than adds to them, which is
//     why the push deletes first. The price: for a short while, between the
//     delete and the end of the upload, the watchlist does not exist and the
//     verdict rules see no rows (a rule that treats an unknown process as
//     unreconciled reports it only after its ReconcileLag). A failure after the
//     delete leaves the watchlist missing and says so.
//   - Creating with rawContent is asynchronous: PUT answers 200 or 201 (with an
//     Azure-AsyncOperation header) before the items are in. The push polls the
//     watchlist; the first answer without an uploadStatus counts as complete,
//     because the documented sample responses carry none.
//   - A local upload (rawContent) is limited to 3.8 MB. The push refuses a
//     larger CSV before it deletes anything. Larger watchlists (up to 500 MB)
//     are created from a Blob SAS URL, which this target does not do: pull
//     fewer or shorter windows, or use the https-csv target and the
//     externaldata rules instead. At most 10 million active items exist across
//     all watchlists of a workspace.
//   - Every watchlist column comes back as text; the shipped rules convert them.
//     Items in the _GetWatchlist function appear within minutes of the upload.
//
// Sources followed (read 2026-12-04):
//
//   - https://learn.microsoft.com/en-us/rest/api/securityinsights/watchlists/create-or-update?view=rest-securityinsights-2025-09-01
//   - https://learn.microsoft.com/en-us/rest/api/securityinsights/watchlists/delete?view=rest-securityinsights-2025-09-01
//   - https://learn.microsoft.com/en-us/azure/sentinel/watchlists-create (3.8 MB, 500 MB)
//   - https://learn.microsoft.com/en-us/azure/sentinel/watchlists (limits)
//   - 2025-09-01 is the newest api-version of Microsoft.SecurityInsights with a
//     published reference for watchlists found that day; the service accepts
//     older ones, and the watchlist shape has not changed in them.
//
// The connector is contract-tested against httptest servers replaying the
// documented shapes; it has not been tested against a live workspace.
package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
)

// Defaults and limits.
const (
	DefaultARMURL  = "https://management.azure.com"
	DefaultAlias   = "agent-tag-verdicts"
	APIVersion     = "2025-09-01"
	SearchKey      = "device"
	MaxRawContent  = 3_800_000 // the documented 3.8 MB of a local upload
	pollInterval   = 5 * time.Second
	pollAttempts   = 60
	defaultDisplay = "agent-tag verdicts"
)

type config struct {
	TenantID       string              `json:"tenant_id"`
	ClientID       string              `json:"client_id"`
	ClientSecret   connector.SecretRef `json:"client_secret"`
	SubscriptionID string              `json:"subscription_id"`
	ResourceGroup  string              `json:"resource_group"`
	Workspace      string              `json:"workspace"`
	Alias          string              `json:"alias"`
	DisplayName    string              `json:"display_name"`
	ARMURL         string              `json:"arm_url"`
	LoginURL       string              `json:"login_url"`
	TLS            connector.TLS       `json:"tls"`
}

type target struct {
	env         *connector.Env
	client      *connector.Client
	auth        connector.Auth
	url         string // the watchlist, with api-version
	displayName string
}

// NewWatchlistTarget builds the "sentinel-watchlist" target.
func NewWatchlistTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	if err := defender.CheckApp(env, cfg.TenantID, cfg.ClientID); err != nil {
		return nil, err
	}
	for name, v := range map[string]string{"subscription_id": cfg.SubscriptionID, "resource_group": cfg.ResourceGroup, "workspace": cfg.Workspace} {
		if v == "" {
			return nil, fmt.Errorf("%s: %s: missing", env.Name, name)
		}
		if strings.ContainsAny(v, "/?#% ") {
			return nil, fmt.Errorf("%s: %s %q: not a valid name", env.Name, name, v)
		}
	}
	if cfg.Alias == "" {
		cfg.Alias = DefaultAlias
	}
	if strings.ContainsAny(cfg.Alias, "/?#% ") {
		return nil, fmt.Errorf("%s: alias %q: not a valid watchlist alias", env.Name, cfg.Alias)
	}
	t := &target{env: env, displayName: cfg.DisplayName}
	if t.displayName == "" {
		t.displayName = defaultDisplay
	}
	secret, err := env.Secret(cfg.ClientSecret, "client_secret")
	if err != nil {
		return nil, err
	}
	arm := cfg.ARMURL
	if arm == "" {
		arm = DefaultARMURL
	}
	arm, login, err := defender.Endpoints(env, arm, cfg.LoginURL)
	if err != nil {
		return nil, err
	}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	t.auth = defender.NewAuth(t.client, login, cfg.TenantID, cfg.ClientID, secret, arm)
	t.url = fmt.Sprintf("%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.OperationalInsights/workspaces/%s/providers/Microsoft.SecurityInsights/watchlists/%s?api-version=%s",
		arm, url.PathEscape(cfg.SubscriptionID), url.PathEscape(cfg.ResourceGroup), url.PathEscape(cfg.Workspace), url.PathEscape(cfg.Alias), APIVersion)
	return t, nil
}

type watchlist struct {
	Properties struct {
		UploadStatus string `json:"uploadStatus"`
	} `json:"properties"`
}

func (t *target) do(ctx context.Context, method string, body []byte, ok ...int) (*connector.Response, error) {
	h := http.Header{"Accept": {"application/json"}}
	if body != nil {
		h.Set("Content-Type", "application/json")
	}
	return t.client.Do(ctx, &connector.Request{Method: method, URL: t.url, Auth: t.auth, Header: h, Body: body, OK: ok})
}

func (t *target) wait(ctx context.Context, until func() (bool, error), what string) error {
	sleep := t.env.Sleep
	if sleep == nil {
		sleep = connector.SleepContext
	}
	for i := 0; ; i++ {
		done, err := until()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		if i >= pollAttempts {
			return fmt.Errorf("gave up waiting %s for %s", (pollInterval * pollAttempts).String(), what)
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// get returns the watchlist, or nil when it does not exist.
func (t *target) get(ctx context.Context) (*watchlist, error) {
	resp, err := t.do(ctx, http.MethodGet, nil, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return nil, err
	}
	if resp.Status == http.StatusNotFound {
		return nil, nil
	}
	var w watchlist
	if err := json.Unmarshal(resp.Body, &w); err != nil {
		return nil, fmt.Errorf("unexpected response: %v", err)
	}
	return &w, nil
}

// Push replaces the watchlist with the CSV of v.
func (t *target) Push(ctx context.Context, v *connector.Verdicts) error {
	name := t.env.Name
	if len(v.CSV) > MaxRawContent {
		return fmt.Errorf("%s: the lookup is %d bytes, over the 3.8 MB a watchlist takes as local content (nothing was changed); reconcile a shorter span or fewer devices, or give Defender the lookup as a CSV at a URL (target type https-csv) instead", name, len(v.CSV))
	}
	cur, err := t.get(ctx)
	if err != nil {
		return fmt.Errorf("%s: read the watchlist: %w", name, err)
	}
	if cur != nil {
		// A watchlist that is still uploading cannot be deleted.
		if err := t.wait(ctx, func() (bool, error) {
			w, err := t.get(ctx)
			if err != nil || w == nil {
				return true, err
			}
			return w.Properties.UploadStatus != "InProgress", nil
		}, "the previous upload to finish"); err != nil {
			return fmt.Errorf("%s: read the watchlist: %w", name, err)
		}
		if _, err := t.do(ctx, http.MethodDelete, nil, http.StatusOK, http.StatusAccepted, http.StatusNoContent); err != nil {
			return fmt.Errorf("%s: delete the old watchlist (it is unchanged): %w", name, err)
		}
		if err := t.wait(ctx, func() (bool, error) {
			w, err := t.get(ctx)
			return w == nil, err
		}, "the old watchlist to be deleted"); err != nil {
			return fmt.Errorf("%s: delete the old watchlist: %w", name, err)
		}
	}
	body, err := json.Marshal(map[string]any{"properties": map[string]any{
		"displayName":         t.displayName,
		"description":         "Verdicts of 'agent-tag reconcile' (lookup.csv), run " + v.RunID + ". Replaced on every run.",
		"provider":            "agent-tag",
		"source":              "lookup.csv",
		"sourceType":          "Local",
		"contentType":         "text/csv",
		"numberOfLinesToSkip": 0,
		"itemsSearchKey":      SearchKey,
		"rawContent":          string(v.CSV),
	}})
	if err != nil {
		return err
	}
	lost := ""
	if cur != nil {
		lost = " (the old watchlist was deleted, so the verdict rules see no rows until the next successful run)"
	}
	if _, err := t.do(ctx, http.MethodPut, body, http.StatusOK, http.StatusCreated); err != nil {
		return fmt.Errorf("%s: create the watchlist%s: %w", name, lost, err)
	}
	err = t.wait(ctx, func() (bool, error) {
		w, err := t.get(ctx)
		if err != nil {
			return false, err
		}
		if w == nil {
			return false, nil
		}
		switch s := w.Properties.UploadStatus; s {
		case "", "Complete":
			return true, nil
		case "New", "InProgress":
			return false, nil
		default:
			return false, fmt.Errorf("the upload ended with status %q", s)
		}
	}, "the upload to complete")
	if err != nil {
		return fmt.Errorf("%s: upload the watchlist%s: %w", name, lost, err)
	}
	t.env.Log("watchlist replaced: %d bytes of lookup", len(v.CSV))
	return nil
}
