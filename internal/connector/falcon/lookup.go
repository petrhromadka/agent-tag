package falcon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
)

// DefaultLookupName is the lookup file name rules/crowdstrike/llm-egress.txt
// reads with match(file=...).
const DefaultLookupName = "agent-tag-lookup.csv"

// maxLookupBytes is LogScale's default limit of a CSV lookup file
// (MaxCsvFileUploadSizeBytes, 200 MB).
const maxLookupBytes = 200 << 20

// Upload methods of a "falcon-lookup" target.
const (
	// APILookupFiles is the Next-Gen SIEM content API (scope NGSIEM Lookup Files: WRITE).
	APILookupFiles = "lookup-files"
	// APIRepository is the LogScale files API (scope NGSIEM: WRITE under the CrowdStrike API).
	APIRepository = "repository"
)

// lookupConfig is the configuration of a "falcon-lookup" target.
type lookupConfig struct {
	Endpoint
	// File names a local path to write the CSV to instead of uploading it
	// (relative paths are relative to the configuration file). Not with an
	// endpoint.
	File string `json:"file,omitempty"`
	// FileName is the name of the lookup file in Falcon (default
	// agent-tag-lookup.csv).
	FileName string `json:"file_name,omitempty"`
	// API selects the upload API: "lookup-files" (default with api_url) or
	// "repository" (always, with logscale_url).
	API string `json:"api,omitempty"`
	// SearchDomain is the search domain of the "lookup-files" API: all (the
	// default), falcon, falcon-for-it, third-party or parsers-repository.
	SearchDomain string `json:"search_domain,omitempty"`
}

type lookupTarget struct {
	name     string
	path     string // file mode
	ep       *resolved
	fileName string
	api      string
	domain   string
	log      func(format string, args ...any)
}

// NewLookupTarget builds a target of type "falcon-lookup".
func NewLookupTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg lookupConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	t := &lookupTarget{name: env.Name, fileName: cfg.FileName, api: cfg.API, domain: cfg.SearchDomain, log: env.Log}
	if t.fileName == "" {
		t.fileName = DefaultLookupName
	}
	if strings.ContainsAny(t.fileName, `/\`) || strings.HasPrefix(t.fileName, ".") {
		return nil, fmt.Errorf("%s: file_name %q must be a plain file name", env.Name, t.fileName)
	}
	if cfg.File != "" {
		if cfg.APIURL != "" || cfg.LogScaleURL != "" || cfg.API != "" || cfg.SearchDomain != "" || cfg.Repository != "" {
			return nil, fmt.Errorf("%s: file writes the CSV to a local path; it cannot be combined with an API endpoint", env.Name)
		}
		t.path = env.Path(cfg.File)
		return t, nil
	}
	var err error
	if t.ep, err = cfg.resolve(env); err != nil {
		return nil, err
	}
	switch {
	case t.api == "" && t.ep.ngsiem:
		t.api = APILookupFiles
	case t.api == "":
		t.api = APIRepository
	case t.api != APILookupFiles && t.api != APIRepository:
		return nil, fmt.Errorf("%s: api %q is not %q or %q", env.Name, t.api, APILookupFiles, APIRepository)
	case t.api == APILookupFiles && !t.ep.ngsiem:
		return nil, fmt.Errorf("%s: api %q needs api_url; a LogScale cluster takes %q", env.Name, APILookupFiles, APIRepository)
	}
	if t.domain == "" {
		t.domain = "all"
	}
	if t.api != APILookupFiles && cfg.SearchDomain != "" {
		return nil, fmt.Errorf("%s: search_domain is for api %q; api %q uploads to repository", env.Name, APILookupFiles, APIRepository)
	}
	return t, nil
}

// Push replaces the lookup file with the verdicts' CSV.
func (t *lookupTarget) Push(ctx context.Context, v *connector.Verdicts) error {
	if v == nil || len(v.CSV) == 0 {
		return fmt.Errorf("%s: no verdicts to push", t.name)
	}
	rows := csvRows(v.CSV)
	if t.path != "" {
		if err := writeAtomic(t.path, v.CSV); err != nil {
			return fmt.Errorf("%s: writing %s: %w", t.name, t.path, err)
		}
		t.log("wrote %d rows to %s; upload it as the lookup file %s (Next-Gen SIEM, Lookup files)", rows, t.path, t.fileName)
		return nil
	}
	if len(v.CSV) > maxLookupBytes {
		return fmt.Errorf("%s: the lookup (%d rows, %d MiB) is larger than the %d MiB LogScale allows for a CSV lookup file; narrow the reconcile window", t.name, rows, len(v.CSV)>>20, maxLookupBytes>>20)
	}
	var err error
	if t.api == APILookupFiles {
		err = t.pushLookupFiles(ctx, v.CSV)
	} else {
		err = t.pushRepository(ctx, v.CSV)
	}
	if err != nil {
		return fmt.Errorf("%s: uploading the lookup file %s (%d rows) failed, so Falcon still has the previous one: %w", t.name, t.fileName, rows, err)
	}
	t.log("uploaded %d rows as the lookup file %s", rows, t.fileName)
	return nil
}

// csvRows counts the rows of a CSV below its header.
func csvRows(b []byte) int {
	n := bytes.Count(b, []byte("\n"))
	if len(b) > 0 && b[len(b)-1] != '\n' {
		n++
	}
	return max(n-1, 0)
}

// multipartBody builds a multipart form with the fields (in order) and one
// file part named "file".
func multipartBody(fields [][2]string, fileName string, data []byte) (body []byte, contentType string, err error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range fields {
		if err := mw.WriteField(f[0], f[1]); err != nil {
			return nil, "", err
		}
	}
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, fileName))
	h.Set("Content-Type", "text/csv")
	part, err := mw.CreatePart(h)
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(data); err != nil {
		return nil, "", err
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), mw.FormDataContentType(), nil
}

// pushLookupFiles uses the Next-Gen SIEM content API: POST creates the file
// (and replaces an existing one, according to CrowdStrike's lookup-files
// skill); when the server answers that it exists (409), PATCH replaces its
// content.
func (t *lookupTarget) pushLookupFiles(ctx context.Context, csv []byte) error {
	body, ct, err := multipartBody([][2]string{{"search_domain", t.domain}, {"filename", t.fileName}}, t.fileName, csv)
	if err != nil {
		return err
	}
	u := t.ep.base + "/ngsiem-content/entities/lookupfiles/v1"
	send := func(method string) error {
		resp, err := t.ep.client.Do(ctx, &connector.Request{
			Method: method, URL: u, Auth: t.ep.auth, Body: body,
			Header:     http.Header{"Content-Type": {ct}, "Accept": {"application/json"}},
			Idempotent: true, // the same content replaces the file again
		})
		if err != nil {
			return err
		}
		return envelopeErrors(resp.Body)
	}
	err = send(http.MethodPost)
	if connector.StatusOf(err) == http.StatusConflict {
		t.log("the lookup file %s exists; replacing its content", t.fileName)
		err = send(http.MethodPatch)
	}
	return err
}

// envelopeErrors reads the errors member of a CrowdStrike API answer
// ({"meta":..,"resources":[..],"errors":[{"code":..,"message":..}]}): a 2xx
// answer can still carry rejections.
func envelopeErrors(body []byte) error {
	var env struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if len(bytes.TrimSpace(body)) == 0 || json.Unmarshal(body, &env) != nil || len(env.Errors) == 0 {
		return nil //nolint:nilerr // a body that is not an error envelope is not an API error; the HTTP status reports it
	}
	msgs := make([]string, 0, len(env.Errors))
	for _, e := range env.Errors {
		msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
	}
	return fmt.Errorf("the API rejected it (%d errors): %s", len(env.Errors), strings.Join(msgs, "; "))
}

// pushRepository uses the LogScale files API: a multipart part "file" whose
// file name is the lookup name; the same name replaces the file.
func (t *lookupTarget) pushRepository(ctx context.Context, csv []byte) error {
	body, ct, err := multipartBody(nil, t.fileName, csv)
	if err != nil {
		return err
	}
	resp, err := t.ep.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.ep.reposPath() + "/files", Auth: t.ep.auth, Body: body,
		Header:     http.Header{"Content-Type": {ct}, "Accept": {"application/json"}},
		Idempotent: true,
	})
	if err != nil {
		return err
	}
	return envelopeErrors(resp.Body)
}

// writeAtomic writes data to path through a temporary file in the same
// directory, so a reader never sees half a file.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the lookup file is uploaded by another account or tool, which has to read it
		return err
	}
	f, err := os.CreateTemp(dir, ".lookup-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil { //nolint:gosec // the lookup file is uploaded by another account or tool, which has to read it
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
