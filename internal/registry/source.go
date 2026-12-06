// Package registry publishes, fetches and caches agent-tag registries: static
// directories with a signed index (spec section 10), and org trust bundles
// (spec section 11). Everything fetched is untrusted until its signature and
// file hashes verify, and the cache is verified again on every use.
package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// IndexFile is the name of the index inside a registry directory.
	IndexFile = "index.jws"
	// maxDocument caps an index or bundle download.
	maxDocument = 4 << 20
)

// IsURL reports whether a source is an http or https URL; anything else is a
// local path.
func IsURL(src string) bool {
	l := strings.ToLower(src)
	return strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://")
}

// IsPlainHTTP reports whether a source is fetched without TLS.
func IsPlainHTTP(src string) bool { return strings.HasPrefix(strings.ToLower(src), "http://") }

// DocumentLocation returns where the signed document of a source is: the
// source itself when it ends in ".jws", otherwise index.jws inside the
// registry directory it names.
func DocumentLocation(src string) string {
	if strings.HasSuffix(strings.ToLower(src), ".jws") {
		return src
	}
	if IsURL(src) {
		u, err := url.Parse(src)
		if err != nil {
			return src
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		return u.ResolveReference(&url.URL{Path: IndexFile}).String()
	}
	return filepath.Join(src, IndexFile)
}

// Resolve resolves ref against the location of a document. An http(s) URL
// stays as it is. For a document fetched over HTTP, anything else must be a
// reference relative to its URL (a path starting with "/" is relative to the
// server root), so a remote document can never point at a local file. For a
// local document, an absolute path stays as it is and anything else is
// relative to the document's directory.
func Resolve(doc, ref string) (string, error) {
	if IsURL(ref) {
		return ref, nil
	}
	if IsURL(doc) {
		base, err := url.Parse(doc)
		if err != nil {
			return "", err
		}
		r, err := url.Parse(ref)
		if err != nil || r.Scheme != "" || strings.Contains(ref, `\`) {
			return "", fmt.Errorf("%q is neither an http(s) URL nor a path relative to %s", ref, doc)
		}
		return base.ResolveReference(r).String(), nil
	}
	if filepath.IsAbs(ref) {
		return ref, nil
	}
	return filepath.Join(filepath.Dir(doc), filepath.FromSlash(ref)), nil
}

// Normalize makes a local source absolute, so a remembered source works from
// any working directory. URLs are returned unchanged.
func Normalize(src string) string {
	if IsURL(src) {
		return src
	}
	if abs, err := filepath.Abs(src); err == nil {
		return abs
	}
	return src
}

// Fetcher reads registry files over HTTP(S) or from the file system.
type Fetcher struct {
	Client    *http.Client
	UserAgent string
}

// NewFetcher returns a fetcher with a 60 second timeout per request that uses
// the proxy configured in the environment.
func NewFetcher(userAgent string) *Fetcher {
	return &Fetcher{Client: &http.Client{Timeout: 60 * time.Second}, UserAgent: userAgent}
}

// errTooLarge reports a file larger than the caller allows.
var errTooLarge = errors.New("larger than allowed")

// Get reads the file at loc, refusing more than limit bytes.
func (f *Fetcher) Get(loc string, limit int64) ([]byte, error) {
	if !IsURL(loc) {
		fh, err := os.Open(loc)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		return readMax(fh, limit)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, loc, nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", loc, resp.Status)
	}
	return readMax(resp.Body, limit)
}

func readMax(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errTooLarge, limit)
	}
	return data, nil
}
