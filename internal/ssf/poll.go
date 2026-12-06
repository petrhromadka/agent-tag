package ssf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// Intake is what became of one SET a receiver took in.
type Intake struct {
	// Source says where it came from: a file name or a poll URL.
	Source string
	// Accepted is set for a SET that passed; Err for one that was refused (a
	// *RejectError) or could not be kept.
	Accepted *Accepted
	Err      error
	// JTI is the jti of a poll SET, for the acknowledgement.
	JTI string
	// Compact is the SET as it was read.
	Compact string
}

// ScanDir takes in the SET files of a directory: each file is one compact SET.
// A file that is accepted moves to accepted/ and one that is refused to
// rejected/ (with a .reason file beside it), so that a file is judged once. A
// name that starts with a dot (a file still being written) is left alone.
func ScanDir(dir string, r *Receiver) ([]Intake, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Intake
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".reason") {
			continue
		}
		path := filepath.Join(dir, name)
		res := Intake{Source: path}
		b, err := readLimited(path)
		res.Compact = strings.TrimSpace(string(b))
		if err == nil {
			res.Accepted, err = r.Accept(res.Compact)
		}
		res.Err = err
		dest, note := "accepted", ""
		if err != nil {
			dest, note = "rejected", err.Error()
		}
		if mv := move(path, filepath.Join(dir, dest, name)); mv != nil && res.Err == nil {
			res.Err = fmt.Errorf("the SET was accepted but %s cannot be moved: %w", name, mv)
		}
		if note != "" {
			_ = safefile.Write(filepath.Join(dir, dest, name+".reason"), []byte(note+"\n"), 0o644)
		}
		out = append(out, res)
	}
	return out, nil
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxSETSize+1))
	if err != nil {
		return nil, err
	}
	return b, nil
}

func move(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil { //nolint:gosec // the directory of SET files that a transport hands over
		return err
	}
	return os.Rename(from, to)
}

// Poller takes SETs from a transmitter's poll endpoint (RFC 8936).
type Poller struct {
	// URL is the endpoint; Bearer the token it wants (may be empty).
	URL    string
	Bearer string
	// Client is the HTTP client; a default with a timeout when nil.
	Client *http.Client
	// Max is maxEvents of a request (default 100).
	Max int
	// UserAgent is sent when set.
	UserAgent string
}

type pollRequest struct {
	MaxEvents       int                `json:"maxEvents"`
	ReturnImmediate bool               `json:"returnImmediately"`
	Ack             []string           `json:"ack,omitempty"`
	SetErrs         map[string]PollErr `json:"setErrs,omitempty"`
}

type pollResponse struct {
	Sets          map[string]string `json:"sets"`
	MoreAvailable bool              `json:"moreAvailable"`
}

// maxPolls bounds the requests of one Poll.
const maxPolls = 50

// Poll fetches the waiting SETs, takes each in through the receiver, and
// acknowledges the ones that were accepted (and reports, as RFC 8936 setErrs,
// the ones that were refused). It asks again while the transmitter says more are
// available, then sends the last acknowledgements.
func (p *Poller) Poll(ctx context.Context, r *Receiver) ([]Intake, error) {
	if err := CheckURL(p.URL); err != nil {
		return nil, err
	}
	batch := p.Max
	if batch <= 0 {
		batch = 100
	}
	var out []Intake
	req := pollRequest{MaxEvents: batch, ReturnImmediate: true}
	for range maxPolls {
		resp, err := p.post(ctx, req)
		if err != nil {
			return out, err
		}
		req = pollRequest{MaxEvents: batch, ReturnImmediate: true, SetErrs: map[string]PollErr{}}
		jtis := make([]string, 0, len(resp.Sets))
		for jti := range resp.Sets {
			jtis = append(jtis, jti)
		}
		sort.Strings(jtis)
		for _, jti := range jtis {
			res := Intake{Source: connector.SafeURL(p.URL), JTI: jti, Compact: resp.Sets[jti]}
			res.Accepted, res.Err = r.Accept(resp.Sets[jti])
			var rej *RejectError
			switch {
			case res.Err == nil:
				req.Ack = append(req.Ack, jti)
			case errors.As(res.Err, &rej):
				req.SetErrs[jti] = PollErr{Err: rej.PushError(), Description: rej.Detail}
			}
			out = append(out, res)
		}
		if !resp.MoreAvailable || len(resp.Sets) == 0 {
			break
		}
	}
	if len(req.Ack) > 0 || len(req.SetErrs) > 0 {
		req.MaxEvents = 0
		if _, err := p.post(ctx, req); err != nil {
			return out, fmt.Errorf("acknowledging: %w", err)
		}
	}
	return out, nil
}

func (p *Poller) post(ctx context.Context, body pollRequest) (*pollResponse, error) {
	if len(body.SetErrs) == 0 {
		body.SetErrs = nil
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", connector.SafeURL(p.URL), err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if p.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+p.Bearer)
	}
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap()
		}
		return nil, fmt.Errorf("POST %s: %w", connector.SafeURL(p.URL), err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", connector.SafeURL(p.URL), err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s: HTTP %d %s", connector.SafeURL(p.URL), res.StatusCode, strings.Join(strings.Fields(string(truncate(data, 200))), " "))
	}
	var out pollResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("POST %s: the answer is not an RFC 8936 poll response: %w", connector.SafeURL(p.URL), err)
	}
	return &out, nil
}

func truncate(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}
