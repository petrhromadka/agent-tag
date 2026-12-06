package ssf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// Outcomes of a delivery.
const (
	// OutcomeDelivered: a push was accepted (202).
	OutcomeDelivered = "delivered"
	// OutcomeQueued: the SET waits in the receiver's queue for it to poll it.
	OutcomeQueued = "queued"
	// OutcomeWritten: the SET is a file in the receiver's directory.
	OutcomeWritten = "written"
	// OutcomeFailed: the SET could not be handed over; Error says why.
	OutcomeFailed = "failed"
	// OutcomeSkipped: the receiver's events list leaves this event out.
	OutcomeSkipped = "skipped"
)

// PushFunc posts one SET to the receiver of a push stream (RFC 8935). The
// command line builds it from the connector framework's ssf-push targets.
type PushFunc func(ctx context.Context, st Stream, set []byte, jti string) error

// Emitter sends the SETs of occurrences to every configured receiver.
type Emitter struct {
	Home   Home
	Config *Config
	Signer *Signer
	// Push delivers to a push stream; without it a push stream fails.
	Push PushFunc
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Delivery says what became of the SET for one receiver.
type Delivery struct {
	Receiver string `json:"receiver"`
	Delivery string `json:"delivery"`
	JTI      string `json:"jti,omitempty"`
	Event    string `json:"event,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Outcome  string `json:"outcome"`
	Error    string `json:"error,omitempty"`
	// Path is the file a queued or written SET is in.
	Path string `json:"path,omitempty"`
}

func (e *Emitter) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Emit makes one SET per configured receiver for the occurrence and hands it
// over: pushed, queued for polling, or written as a file. A receiver that fails
// does not stop the others; the SET of a failed push is kept in the receiver's
// queue, so that 'agent-tag ssf flush' or a poll can still deliver it.
func (e *Emitter) Emit(ctx context.Context, o Occurrence) []Delivery {
	t := e.Config.Transmitter
	if t == nil {
		return nil
	}
	if o.ID == "" {
		o.ID = NewOccurrenceID()
	}
	var out []Delivery
	for _, st := range t.Receivers {
		d := Delivery{Receiver: st.Name, Delivery: st.Delivery}
		res, err := t.Build(e.Signer, st, o, e.now())
		switch {
		case errors.Is(err, ErrSkipped):
			d.Outcome = OutcomeSkipped
			out = append(out, d)
			continue
		case err != nil:
			d.Outcome, d.Error = OutcomeFailed, err.Error()
			out = append(out, d)
			continue
		}
		d.JTI, d.Event, d.Subject = res.JTI, res.Event, res.Subject.String()
		switch st.Delivery {
		case DeliverPush:
			if e.Push == nil {
				err = errors.New("no way to push: the connector configuration is not loaded")
			} else {
				err = e.Push(ctx, st, []byte(res.Compact), res.JTI)
			}
			if err != nil {
				d.Outcome, d.Error = OutcomeFailed, err.Error()
				// Keep what could not be sent.
				if path, qerr := e.queue(st, res, 0o600); qerr == nil {
					d.Path = path
				}
			} else {
				d.Outcome = OutcomeDelivered
			}
		case DeliverPoll:
			d.Path, err = e.queue(st, res, 0o600)
			d.Outcome = OutcomeQueued
		case DeliverFile:
			d.Path, err = e.queue(st, res, 0o644)
			d.Outcome = OutcomeWritten
		}
		if err != nil {
			d.Outcome, d.Error = OutcomeFailed, err.Error()
		}
		out = append(out, d)
	}
	return out
}

// QueueDir is where a receiver's SETs wait.
func (e *Emitter) QueueDir(st Stream) string {
	if st.Delivery == DeliverFile && st.Dir != "" {
		return e.Config.Path(st.Dir)
	}
	return e.Home.OutDir(st.Name)
}

func (e *Emitter) queue(st Stream, r *Built, mode os.FileMode) (string, error) {
	path := filepath.Join(e.QueueDir(st), r.JTI+".jws")
	if err := safefile.Write(path, []byte(r.Compact+"\n"), mode); err != nil {
		return "", fmt.Errorf("cannot write %s: %w", path, err)
	}
	return path, nil
}

// Flush pushes again the SETs that a push stream could not deliver and kept in
// its queue, and removes each one the receiver accepts. It returns one
// delivery per SET.
func (e *Emitter) Flush(ctx context.Context) []Delivery {
	t := e.Config.Transmitter
	if t == nil || e.Push == nil {
		return nil
	}
	var out []Delivery
	for _, st := range t.Receivers {
		if st.Delivery != DeliverPush {
			continue
		}
		files, _ := safefile.List(e.QueueDir(st), "", ".jws")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			set, err := ParseSET(string(b))
			d := Delivery{Receiver: st.Name, Delivery: st.Delivery, Path: f}
			if err != nil {
				d.Outcome, d.Error = OutcomeFailed, err.Error()
				out = append(out, d)
				continue
			}
			uri, _, _ := set.Single()
			d.JTI, d.Event, d.Subject = set.JTI, ShortName(uri), set.Subject.String()
			if err := e.Push(ctx, st, []byte(set.Compact), set.JTI); err != nil {
				d.Outcome, d.Error = OutcomeFailed, err.Error()
			} else {
				d.Outcome = OutcomeDelivered
				_ = os.Remove(f)
			}
			out = append(out, d)
		}
	}
	return out
}
