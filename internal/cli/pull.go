package cli

import (
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

func (a *App) pull(args []string) int {
	fs, home := a.flags("pull")
	machine := fs.Bool("machine", false, "pull into the machine policy's cache, which every user of this machine reads (run as administrator)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	roots, err := loadRoots(s, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	p := &registry.Puller{
		Fetch: registry.NewFetcher("agent-tag/" + a.Version), Target: roots.user,
		Base: roots.base, Orgs: roots.orgs, Now: now,
	}
	switch {
	case *machine && roots.mach == nil:
		a.errorf("--machine needs a machine policy, and this machine has none")
		return exitInvalid
	case *machine:
		p.Target = roots.mach
	case roots.mach != nil:
		p.Others = []*registry.Cache{roots.mach}
	}
	seen, err := s.RevocationSeqs()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	p.RevocationSeen = func(short string) int64 { return seen[short] }
	statusSeen, err := s.StatusSeqs()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	p.StatusSeen = func(short string) int64 { return statusSeen[short] }

	sources := pos
	if len(sources) == 0 {
		if sources, err = a.knownSources(roots, p.Target, now); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if len(sources) == 0 {
			a.failf("give a registry URL or directory, or a trust bundle (.jws): 'agent-tag pull https://example.com/agent-tag/'; with none given pull refreshes the sources already cached", "nothing to pull: give a registry URL or directory, or a trust bundle (.jws)")
			return exitUsage
		}
	}
	results, err := p.Pull(sources)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	failed := 0
	st := a.outStyle()
	var rows [][]string
	var js []pullJSON
	for _, r := range results {
		if registry.IsPlainHTTP(r.Source) {
			a.errorf("note: %s is plain HTTP: the signatures protect the content, but anyone on the network path can read the tags", r.Source)
		}
		if r.Err != nil {
			failed++
			a.errorf("pull %s: %v", r.Source, r.Err)
			js = append(js, pullJSON{Source: r.Source, Status: "failed", Error: r.Err.Error()})
			continue
		}
		state := "pulled"
		if r.Unchanged {
			state = "unchanged"
		}
		j := pullJSON{Source: r.Source, Status: state, Kind: r.Kind, Key: tag.ShortKeyID(r.KID), Seq: r.Seq, Expires: r.Expires.Format(time.RFC3339)}
		var what string
		switch r.Kind {
		case registry.KindBundle:
			name := ""
			if r.Bundle.Name != "" {
				name = fmt.Sprintf(" %q", r.Bundle.Name)
			}
			j.OwnerKeys, j.Registries = len(r.Bundle.OwnerKeys()), len(r.Bundle.Registries)
			what = fmt.Sprintf("trust bundle%s of org key %s, seq %d, %d owner keys, %d registries", name, j.Key, r.Seq, j.OwnerKeys, j.Registries)
		default:
			rev := "no revocation list"
			if r.RevSeq > 0 {
				rev = fmt.Sprintf("revocation list seq %d", r.RevSeq)
			}
			j.Tags, j.RevocationSeq, j.StatusListSeq, j.AllowListSeq = r.Tags, r.RevSeq, r.StatusSeq, r.AllowSeq
			if r.StatusSeq > 0 {
				rev += fmt.Sprintf(", status list seq %d", r.StatusSeq)
			}
			what = fmt.Sprintf("registry of key %s, seq %d, %d tags, %s", j.Key, r.Seq, r.Tags, rev)
			if r.AllowSeq > 0 {
				what += fmt.Sprintf(", allow-list seq %d", r.AllowSeq)
			}
		}
		js = append(js, j)
		rows = append(rows, []string{st.green(state), r.Source, what, r.Expires.Format(time.RFC3339)})
	}
	switch {
	case *asJSON:
		a.printJSON(js)
	case len(rows) > 0:
		writeTable(a.Stdout, st, []column{{"RESULT", false}, {"SOURCE", false}, {"CONTENT", false}, {"EXPIRES", false}}, rows)
	}
	if failed > 0 {
		return exitInvalid
	}
	return exitOK
}

// pullJSON is one source of pull's --json output.
type pullJSON struct {
	Source        string `json:"source"`
	Status        string `json:"status"` // pulled, unchanged or failed
	Kind          string `json:"kind,omitempty"`
	Key           string `json:"key,omitempty"`
	Seq           int64  `json:"seq,omitempty"`
	Tags          int    `json:"tags,omitempty"`
	RevocationSeq int64  `json:"revocation_seq,omitempty"`
	StatusListSeq int64  `json:"status_list_seq,omitempty"`
	AllowListSeq  int64  `json:"allow_list_seq,omitempty"`
	OwnerKeys     int    `json:"owner_keys,omitempty"`
	Registries    int    `json:"registries,omitempty"`
	Expires       string `json:"expires,omitempty"`
	Error         string `json:"error,omitempty"`
}

// knownSources is what pull fetches without arguments: the machine policy's
// registries, the sources of everything in the target cache, and the
// registries listed by trusted bundles.
func (a *App) knownSources(roots *trustRoots, target *registry.Cache, now time.Time) ([]string, error) {
	var out []string
	if roots.policy != nil {
		out = append(out, roots.policy.Registries...)
	}
	cached, err := target.Sources()
	if err != nil {
		return nil, err
	}
	out = append(out, cached...)
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{Base: roots.base, Orgs: roots.orgs, Now: now, Lenient: true})
	if err != nil {
		return nil, err
	}
	a.printProblems(regs)
	for _, b := range regs.Bundles {
		if !b.Expired(now) {
			out = append(out, b.Registries()...)
		}
	}
	return out, nil
}
