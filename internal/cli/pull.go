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
	pos, code, ok := parse(fs, args)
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

	sources := pos
	if len(sources) == 0 {
		if sources, err = a.knownSources(roots, p.Target, now); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if len(sources) == 0 {
			a.errorf("nothing to pull: give a registry URL or directory, or a trust bundle (.jws)")
			return exitUsage
		}
	}
	results, err := p.Pull(sources)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	failed := 0
	for _, r := range results {
		if registry.IsPlainHTTP(r.Source) {
			a.errorf("note: %s is plain HTTP: the signatures protect the content, but anyone on the network path can read the tags", r.Source)
		}
		if r.Err != nil {
			failed++
			a.errorf("pull %s: %v", r.Source, r.Err)
			continue
		}
		state := "pulled"
		if r.Unchanged {
			state = "unchanged"
		}
		switch r.Kind {
		case registry.KindBundle:
			name := ""
			if r.Bundle.Name != "" {
				name = fmt.Sprintf(" %q", r.Bundle.Name)
			}
			fmt.Fprintf(a.Stdout, "%s %s: trust bundle%s of org key %s, seq %d, %d owner keys, %d registries, expires %s\n",
				state, r.Source, name, tag.ShortKeyID(r.KID), r.Seq, len(r.Bundle.OwnerKeys()), len(r.Bundle.Registries), r.Expires.Format(time.RFC3339))
		default:
			rev := "no revocation list"
			if r.RevSeq > 0 {
				rev = fmt.Sprintf("revocation list seq %d", r.RevSeq)
			}
			fmt.Fprintf(a.Stdout, "%s %s: registry of key %s, seq %d, %d tags, %s, expires %s\n",
				state, r.Source, tag.ShortKeyID(r.KID), r.Seq, r.Tags, rev, r.Expires.Format(time.RFC3339))
		}
	}
	if failed > 0 {
		return exitInvalid
	}
	return exitOK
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
