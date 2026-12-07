package fleet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Limits of what one directory may hold, so a directory that grew without
// bound slows the view down and says so instead of stalling it.
const (
	// MaxFiles is the number of report files read; the rest are named in a
	// problem.
	MaxFiles = 200000
	// MaxFileBytes is the largest report or log read.
	MaxFileBytes = 64 << 20
	// maxDepth is how many directories below the fleet directory are read:
	// hosts can drop their reports in a directory of their own.
	maxDepth = 4
	// maxProblems is how many problems are kept by name.
	maxProblems = 25
	// agentCacheMax is the number of agents of old observations kept in
	// memory after they were read from their files.
	agentCacheMax = 400000
	// futureSlack is how far ahead of the clock a report may be dated: hosts'
	// clocks differ, but a report from next year is a broken or hostile one.
	futureSlack = 36 * time.Hour
)

// reportExt are the file extensions that can hold a report or a log, and
// isReport tells whether a file name has one, compressed with gzip (".gz") or
// not.
var reportExt = map[string]bool{".json": true, ".jsonl": true, ".ndjson": true, ".log": true}

func isReport(name string) bool {
	name = strings.ToLower(name)
	if ext := filepath.Ext(name); ext == ".gz" {
		name = strings.TrimSuffix(name, ext)
	}
	return reportExt[filepath.Ext(name)]
}

// stamp finds the time that 'agent-tag snapshot' puts in a file name, and the
// common ISO forms other writers use.
var stamp = regexp.MustCompile(`(\d{4})-?(\d{2})-?(\d{2})[T_ -]?(\d{2})[-:.]?(\d{2})(?:[-:.]?(\d{2}))?Z?`)

// timeFromName returns the time a file name carries.
func timeFromName(name string) (time.Time, bool) {
	m := stamp.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, false
	}
	sec := m[6]
	if sec == "" {
		sec = "00"
	}
	t, err := time.Parse("20060102150405", m[1]+m[2]+m[3]+m[4]+m[5]+sec)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// entry is what is known about one file, valid while its size and
// modification time stay.
type entry struct {
	size int64
	mod  time.Time
	kind string
	obs  []*Obs
	gw   *gwFile
	// cloud is the cloud agents section of a report: sessions of agents that
	// run on no host.
	cloud *reconcile.Cloud
	// problem is why the file is not used, "" when it is.
	problem string
	// note is a problem of a file that is used (a report that listed some).
	note string
}

// Index reads a fleet directory and keeps what it learned about each file, so
// that a refresh reads only the files that are new or changed.
type Index struct {
	dir string

	mu    sync.Mutex
	files map[string]*entry
	gen   uint64
	model *Model
	// dirs are the directories the last listing walked, with their
	// modification times, and lastFull is when that was: a directory that did
	// not change has no new file, so most refreshes only look at them.
	dirs     map[string]time.Time
	lastFull time.Time
	// racy is set when a directory changed so recently before the walk that
	// a file added a moment later may carry the same modification time: file
	// systems stamp directories with a granularity of up to two seconds (FAT)
	// and Windows updates them lazily. Such a listing cannot vouch for quiet.
	racy bool

	cacheMu   sync.Mutex
	cache     map[string]*cachedFile
	cacheSize int
}

// cachedFile is the agents of the hosts of one file, by host key.
type cachedFile struct {
	size    int64
	mod     time.Time
	byHost  map[string][]Agent
	touched uint64
	n       int
}

// NewIndex returns an index of the directory dir.
func NewIndex(dir string) *Index {
	return &Index{dir: dir, files: map[string]*entry{}, cache: map[string]*cachedFile{}}
}

// Dir is the directory the index reads.
func (ix *Index) Dir() string { return ix.dir }

// fullEvery is how long a listing may go without walking every directory
// again. Between two walks only the modification times of the directories are
// compared, which finds every file that appears or goes (snapshots are written
// to a temporary name and renamed, as rsync does too); a file rewritten in
// place is found by the next walk.
const fullEvery = 30 * time.Second

// racyWindow is how long after a directory's modification time a change to it
// may still leave the same time.
const racyWindow = 3 * time.Second

// quiet reports whether no directory of the last listing changed.
func (ix *Index) quiet(now time.Time) bool {
	if ix.model == nil || ix.dirs == nil || now.Sub(ix.lastFull) >= fullEvery || now.Before(ix.lastFull) || ix.racy {
		return false
	}
	for d, mod := range ix.dirs {
		fi, err := os.Stat(d)
		if err != nil || !fi.ModTime().Equal(mod) {
			return false
		}
	}
	return true
}

// Refresh reads the directory again and returns the model of it: the same
// model as before when nothing changed. now is the clock (reports dated far
// ahead of it are refused).
func (ix *Index) Refresh(now time.Time) (*Model, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.quiet(now) {
		return ix.model, nil
	}

	fi, err := os.Stat(ix.dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", ix.dir)
	}

	type candidate struct {
		rel  string
		path string
		size int64
		mod  time.Time
	}
	var todo []candidate
	seen := map[string]bool{}
	changed := ix.model == nil
	ignored, overflow := 0, 0
	count := 0
	root := filepath.Clean(ix.dir)
	dirs := map[string]time.Time{}
	began := time.Now()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil // one unreadable entry does not stop the walk
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") || strings.Count(rel, string(filepath.Separator)) >= maxDepth) {
				return filepath.SkipDir
			}
			if info, err := d.Info(); err == nil {
				dirs[p] = info.ModTime()
			}
			return nil
		}
		// Only regular files: a link could point anywhere on the machine.
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") || !isReport(d.Name()) {
			ignored++
			return nil
		}
		if count >= MaxFiles {
			overflow++
			return nil
		}
		count++
		info, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // a file that vanished or cannot be statted is skipped, not fatal to the walk
		}
		rel = filepath.ToSlash(rel)
		seen[rel] = true
		if e := ix.files[rel]; e != nil && e.size == info.Size() && e.mod.Equal(info.ModTime()) {
			return nil
		}
		todo = append(todo, candidate{rel: rel, path: p, size: info.Size(), mod: info.ModTime()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	ix.dirs, ix.lastFull, ix.racy = dirs, now, false
	for _, mod := range dirs {
		if began.Sub(mod) < racyWindow {
			ix.racy = true
		}
	}
	for rel := range ix.files {
		if !seen[rel] {
			delete(ix.files, rel)
			changed = true
		}
	}
	if len(todo) > 0 {
		changed = true
		results := make([]*entry, len(todo))
		workers := min(max(runtime.GOMAXPROCS(0), 2), 16)
		var wg sync.WaitGroup
		next := make(chan int)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					c := todo[i]
					results[i] = readEntry(c.rel, c.path, c.size, c.mod, now)
				}
			}()
		}
		for i := range todo {
			next <- i
		}
		close(next)
		wg.Wait()
		for i, c := range todo {
			ix.files[c.rel] = results[i]
		}
	}
	if !changed && ix.model != nil && ix.model.Ignored == ignored && ix.model.Overflow == overflow {
		return ix.model, nil
	}
	ix.gen++
	ix.model = ix.assemble(ignored, overflow)
	return ix.model, nil
}

// readEntry reads one file.
func readEntry(rel, path string, size int64, mod time.Time, now time.Time) *entry {
	e := &entry{size: size, mod: mod}
	if size > MaxFileBytes {
		e.problem = fmt.Sprintf("%s: larger than %d MiB, skipped", rel, MaxFileBytes>>20)
		return e
	}
	data, err := readLimited(path)
	if err != nil {
		e.problem = fmt.Sprintf("%s: %v", rel, err)
		return e
	}
	switch sniffFast(data) {
	case KindReconcile:
		e.kind = KindReconcile
		rep, err := readLite(rel, data)
		if err != nil {
			e.kind, e.problem = "", err.Error()
			return e
		}
		at := mod.UTC()
		if t, ok := timeFromName(filepath.Base(rel)); ok {
			at = t
		}
		obs := observe(rep, at, rel)
		for _, o := range obs {
			if o.Time.After(now.Add(futureSlack)) {
				e.kind, e.obs = "", nil
				e.problem = fmt.Sprintf("%s: dated %s, which is in the future", rel, o.Time.Format(time.RFC3339))
				return e
			}
			o.ref = &fileRef{path: path, size: size, mod: mod, devID: o.DeviceID, dev: o.Host}
			o.agents = nil // the agents are read again when a page needs them
		}
		e.obs, e.cloud = obs, rep.Cloud
		if len(rep.Problems) > 0 {
			e.note = fmt.Sprintf("%s: %d problem%s listed in the report", rel, len(rep.Problems), plural(len(rep.Problems)))
		}
	case KindGatewayLog:
		e.kind = KindGatewayLog
		e.gw = readGateway(data, now)
	default:
		e.problem = rel + ": neither a reconcile report nor a gateway log, skipped"
	}
	return e
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// A gzip file is read as the file it holds, whatever its name: the
	// limit is on what it decompresses to.
	rd, err := telemetry.Decompress(f, MaxFileBytes)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(rd, MaxFileBytes+1))
	if errors.Is(err, telemetry.ErrTooLarge) {
		return nil, fmt.Errorf("decompresses to more than %d MiB", MaxFileBytes>>20)
	}
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileBytes {
		return nil, errors.New("grew past the size limit while reading")
	}
	return data, nil
}

// gwFile is what a gateway log adds up to.
type gwFile struct {
	days    map[string]*GatewayDay
	hosts   map[string]*hostGW
	records int
	skipped int
}

type hostGW struct{ requests, rejected int }

// GatewayDay is the gateway traffic of one day (UTC).
type GatewayDay struct {
	Day       string `json:"day"`
	Requests  int    `json:"requests"`
	Forwarded int    `json:"forwarded"`
	Rejected  int    `json:"rejected"`
	Errors    int    `json:"errors"`
}

func readGateway(data []byte, now time.Time) *gwFile {
	g := &gwFile{days: map[string]*GatewayDay{}, hosts: map[string]*hostGW{}}
	_ = telemetry.EachLine(bytes.NewReader(data), func(_ int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a request
		}
		var rec gateway.LogRecord
		if json.Unmarshal(line, &rec) != nil || rec.V != gateway.LogVersion || rec.Time.IsZero() || rec.Decision == "" {
			g.skipped++
			return nil //nolint:nilerr // a torn or foreign line is counted and skipped; one bad line does not lose the log
		}
		if rec.Time.After(now.Add(futureSlack)) {
			g.skipped++
			return nil
		}
		g.records++
		day := rec.Time.UTC().Format("2006-01-02")
		d := g.days[day]
		if d == nil {
			d = &GatewayDay{Day: day}
			g.days[day] = d
		}
		d.Requests++
		refused := false
		switch rec.Decision {
		case gateway.DecisionForwarded, gateway.DecisionAllowed:
			d.Forwarded++
		case gateway.DecisionRejected, gateway.DecisionDenied:
			d.Rejected++
			refused = true
		default:
			d.Errors++
		}
		if h := strings.ToLower(strings.TrimSpace(rec.Host)); h != "" {
			x := g.hosts[h]
			if x == nil {
				x = &hostGW{}
				g.hosts[h] = x
			}
			x.requests++
			if refused {
				x.rejected++
			}
		}
		return nil
	})
	return g
}

// Agents returns the agents the host reported in an observation, worst
// first. For an observation read from a directory they are read from its file
// (and kept for a while), so the model itself stays small.
func (ix *Index) Agents(o *Obs) ([]Agent, error) {
	if o.ref == nil {
		return o.agents, nil
	}
	r := o.ref
	ix.cacheMu.Lock()
	if c := ix.cache[r.path]; c != nil && c.size == r.size && c.mod.Equal(r.mod) {
		c.touched = uint64(time.Now().UnixNano())
		as := c.byHost[HostKey(r.dev, r.devID)]
		ix.cacheMu.Unlock()
		return as, nil
	}
	ix.cacheMu.Unlock()

	data, err := readLimited(r.path)
	if err != nil {
		return nil, err
	}
	rep, err := readLite(o.File, data)
	if err != nil {
		return nil, err
	}
	c := &cachedFile{size: r.size, mod: r.mod, byHost: map[string][]Agent{}, touched: uint64(time.Now().UnixNano())}
	for _, d := range devicesOf(rep) {
		sortAgents(d.agents)
		c.byHost[HostKey(d.name, d.id)] = d.agents
		c.n += len(d.agents) + 1
	}
	ix.cacheMu.Lock()
	defer ix.cacheMu.Unlock()
	if old := ix.cache[r.path]; old != nil {
		ix.cacheSize -= old.n
	}
	ix.cache[r.path] = c
	ix.cacheSize += c.n
	if ix.cacheSize > agentCacheMax {
		ix.evict()
	}
	return c.byHost[HostKey(r.dev, r.devID)], nil
}

// evict drops the files whose agents were used longest ago, until the cache
// is at half its limit. The caller holds cacheMu.
func (ix *Index) evict() {
	type kv struct {
		path string
		at   uint64
	}
	all := make([]kv, 0, len(ix.cache))
	for p, c := range ix.cache {
		all = append(all, kv{p, c.touched})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
	for _, x := range all {
		if ix.cacheSize <= agentCacheMax/2 {
			break
		}
		ix.cacheSize -= ix.cache[x.path].n
		delete(ix.cache, x.path)
	}
}
