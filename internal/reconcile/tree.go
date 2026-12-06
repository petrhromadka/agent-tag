package reconcile

import (
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// A node is one process: every event that describes it, merged. Processes
// are identified by device, process id and creation time (within
// Tolerance), or by the telemetry's own process id (entity id).
type node struct {
	device string
	pid    int
	start  time.Time
	seen   time.Time // earliest event time, a fallback when no start is recorded
	entity string

	ppid        int
	parentStart time.Time
	parentEnt   string

	img     image // what the process runs, from the best event
	selfImg image // what the launch log says it runs (self-reported)
	account telemetry.Account
	accSelf bool // account known only from the launch log

	observed bool // at least one event not from the launch log
	startObs bool // start taken from an observed event
	startIn  int  // input index the start came from

	listens  []telemetry.Listen  // the listening sockets a scan read
	detached *telemetry.Detached // the launch whose marker a scan found in the process's environment

	tagID, launchID          string                // self-reported
	scriptPath, scriptSHA256 string                // self-reported
	launch                   string                // self-reported launch mode
	gateway                  string                // self-reported gateway URL of the launch
	config                   *telemetry.ConfigGate // self-reported result of the pre-launch configuration gate
	receipt, chain, subAgent string                // self-reported delegation receipt chain of the launch
	chainDepth               int
	link                     linkFacts // self-reported check of the tag's identity link
	receipts                 []string
	attachIDs                []string
	deviceID                 string
	sources                  []string

	parent   *node
	children []*node

	// set by the assignment pass
	state int8
	group *group
	role  string
}

// image is what an event says a process runs. Events of one process can
// disagree when it replaced its image (exec), so the facts of one image are
// kept together and the most recent observation wins.
type image struct {
	path, name, original string
	sha256, sha1         string
	sig                  *telemetry.Signature
	cmdline              string
	rank                 rank
	set                  bool
}

// rank orders events of one process: observed before self-reported, then
// later observations before earlier ones (an exec replaces the image), then
// a fixed order on the content so that the result never depends on input
// order.
type rank struct {
	observed bool
	time     time.Time
	tie      string
}

func (a rank) less(b rank) bool {
	if a.observed != b.observed {
		return !a.observed
	}
	if !a.time.Equal(b.time) {
		return a.time.Before(b.time)
	}
	return a.tie < b.tie
}

func sameImage(a, b string) bool {
	return strings.EqualFold(telemetry.BaseName(a), telemetry.BaseName(b))
}

// merge folds the image facts of b into a: the better-ranked image wins,
// and facts the winner lacks are taken from the other when both describe the
// same image.
func (a *image) merge(b image) {
	if !b.set {
		return
	}
	if !a.set {
		*a = b
		return
	}
	hi, lo := *a, b
	if a.rank.less(b.rank) {
		hi, lo = b, *a
	}
	if hi.name == "" || lo.name == "" || sameImage(hi.name, lo.name) {
		fill(&hi.path, lo.path)
		fill(&hi.name, lo.name)
		fill(&hi.original, lo.original)
		fill(&hi.sha256, lo.sha256)
		fill(&hi.sha1, lo.sha1)
		fill(&hi.cmdline, lo.cmdline)
		if hi.sig == nil {
			hi.sig = lo.sig
		}
	}
	*a = hi
}

func fill(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

func imageOf(e *telemetry.ProcessEvent) image {
	im := image{
		path: e.Image, name: e.Name, original: e.OriginalName, sha256: e.SHA256, sha1: e.SHA1,
		sig: e.Signature, cmdline: e.CommandLine,
	}
	im.set = im.path != "" || im.name != "" || im.sha256 != "" || im.sha1 != "" || im.sig != nil || im.cmdline != ""
	t := e.Time
	if t.IsZero() {
		t = e.Start
	}
	im.rank = rank{observed: !e.SelfReported, time: t, tie: e.Source + "\x00" + e.Image + "\x00" + e.CommandLine + "\x00" + e.SHA256}
	return im
}

// devIndex holds the processes of one device.
type devIndex struct {
	name   string
	byPID  map[int][]*node
	entity map[string]*node
}

type tree struct {
	tolerance time.Duration
	devices   map[string]*devIndex
	nodes     int
	intern    map[string]string
}

func newTree(tol time.Duration) *tree {
	return &tree{tolerance: tol, devices: map[string]*devIndex{}, intern: map[string]string{}}
}

// str interns strings that repeat across many events.
func (t *tree) str(s string) string {
	if s == "" {
		return ""
	}
	if v, ok := t.intern[s]; ok {
		return v
	}
	t.intern[s] = s
	return s
}

func deviceKey(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func (t *tree) device(key string) *devIndex {
	d := t.devices[key]
	if d == nil {
		d = &devIndex{name: key, byPID: map[int][]*node{}, entity: map[string]*node{}}
		t.devices[key] = d
	}
	return d
}

func (t *tree) near(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return false
	}
	d := a.Sub(b)
	if d < 0 {
		d = -d
	}
	return d <= t.tolerance
}

// find returns the process an event describes, if it is already known.
func (d *devIndex) find(t *tree, pid int, start time.Time, entity string) *node {
	if entity != "" {
		if n := d.entity[entity]; n != nil {
			return n
		}
	}
	if pid <= 0 {
		return nil
	}
	for _, n := range d.byPID[pid] {
		if t.near(n.start, start) {
			return n
		}
		// A process known only by its entity id (a parent described inline
		// without a start time) matches by entity id alone.
		if n.start.IsZero() && start.IsZero() && entity == "" && n.entity == "" {
			return n
		}
	}
	return nil
}

// add merges one event into the tree. in is the index of the input it came
// from, which decides between start times that differ within the tolerance.
func (t *tree) add(e *telemetry.ProcessEvent, in int) {
	d := t.device(deviceKey(e.Device))
	n := d.find(t, e.PID, e.Start, e.EntityID)
	if n == nil {
		n = &node{device: d.name, pid: e.PID}
		t.nodes++
		if e.PID > 0 {
			d.byPID[e.PID] = append(d.byPID[e.PID], n)
		}
	}
	t.fold(d, n, e, in)
}

func (t *tree) fold(d *devIndex, n *node, e *telemetry.ProcessEvent, in int) {
	observed := !e.SelfReported
	if n.pid == 0 && e.PID > 0 {
		n.pid = e.PID
		d.byPID[e.PID] = append(d.byPID[e.PID], n)
	}
	if !e.Start.IsZero() {
		better := n.start.IsZero() || (observed && !n.startObs) || (observed == n.startObs && in < n.startIn)
		if better {
			n.start, n.startObs, n.startIn = e.Start, observed, in
		}
	}
	if !e.Time.IsZero() && (n.seen.IsZero() || e.Time.Before(n.seen)) {
		n.seen = e.Time
	}
	if e.EntityID != "" {
		if n.entity == "" {
			n.entity = t.str(e.EntityID)
		}
		if d.entity[e.EntityID] == nil {
			d.entity[e.EntityID] = n
		}
	}
	if e.PPID > 0 && (n.ppid == 0 || observed) {
		if n.ppid == 0 || !e.ParentStart.IsZero() || n.ppid != e.PPID {
			n.ppid = e.PPID
			if !e.ParentStart.IsZero() {
				n.parentStart = e.ParentStart
			}
		}
	}
	if n.parentStart.IsZero() && !e.ParentStart.IsZero() && e.PPID == n.ppid {
		n.parentStart = e.ParentStart
	}
	if e.ParentEntityID != "" && n.parentEnt == "" {
		n.parentEnt = t.str(e.ParentEntityID)
	}
	im := imageOf(e)
	im.path, im.name, im.original = t.str(im.path), t.str(im.name), t.str(im.original)
	if observed {
		n.observed = true
		n.img.merge(im)
	} else {
		n.selfImg.merge(im)
	}
	if e.Account != nil {
		switch {
		case observed && n.accSelf:
			n.account, n.accSelf = telemetry.Account{}, false
			mergeAccount(&n.account, e.Account)
		case observed || n.account == (telemetry.Account{}) || n.accSelf:
			mergeAccount(&n.account, e.Account)
			if !observed && !n.observed {
				n.accSelf = true
			}
		}
	}
	if observed {
		if len(n.listens) == 0 {
			n.listens = e.Listens
		}
		if n.detached == nil {
			n.detached = e.Detached
		}
	}
	if e.SelfReported {
		fill(&n.tagID, e.TagID)
		fill(&n.launchID, e.LaunchID)
		fill(&n.scriptPath, e.ScriptPath)
		fill(&n.scriptSHA256, e.ScriptSHA256)
		fill(&n.launch, e.Launch)
		fill(&n.gateway, e.Gateway)
		if n.config == nil {
			n.config = e.Config
		}
		fill(&n.receipt, e.Receipt)
		fill(&n.chain, e.Chain)
		fill(&n.subAgent, e.SubAgent)
		n.link.merge(linkFacts{state: e.Link, id: e.LinkID, profile: e.LinkProfile, problem: e.LinkProblem})
		if n.chainDepth == 0 {
			n.chainDepth = e.ChainDepth
		}
		if len(n.receipts) == 0 {
			n.receipts = e.Receipts
		}
		n.addAttachID(t.str(e.AttachID))
	}
	fill(&n.deviceID, e.DeviceID)
	n.addSource(t.str(e.Source))
}

func mergeAccount(dst *telemetry.Account, a *telemetry.Account) {
	fill(&dst.ID, a.ID)
	fill(&dst.Name, a.Name)
	fill(&dst.UPN, a.UPN)
}

func (n *node) addAttachID(id string) {
	if id == "" {
		return
	}
	for _, have := range n.attachIDs {
		if have == id {
			return
		}
	}
	n.attachIDs = append(n.attachIDs, id)
}

func (n *node) addSource(s string) {
	for _, have := range n.sources {
		if have == s {
			return
		}
	}
	n.sources = append(n.sources, s)
	sort.Strings(n.sources)
}

// absorb merges node b, of another device index, into a.
func (t *tree) absorb(a, b *node) {
	if a.start.IsZero() || (b.startObs && !a.startObs) || (b.startObs == a.startObs && !b.start.IsZero() && b.startIn < a.startIn) {
		a.start, a.startObs, a.startIn = b.start, b.startObs, b.startIn
	}
	if !b.seen.IsZero() && (a.seen.IsZero() || b.seen.Before(a.seen)) {
		a.seen = b.seen
	}
	fill(&a.entity, b.entity)
	if a.ppid == 0 {
		a.ppid, a.parentStart = b.ppid, b.parentStart
	}
	if a.parentStart.IsZero() && a.ppid == b.ppid {
		a.parentStart = b.parentStart
	}
	fill(&a.parentEnt, b.parentEnt)
	a.img.merge(b.img)
	a.selfImg.merge(b.selfImg)
	switch {
	case b.account == (telemetry.Account{}):
	case a.account == (telemetry.Account{}) || (a.accSelf && !b.accSelf):
		a.account, a.accSelf = b.account, b.accSelf
	case a.accSelf == b.accSelf:
		mergeAccount(&a.account, &b.account)
	}
	a.observed = a.observed || b.observed
	if len(a.listens) == 0 {
		a.listens = b.listens
	}
	if a.detached == nil {
		a.detached = b.detached
	}
	fill(&a.tagID, b.tagID)
	fill(&a.launchID, b.launchID)
	fill(&a.scriptPath, b.scriptPath)
	fill(&a.scriptSHA256, b.scriptSHA256)
	fill(&a.launch, b.launch)
	fill(&a.gateway, b.gateway)
	if a.config == nil {
		a.config = b.config
	}
	fill(&a.receipt, b.receipt)
	fill(&a.chain, b.chain)
	fill(&a.subAgent, b.subAgent)
	a.link.merge(b.link)
	if a.chainDepth == 0 {
		a.chainDepth = b.chainDepth
	}
	if len(a.receipts) == 0 {
		a.receipts = b.receipts
	}
	for _, id := range b.attachIDs {
		a.addAttachID(id)
	}
	fill(&a.deviceID, b.deviceID)
	for _, s := range b.sources {
		a.addSource(s)
	}
}

// unifyDevices merges a device recorded by its short name (as the launch log
// and some EDRs record it) into the one device recorded by a fully
// qualified name that starts with it. A short name that two qualified names
// share stays separate.
func (t *tree) unifyDevices() {
	var keys []string
	for k := range t.devices {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, short := range keys {
		if strings.Contains(short, ".") {
			continue
		}
		var target string
		count := 0
		for _, k := range keys {
			if strings.HasPrefix(k, short+".") {
				target = k
				count++
			}
		}
		if count != 1 {
			continue
		}
		from, to := t.devices[short], t.devices[target]
		for _, n := range from.all() {
			if m := to.find(t, n.pid, n.start, n.entity); m != nil {
				t.absorb(m, n)
				t.nodes--
				continue
			}
			n.device = to.name
			if n.pid > 0 {
				to.byPID[n.pid] = append(to.byPID[n.pid], n)
			}
			if n.entity != "" && to.entity[n.entity] == nil {
				to.entity[n.entity] = n
			}
		}
		delete(t.devices, short)
	}
}

// all returns the nodes of a device in a fixed order.
func (d *devIndex) all() []*node {
	seen := map[*node]bool{}
	var out []*node
	for _, list := range d.byPID {
		for _, n := range list {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, n := range d.entity {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sortNodes(out)
	return out
}

func sortNodes(ns []*node) {
	sort.Slice(ns, func(i, j int) bool {
		a, b := ns[i], ns[j]
		if a.device != b.device {
			return a.device < b.device
		}
		if !a.start.Equal(b.start) {
			return a.start.Before(b.start)
		}
		if a.pid != b.pid {
			return a.pid < b.pid
		}
		return a.entity < b.entity
	})
}

// link finds every process's parent: by the parent's entity id when the
// telemetry records one, otherwise the process with the parent process id
// that started at the recorded parent start time or, without one, the
// latest such process that started before the child.
func (t *tree) link() []*node {
	var all []*node
	keys := make([]string, 0, len(t.devices))
	for k := range t.devices {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		d := t.devices[k]
		nodes := d.all()
		for _, list := range d.byPID {
			sort.Slice(list, func(i, j int) bool { return list[i].start.Before(list[j].start) })
		}
		for _, n := range nodes {
			n.parent = t.parentOf(d, n)
			if n.parent != nil {
				n.parent.children = append(n.parent.children, n)
			}
		}
		all = append(all, nodes...)
	}
	return all
}

func (t *tree) parentOf(d *devIndex, n *node) *node {
	if n.parentEnt != "" {
		if p := d.entity[n.parentEnt]; p != nil && p != n {
			return p
		}
	}
	if n.ppid <= 0 {
		return nil
	}
	var best *node
	for _, p := range d.byPID[n.ppid] {
		if p == n {
			continue
		}
		if !n.parentStart.IsZero() && !p.start.IsZero() {
			if t.near(p.start, n.parentStart) {
				return p
			}
			continue
		}
		if p.start.IsZero() || n.start.IsZero() || !p.start.After(n.start.Add(t.tolerance)) {
			best = p // the list is sorted by start: the last match is the latest
		}
	}
	return best
}
