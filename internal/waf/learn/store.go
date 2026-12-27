package learn

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

// Mode says what may happen with what was learned.
type Mode string

const (
	Off     Mode = "off"
	Suggest Mode = "suggest" // the admin approves every exception
	Auto    Mode = "auto"    // soft exceptions start by themselves
)

// Config bounds the learning.
type Config struct {
	Mode       Mode
	File       string // empty: keep in memory only
	MinSources int    // different networks that must agree
	MinHits    int
	MinAge     time.Duration // time between the first and the last of them
	Max        int           // fields and findings that are remembered
	Now        func() time.Time
	Log        func(event string, detail ...any)
}

func (c *Config) defaults() {
	if c.MinSources < 1 {
		c.MinSources = 3
	}
	if c.MinHits < 1 {
		c.MinHits = 5
	}
	if c.Max < 100 {
		c.Max = 5000
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
}

const (
	maxPeers    = 32   // sources remembered per finding
	maxClients  = 8192 // client histories kept in memory
	wideAt      = 8    // a name on this many addresses is learned for all of them
	badMemory   = 7 * 24 * time.Hour
	matureHits  = 100 // requests before the usual shape of a field counts
	matureNets  = 5
	maxHistory  = 200
	queueLength = 4096
	notable     = 3 // a point or two is noise
)

// Seen is one field of an observed request.
type Seen struct {
	Key   Key
	Kind  detect.Kind
	Hits  []detect.Hit
	Score int
	Mask  string // the value with letters and digits blanked out
}

// Event is one observed request. Source is a hash of the client's network.
type Event struct {
	At      time.Time // set by Observe when empty
	Source  uint32
	Trusted bool
	Blocked bool
	Bad     bool // an unmistakable attack
	Probe   bool // asked for a secret file or a webshell, or is a scanner
	Fields  []Seen
}

type group struct {
	Hits  int      `json:"hits"`
	Clean int      `json:"clean"` // hits from clients with a clean history
	Rules []string `json:"rules"`
	Hard  bool     `json:"hard,omitempty"` // an unmistakable attack was among them
}

// finding is a field that had suspicious input.
type finding struct {
	Key      Key                     `json:"key"`
	Groups   map[detect.Group]*group `json:"groups"`
	Hits     int                     `json:"hits"`
	Clean    int                     `json:"clean"`
	Blocked  int                     `json:"blocked"`
	Trusted  int                     `json:"trusted,omitempty"`
	Sources  []uint32                `json:"sources"`            // clients with a clean history
	Suspects []uint32                `json:"suspects,omitempty"` // all others
	Top      int                     `json:"top,omitempty"`      // highest score from a clean client
	First    int64                   `json:"first,omitempty"`    // first and last hit from a clean client
	Last     int64                   `json:"last,omitempty"`
	Seen     int64                   `json:"seen"` // last hit from anyone
	Mask     string                  `json:"mask,omitempty"`
	Excused  string                  `json:"excused,omitempty"` // "", "auto" or "admin"
	Refused  bool                    `json:"refused,omitempty"` // the admin said no: never excuse by itself
}

// covers tells whether an excused finding covers a family. A field in which
// three families are normal holds code or markup, so the other soft ones are
// normal too.
func (f *finding) covers(name detect.Group) bool {
	g := f.Groups[name]
	if f.Excused == "admin" {
		return g != nil || (len(f.Groups) >= 3 && Learnable(name))
	}
	if !Learnable(name) {
		return false
	}
	clean := 0
	for _, x := range f.Groups {
		if x.Clean > 0 {
			clean++
		}
	}
	return clean >= 3 || (g != nil && g.Clean > 0)
}

type profile struct {
	Kinds [6]uint32 `json:"kinds"`
	N     uint32    `json:"n"`
	Nets  []uint32  `json:"nets"`
	Last  int64     `json:"last"`
}

type client struct {
	clean    int // requests without any hit
	odd      int // requests with one
	bad      int // unmistakable attacks, forgotten after badMemory
	badAt    time.Time
	findings map[Key]bool
	last     time.Time
}

// Change is one line of the audit log.
type Change struct {
	Time   int64  `json:"time"`
	Who    string `json:"who"`
	What   string `json:"what"`
	Field  string `json:"field"`
	Groups string `json:"groups"`
}

type excuse struct {
	who    string
	top    int
	groups map[detect.Group]bool
}

// view is what the request path reads. It is never changed, only replaced.
type view struct {
	excused map[Key]*excuse
	usual   map[Key]detect.Kind
	wide    map[string]bool // "pattern name"
}

// Store learns from events and answers questions about fields.
type Store struct {
	conf Config
	view atomic.Pointer[view]

	queue   chan Event
	dropped atomic.Uint64
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once

	mu       sync.Mutex
	salt     uint64
	started  int64
	requests uint64
	blocked  uint64
	profiles map[Key]*profile
	findings map[Key]*finding
	names    map[string]map[string]bool // "pattern name" -> addresses, until it is wide
	wide     map[string]bool
	clients  map[uint32]*client
	history  []Change
	dirty    bool
	changed  bool // the view is out of date
}

// Observe hands an event to the learner. It never blocks: under pressure the
// event is dropped.
func (s *Store) Observe(e Event) {
	if e.At.IsZero() {
		e.At = s.conf.Now()
	}
	select {
	case s.queue <- e:
	default:
		s.dropped.Add(1)
	}
}

// Resolve returns the key under which a field is learned.
func (s *Store) Resolve(k Key) Key { return resolve(s.view.Load().wide, k) }

// Excused returns who excused a group of hits for a field: "", "auto" or
// "admin". An automatic exception reaches only as far as normal traffic went:
// not to hard hits, and not to a higher score than clean visitors ever had.
func (s *Store) Excused(k Key, g detect.Group, score int) string {
	if x := s.view.Load().excused[k]; x != nil && x.groups[g] && (x.who == "admin" || score <= x.top) {
		return x.who
	}
	return ""
}

// Usual returns the widest kind a field normally has. ok is false while too
// little is known about the field.
func (s *Store) Usual(k Key) (kind detect.Kind, ok bool) {
	kind, ok = s.view.Load().usual[k]
	return
}

func (s *Store) run() {
	defer close(s.done)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	lastSave := time.Now()
	for {
		select {
		case e := <-s.queue:
			s.mu.Lock()
			s.learn(e)
			s.refresh(false)
			s.mu.Unlock()
		case <-tick.C:
			s.mu.Lock()
			s.refresh(true)
			s.mu.Unlock()
			if time.Since(lastSave) > time.Minute {
				s.Save()
				lastSave = time.Now()
			}
		case <-s.stop:
			for {
				select {
				case e := <-s.queue:
					s.mu.Lock()
					s.learn(e)
					s.mu.Unlock()
					continue
				default:
				}
				break
			}
			s.Save()
			return
		}
	}
}

// Flush waits until everything observed so far is learned. For tests, the
// benchmark and the admin.
func (s *Store) Flush() {
	for len(s.queue) > 0 {
		time.Sleep(time.Millisecond)
	}
	s.mu.Lock()
	s.refresh(true)
	s.mu.Unlock()
}

// Close learns what is still waiting and saves.
func (s *Store) Close() {
	s.once.Do(func() { close(s.stop) })
	<-s.done
}

func has(l []uint32, p uint32) bool {
	for _, x := range l {
		if x == p {
			return true
		}
	}
	return false
}

func dropPeer(l []uint32, p uint32) []uint32 {
	for i, x := range l {
		if x == p {
			return append(l[:i:i], l[i+1:]...)
		}
	}
	return l
}

func addPeer(l []uint32, p uint32) []uint32 {
	if has(l, p) || len(l) >= maxPeers {
		return l
	}
	return append(l, p)
}

func (s *Store) client(id uint32, now time.Time) *client {
	c := s.clients[id]
	if c == nil {
		if len(s.clients) >= maxClients {
			s.forgetClients()
		}
		c = &client{}
		s.clients[id] = c
	}
	c.last = now
	return c
}

func (s *Store) forgetClients() {
	ids := make([]uint32, 0, len(s.clients))
	for id := range s.clients {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return s.clients[ids[i]].last.Before(s.clients[ids[j]].last) })
	for _, id := range ids[:len(ids)/4] {
		delete(s.clients, id)
	}
}

func (s *Store) learn(e Event) {
	now := e.At
	s.requests++
	if e.Blocked {
		s.blocked++
	}
	s.dirty = true
	c := s.client(e.Source, now)
	if now.Sub(c.badAt) > badMemory {
		c.bad = 0
	}
	if e.Bad {
		c.bad++
		c.badAt = now
	}
	if e.Probe {
		c.bad += 3
	}
	hits := false
	for i := range e.Fields {
		hits = hits || e.Fields[i].Score >= notable
	}
	// Someone who attacks teaches nothing. One hit can be an unlucky text.
	tainted := c.bad >= 3 && c.bad*20 > c.clean
	if hits || e.Blocked {
		c.odd++
	} else {
		c.clean++
	}
	for i := range e.Fields {
		f := &e.Fields[i]
		k := s.widen(f.Key)
		if f.Score < notable {
			if !tainted && !e.Blocked {
				s.profile(k, f.Kind, e.Source, now)
			}
			continue
		}
		s.found(k, f, &e, c, tainted, now)
	}
}

// parent is the address one level up, as the pattern for all its children.
func parent(path string) string {
	i := strings.LastIndexByte(strings.TrimSuffix(path, "/"), '/')
	if i <= 0 {
		return "*"
	}
	return path[:i] + "/*"
}

// resolve finds the pattern under which a parameter is learned: its own
// address, all addresses next to it, or the whole site.
func resolve(wide map[string]bool, k Key) Key {
	if k.Path == "*" || len(wide) == 0 {
		return k
	}
	if wide["* "+k.Name] {
		k.Path = "*"
	} else if p := parent(k.Path); wide[p+" "+k.Name] {
		k.Path = p
	}
	return k
}

// widen merges what is learned about a parameter that shows up on many
// neighbouring addresses, like the content of every file in a folder, and then
// about one that shows up all over the site, like fbclid.
func (s *Store) widen(k Key) Key {
	r := resolve(s.wide, k)
	if r.Path == "*" {
		return r
	}
	up := "*"
	if r == k {
		up = parent(k.Path)
	}
	at := up + " " + k.Name
	seen := s.names[at]
	if seen[r.Path] {
		return r
	}
	if seen == nil {
		if len(s.names) >= s.conf.Max {
			clear(s.names)
		}
		seen = map[string]bool{}
		s.names[at] = seen
	}
	seen[r.Path] = true
	if len(seen) < wideAt || len(s.wide) >= s.conf.Max {
		return r
	}
	delete(s.names, at)
	s.wide[at] = true
	s.changed = true
	for old, p := range s.profiles {
		if old.Name != k.Name || !seen[old.Path] {
			continue
		}
		delete(s.profiles, old)
		to := Key{up, old.Zone, old.Name}
		t := s.profiles[to]
		if t == nil {
			t = &profile{}
			s.profiles[to] = t
		}
		t.N += p.N
		t.Last = max(t.Last, p.Last)
		for i := range p.Kinds {
			t.Kinds[i] += p.Kinds[i]
		}
		for _, n := range p.Nets {
			t.Nets = addPeer(t.Nets, n)
		}
	}
	// Findings keep their address: an exception must not grow by itself.
	r.Path = up
	return s.widen(r)
}

func (s *Store) profile(k Key, kind detect.Kind, src uint32, now time.Time) {
	if k.Zone != detect.ZoneQuery && k.Zone != detect.ZoneBody {
		return
	}
	p := s.profiles[k]
	if p == nil {
		if len(s.profiles) >= s.conf.Max {
			s.forgetProfiles()
		}
		p = &profile{}
		s.profiles[k] = p
	}
	if p.N >= 1<<20 { // recent traffic must be able to change the picture
		p.N /= 2
		for i := range p.Kinds {
			p.Kinds[i] /= 2
		}
	}
	p.N++
	p.Kinds[kind]++
	p.Last = now.Unix()
	if len(p.Nets) < matureNets {
		p.Nets = addPeer(p.Nets, src)
	}
	if p.N%matureHits == 0 {
		s.changed = true
	}
}

func (s *Store) forgetProfiles() {
	keys := make([]Key, 0, len(s.profiles))
	for k := range s.profiles {
		keys = append(keys, k)
	}
	// Rarely used and long unused fields go first.
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.profiles[keys[i]], s.profiles[keys[j]]
		if (a.N < matureHits) != (b.N < matureHits) {
			return a.N < matureHits
		}
		return a.Last < b.Last
	})
	for _, k := range keys[:len(keys)/10+1] {
		delete(s.profiles, k)
	}
	s.changed = true
}

func (s *Store) found(k Key, f *Seen, e *Event, c *client, tainted bool, now time.Time) {
	fi := s.findings[k]
	if fi == nil {
		// A finding made before the name became wide stays in charge.
		fi = s.findings[f.Key]
	}
	if fi == nil {
		if len(s.findings) >= s.conf.Max {
			s.forgetFindings()
		}
		fi = &finding{Key: k, Groups: map[detect.Group]*group{}}
		s.findings[k] = fi
	}
	fi.Hits++
	fi.Seen = now.Unix()
	if e.Blocked {
		fi.Blocked++
	}
	if c.findings == nil {
		c.findings = map[Key]bool{}
	}
	if len(c.findings) < 64 {
		c.findings[fi.Key] = true
	}
	hard := false
	for _, h := range f.Hits {
		hard = hard || h.Hard
	}
	// A visitor who is stopped by mistake uses the site normally most of the
	// time and trips over a few fields. A scanner sends little else and tries
	// many.
	clean := !tainted && !e.Bad && !hard && (e.Trusted || (c.clean >= 5 && c.clean >= 2*c.odd && len(c.findings) <= 3+c.clean/20))
	counted := map[detect.Group]bool{}
	for _, h := range f.Hits {
		g := fi.Groups[h.Group]
		if g == nil {
			g = &group{}
			fi.Groups[h.Group] = g
		}
		if !counted[h.Group] {
			counted[h.Group] = true
			g.Hits++
			if clean {
				if g.Clean == 0 && fi.Excused != "" {
					s.changed = true
				}
				g.Clean++
			}
		}
		if len(g.Rules) < 6 && !contains(g.Rules, h.Rule) {
			g.Rules = append(g.Rules, h.Rule)
		}
		g.Hard = g.Hard || h.Hard
	}
	if !clean {
		if !has(fi.Sources, e.Source) || tainted {
			fi.Suspects = addPeer(fi.Suspects, e.Source)
		}
		return
	}
	fi.Suspects = dropPeer(fi.Suspects, e.Source) // a new visitor who stayed
	fi.Sources = addPeer(fi.Sources, e.Source)
	fi.Clean++
	fi.Top = max(fi.Top, f.Score)
	if fi.First == 0 {
		fi.First = now.Unix()
	}
	fi.Last = now.Unix()
	if f.Mask != "" {
		fi.Mask = f.Mask
	}
	if e.Trusted {
		fi.Trusted++
	}
	if s.conf.Mode == Auto && fi.Excused == "" && s.mayExcuse(fi) {
		fi.Excused = "auto"
		s.changed = true
		s.note("auto", "excused", fi)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// need is the evidence that a finding must reach before it is excused by
// itself. The more the input looks like an attack, the more visitors must send
// it before it counts as normal.
func (s *Store) need(f *finding) (nets, hits int, age time.Duration) {
	n := 1
	if f.Top >= 10 {
		n = 2
	}
	return s.conf.MinSources * n, s.conf.MinHits * n, s.conf.MinAge * time.Duration(n)
}

func (f *finding) learnable() bool {
	for name, g := range f.Groups {
		if g.Clean > 0 && Learnable(name) {
			return true
		}
	}
	return false
}

func (s *Store) mayExcuse(f *finding) bool {
	if f.Refused || !f.learnable() {
		return false
	}
	if f.Trusted >= 3 {
		return true // the admin's own network, named in the configuration
	}
	nets, hits, age := s.need(f)
	return len(f.Sources) >= nets && f.Clean >= hits && time.Duration(f.Last-f.First)*time.Second >= age && len(f.Suspects) < len(f.Sources)
}

// Learnable tells which families can be normal input somewhere. Requests for
// secret files, webshells and scanners never are.
func Learnable(g detect.Group) bool {
	switch g {
	case detect.Probe, detect.Custom, detect.Injection, detect.XML, detect.Shape:
		return false
	}
	return true
}

func (s *Store) forgetFindings() {
	keys := make([]Key, 0, len(s.findings))
	for k, f := range s.findings {
		if f.Excused == "" && !f.Refused {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.findings[keys[i]], s.findings[keys[j]]
		if x, y := len(a.Sources) > 0, len(b.Sources) > 0; x != y {
			return y
		}
		return a.Seen < b.Seen
	})
	for _, k := range keys[:min(len(keys), len(keys)/10+1)] {
		delete(s.findings, k)
	}
}

func (s *Store) note(who, what string, f *finding) {
	names := make([]string, 0, len(f.Groups))
	for n := range f.Groups {
		names = append(names, string(n))
	}
	sort.Strings(names)
	groups := strings.Join(names, ",")
	s.history = append(s.history, Change{s.conf.Now().Unix(), who, what, f.Key.String(), groups})
	if len(s.history) > maxHistory {
		s.history = s.history[len(s.history)-maxHistory:]
	}
	s.conf.Log("WAF exception "+what, who, f.Key.String(), groups)
}

func (s *Store) refresh(force bool) {
	if !s.changed && !force {
		return
	}
	s.changed = false
	v := &view{excused: map[Key]*excuse{}, usual: map[Key]detect.Kind{}, wide: make(map[string]bool, len(s.wide))}
	for n := range s.wide {
		v.wide[n] = true
	}
	for k, f := range s.findings {
		if f.Excused == "" {
			continue
		}
		x := &excuse{who: f.Excused, top: f.Top, groups: map[detect.Group]bool{}}
		for _, name := range detect.Groups {
			x.groups[name] = f.covers(name)
		}
		v.excused[k] = x
	}
	for k, p := range s.profiles {
		if p.N < matureHits || len(p.Nets) < matureNets {
			continue
		}
		// The kind that covers 99.5% of the requests.
		left := p.N / 200
		kind := detect.KindMarkup
		for kind > 0 && p.Kinds[kind] <= left {
			left -= p.Kinds[kind]
			kind--
		}
		if kind < detect.KindText {
			v.usual[k] = kind
		}
	}
	s.view.Store(v)
}
