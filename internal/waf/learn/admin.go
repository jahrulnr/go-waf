package learn

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

type state struct {
	Version  int        `json:"version"`
	Salt     uint64     `json:"salt"`
	Started  int64      `json:"started"`
	Requests uint64     `json:"requests"`
	Blocked  uint64     `json:"blocked"`
	Wide     []string   `json:"wide"`
	Findings []*finding `json:"findings"`
	Profiles []keyed    `json:"profiles"`
	History  []Change   `json:"history"`
}

type keyed struct {
	Key     Key      `json:"key"`
	Profile *profile `json:"profile"`
}

// Open starts a store and loads what was learned before. A file that cannot be
// read is kept aside, never overwritten.
func Open(conf Config) (*Store, error) {
	conf.defaults()
	s := &Store{
		conf: conf, queue: make(chan Event, queueLength), stop: make(chan struct{}), done: make(chan struct{}),
		profiles: map[Key]*profile{}, findings: map[Key]*finding{}, names: map[string]map[string]bool{},
		wide: map[string]bool{}, clients: map[uint32]*client{}, started: conf.Now().Unix(),
	}
	var b [8]byte
	rand.Read(b[:])
	s.salt = binary.LittleEndian.Uint64(b[:])
	err := s.load()
	s.refresh(true)
	go s.run()
	return s, err
}

func (s *Store) load() error {
	if s.conf.File == "" {
		return nil
	}
	b, err := os.ReadFile(s.conf.File)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var st state
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if err != nil || st.Version != 1 {
		aside := s.conf.File + ".unreadable-" + time.Now().Format("20060102-150405")
		os.Rename(s.conf.File, aside)
		return fmt.Errorf("cannot read %s, kept as %s: %v", s.conf.File, aside, err)
	}
	s.salt, s.started, s.requests, s.blocked, s.history = st.Salt, st.Started, st.Requests, st.Blocked, st.History
	for _, n := range st.Wide {
		s.wide[n] = true
	}
	for _, f := range st.Findings {
		if f.Groups != nil {
			s.findings[f.Key] = f
		}
	}
	for _, p := range st.Profiles {
		if p.Profile != nil {
			s.profiles[p.Key] = p.Profile
		}
	}
	return nil
}

// Save writes the state next to the old file and then swaps them, so a crash
// never leaves half a file.
func (s *Store) Save() error {
	s.mu.Lock()
	if s.conf.File == "" || !s.dirty {
		s.mu.Unlock()
		return nil
	}
	st := state{Version: 1, Salt: s.salt, Started: s.started, Requests: s.requests, Blocked: s.blocked, History: s.history}
	for n := range s.wide {
		st.Wide = append(st.Wide, n)
	}
	for _, f := range s.findings {
		st.Findings = append(st.Findings, f)
	}
	for k, p := range s.profiles {
		st.Profiles = append(st.Profiles, keyed{k, p})
	}
	b, err := json.Marshal(st)
	s.dirty = false
	s.mu.Unlock()
	if err == nil {
		err = writeFile(s.conf.File, b)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		s.conf.Log("WAF cannot save what it learned", s.conf.File, err.Error())
	}
	return err
}

func writeFile(name string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".waf-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// Source turns an address into the number under which its network is counted.
// Neighbouring addresses count as one, because one person easily has many.
func (s *Store) Source(ip netip.Addr) uint32 {
	ip = ip.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	p, _ := ip.Prefix(bits)
	b := p.Addr().As16()
	h := s.salt
	for _, x := range b {
		h = (h ^ uint64(x)) * 0x100000001b3
	}
	return uint32(h ^ h>>32)
}

// Finding is the admin's view of a field that was stopped or suspected.
type Finding struct {
	ID       string        `json:"id"`
	Path     string        `json:"path"`
	Zone     string        `json:"zone"`
	Name     string        `json:"name"`
	State    string        `json:"state"` // pending, watched (never stopped so far), auto, approved or rejected
	Blocked  int           `json:"blocked"`
	Hits     int           `json:"hits"`
	Sources  int           `json:"sources"`
	Suspects int           `json:"suspects"`
	Hard     bool          `json:"hard"`
	Example  string        `json:"example"`
	First    int64         `json:"first"`
	Last     int64         `json:"last"`
	Groups   []GroupReport `json:"groups"`
	Missing  string        `json:"missing,omitempty"` // why it is not excused yet
}

// GroupReport is one attack family of a finding.
type GroupReport struct {
	Group   detect.Group `json:"group"`
	Rules   []string     `json:"rules"`
	Hits    int          `json:"hits"`
	Excused bool         `json:"excused"`
}

func (s *Store) report(f *finding) Finding {
	r := Finding{ID: f.Key.ID(), Path: f.Key.Path, Zone: f.Key.Zone.String(), Name: f.Key.Name, Blocked: f.Blocked, Hits: f.Hits,
		Sources: len(f.Sources), Suspects: len(f.Suspects), Example: f.Mask, First: f.First, Last: f.Seen, Groups: []GroupReport{}}
	for name, g := range f.Groups {
		r.Groups = append(r.Groups, GroupReport{name, g.Rules, g.Hits, f.Excused != "" && f.covers(name)})
		r.Hard = r.Hard || g.Hard
	}
	sort.Slice(r.Groups, func(i, j int) bool { return r.Groups[i].Group < r.Groups[j].Group })
	nets, hits, age := s.need(f)
	switch {
	case f.Excused == "admin":
		r.State = "approved"
	case f.Excused != "":
		r.State = "auto"
	case f.Refused:
		r.State = "rejected"
	default:
		if r.State = "pending"; f.Blocked == 0 {
			r.State = "watched"
		}
		switch {
		case s.conf.Mode != Auto:
			r.Missing = "Learning only suggests here, so this waits for you."
		case len(f.Sources) == 0:
			r.Missing = "Only clients without a normal history sent this."
		case !f.learnable():
			r.Missing = "This kind is never excused by itself."
		case len(f.Suspects) >= len(f.Sources) && f.Clean >= hits:
			r.Missing = "Too many clients without a normal history sent this."
		default:
			r.Missing = fmt.Sprintf("So far %d of %d networks, %d of %d hits and %.0f of %.0f hours.", min(len(f.Sources), nets), nets,
				min(f.Clean, hits), hits, min(time.Duration(f.Last-f.First)*time.Second, age).Hours(), age.Hours())
		}
	}
	return r
}

// Findings lists the fields with suspicious input, the ones that need the
// admin first.
func (s *Store) Findings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.findings))
	for _, f := range s.findings {
		out = append(out, s.report(f))
	}
	rank := map[string]int{"pending": 0, "auto": 1, "approved": 2, "rejected": 3, "watched": 4}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if rank[a.State] != rank[b.State] {
			return rank[a.State] < rank[b.State]
		}
		if a.Sources != b.Sources {
			return a.Sources > b.Sources
		}
		if a.Last != b.Last {
			return a.Last > b.Last
		}
		return a.ID < b.ID
	})
	return out
}

// ErrUnknown is returned for an ID that is not in the list.
var ErrUnknown = errors.New("no finding with this id")

// Decide applies the admin's word to a finding: "approve", "reject" or
// "reset", which forgets the finding and lets learning start over.
func (s *Store) Decide(id, action string) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var f *finding
	for k, x := range s.findings {
		if k.ID() == id {
			f = x
		}
	}
	if f == nil {
		return Finding{}, ErrUnknown
	}
	switch action {
	case "approve":
		f.Excused, f.Refused = "admin", false
	case "reject":
		f.Excused, f.Refused = "", true
	case "reset":
		delete(s.findings, f.Key)
	default:
		return Finding{}, fmt.Errorf("unknown action %q", action)
	}
	s.note("admin", action, f)
	s.dirty = true
	s.refresh(true)
	return s.report(f), nil
}

// Stats is the summary for the admin.
type Stats struct {
	Mode     Mode     `json:"mode"`
	Started  int64    `json:"started"`
	Requests uint64   `json:"requests"`
	Blocked  uint64   `json:"blocked"`
	Dropped  uint64   `json:"dropped"`
	Profiles int      `json:"profiles"`
	Mature   int      `json:"mature"`
	Pending  int      `json:"pending"`
	Excused  int      `json:"excused"`
	File     string   `json:"file"`
	History  []Change `json:"history"`
}

// Stats returns the current numbers and the audit log, newest first.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Mode: s.conf.Mode, Started: s.started, Requests: s.requests, Blocked: s.blocked, Dropped: s.dropped.Load(),
		Profiles: len(s.profiles), Mature: len(s.view.Load().usual), File: s.conf.File, History: []Change{}}
	for _, f := range s.findings {
		switch s.report(f).State {
		case "pending":
			st.Pending++
		case "auto", "approved":
			st.Excused++
		}
	}
	for i := len(s.history) - 1; i >= 0; i-- {
		st.History = append(st.History, s.history[i])
	}
	return st
}
