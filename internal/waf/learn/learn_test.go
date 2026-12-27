package learn

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

var field = Key{Path: "/search", Zone: detect.ZoneQuery, Name: "q"}

type world struct {
	*Store
	t   *testing.T
	now time.Time
}

func open(t *testing.T, conf Config) *world {
	t.Helper()
	w := &world{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	conf.Now = func() time.Time { return w.now }
	if conf.Mode == "" {
		conf.Mode = Auto
	}
	if conf.MinAge == 0 {
		conf.MinAge = 24 * time.Hour
	}
	s, err := Open(conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	w.Store = s
	return w
}

func (w *world) see(e Event) {
	e.At = w.now
	w.mu.Lock()
	w.learn(e)
	w.refresh(true)
	w.mu.Unlock()
}

func soft(points int) []detect.Hit {
	return []detect.Hit{{Rule: "sql-words", Group: detect.SQLi, Points: points}}
}

// visit is a normal day of one client that trips over the field once.
func (w *world) visit(source uint32, k Key, hits []detect.Hit) {
	for range 8 {
		w.see(Event{Source: source, Fields: []Seen{{Key: Key{"/", detect.ZoneQuery, "page"}, Kind: detect.KindNumber}}})
	}
	w.see(Event{Source: source, Blocked: true, Fields: []Seen{{Key: k, Kind: detect.KindText, Hits: hits, Score: detect.Score(hits), Mask: "xxx or xxx"}}})
}

func (w *world) excused(k Key, g detect.Group, score int) string {
	w.Flush()
	return w.Excused(w.Resolve(k), g, score)
}

func TestLearnsWhatManyNormalVisitorsSend(t *testing.T) {
	w := open(t, Config{})
	for i := range 5 { // the fifth hit comes 24 hours after the first
		if got := w.excused(field, detect.SQLi, 5); got != "" {
			t.Fatalf("excused by %q after %d visits", got, i)
		}
		w.visit(uint32(i%3), field, soft(5))
		w.now = w.now.Add(6 * time.Hour)
	}
	if got := w.excused(field, detect.SQLi, 5); got != "auto" {
		t.Fatalf("not excused: %+v", w.Findings())
	}
	if w.excused(field, detect.SQLi, 6) != "" {
		t.Error("the exception reaches further than normal traffic went")
	}
	if w.excused(field, detect.XSS, 5) != "" {
		t.Error("the exception covers another family")
	}
	if w.excused(Key{"/other", detect.ZoneQuery, "q"}, detect.SQLi, 5) != "" {
		t.Error("the exception covers another address")
	}
	h := w.Stats().History
	if len(h) != 1 || h[0].Who != "auto" {
		t.Errorf("audit log: %+v", h)
	}
}

func TestPoisoningDoesNotWork(t *testing.T) {
	hard := []detect.Hit{{Rule: "union-select", Group: detect.SQLi, Points: 5, Hard: true}}
	probe := []detect.Hit{{Rule: "sensitive-path", Group: detect.Probe, Points: 5}}
	cases := map[string]func(w *world, i int){
		"one network": func(w *world, i int) { w.visit(1, field, soft(5)) },
		"nothing but hits": func(w *world, i int) {
			w.see(Event{Source: uint32(i), Blocked: true, Fields: []Seen{{Key: field, Hits: soft(5), Score: 5}}})
		},
		"hard hits": func(w *world, i int) { w.visit(uint32(i%9), field, hard) },
		"probes":    func(w *world, i int) { w.visit(uint32(i%9), field, probe) },
		"known attackers": func(w *world, i int) {
			w.see(Event{Source: uint32(i % 9), Bad: true, Probe: true})
			w.visit(uint32(i%9), field, soft(5))
		},
	}
	for name, step := range cases {
		w := open(t, Config{})
		for i := range 60 {
			step(w, i)
			w.now = w.now.Add(time.Hour)
		}
		for _, g := range []detect.Group{detect.SQLi, detect.Probe} {
			if got := w.excused(field, g, 5); got != "" {
				t.Errorf("%s: %s was excused by %q", name, g, got)
			}
		}
	}
	// All in one hour, from many networks.
	w := open(t, Config{})
	for i := range 60 {
		w.visit(uint32(i), field, soft(5))
		w.now = w.now.Add(time.Minute)
	}
	if w.excused(field, detect.SQLi, 5) != "" {
		t.Error("a burst was excused")
	}
}

func TestSuggestWaitsForTheAdmin(t *testing.T) {
	w := open(t, Config{Mode: Suggest})
	for i := range 20 {
		w.visit(uint32(i%5), field, soft(5))
		w.now = w.now.Add(6 * time.Hour)
	}
	if w.excused(field, detect.SQLi, 5) != "" {
		t.Fatal("excused without the admin")
	}
	id := field.ID()
	for _, c := range [][3]string{{"approve", "approved", "admin"}, {"reject", "rejected", ""}, {"approve", "approved", "admin"}} {
		f, err := w.Decide(id, c[0])
		if err != nil || f.State != c[1] || w.excused(field, detect.SQLi, 5) != c[2] {
			t.Errorf("%s: %+v, %v", c[0], f, err)
		}
	}
	if _, err := w.Decide(id, "reset"); err != nil || w.excused(field, detect.SQLi, 5) != "" || len(w.Findings()) != 0 {
		t.Errorf("after reset: %v %+v", err, w.Findings())
	}
	if _, err := w.Decide(id, "approve"); err != ErrUnknown {
		t.Errorf("unknown id: %v", err)
	}
	if n := len(w.Stats().History); n != 4 {
		t.Errorf("the audit log has %d lines, want 4", n)
	}
}

func TestARejectedFieldIsNeverExcused(t *testing.T) {
	w := open(t, Config{})
	w.visit(1, field, soft(5))
	if _, err := w.Decide(field.ID(), "reject"); err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		w.visit(uint32(i%6), field, soft(5))
		w.now = w.now.Add(6 * time.Hour)
	}
	if w.excused(field, detect.SQLi, 5) != "" {
		t.Error("learning overruled the admin")
	}
}

func TestStateSurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "learn.json")
	w := open(t, Config{File: file})
	for i := range 12 {
		w.visit(uint32(i%4), field, soft(5))
		w.now = w.now.Add(6 * time.Hour)
	}
	source := w.Source(netip.MustParseAddr("198.51.100.7"))
	w.Close()
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "198.51") {
		t.Error("the file holds an address of a visitor")
	}
	again := open(t, Config{File: file})
	if n := again.Stats().Profiles; n != 1 {
		t.Errorf("%d known fields after the restart, want 1", n)
	}
	if again.excused(field, detect.SQLi, 5) != "auto" {
		t.Error("the exception is gone")
	}
	if again.Source(netip.MustParseAddr("198.51.100.99")) != source {
		t.Error("the same network got another number")
	}
	again.Close()

	// A broken file is kept aside and learning starts over.
	os.WriteFile(file, []byte("{broken"), 0o600)
	s, err := Open(Config{Mode: Auto, File: file})
	if err == nil {
		t.Error("the broken file was not reported")
	}
	s.Close()
	if left, _ := filepath.Glob(file + "*"); len(left) != 1 {
		t.Errorf("the broken file was not kept: %v", left)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	w := open(t, Config{Max: 200})
	w.mu.Lock()
	for i := range 20000 {
		// A scanner invents addresses, names and sources.
		k := Key{fmt.Sprintf("/%s/%s", strings.Repeat("a", i%50), strings.Repeat("b", i%70)), detect.ZoneQuery, fmt.Sprintf("n%s", strings.Repeat("c", i%90))}
		w.learn(Event{At: w.now, Source: uint32(i), Fields: []Seen{{Key: k, Hits: soft(5), Score: 5}, {Key: k, Kind: detect.KindToken}}})
	}
	defer w.mu.Unlock()
	if len(w.findings) > 200 || len(w.profiles) > 200 || len(w.names) > 200 || len(w.wide) > 200 || len(w.clients) > maxClients {
		t.Errorf("findings %d, profiles %d, names %d, wide %d, clients %d", len(w.findings), len(w.profiles), len(w.names), len(w.wide), len(w.clients))
	}
}

func TestPatternsKeepSecretsOut(t *testing.T) {
	for in, want := range map[string]string{
		"/post/12/edit":                       "/post/{n}/edit",
		"/reset/8f14e45fceea167a5a36dedd4bea": "/reset/{id}",
		"/u/jane@corp.example":                "/u/{id}",
	} {
		if got := PathPattern(in); got != want {
			t.Errorf("PathPattern(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NamePattern("widget[12][text]"); got != "widget[{n}][text]" {
		t.Error(got)
	}
}
