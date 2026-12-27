package waf

import (
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
	"github.com/jahrulnr/go-waf/internal/waf/learn"
	"github.com/jahrulnr/go-waf/internal/waf/shape"
)

// Words are the lists of config/keywords.yml.
type Words struct {
	SensitivePaths []string
	Webshells      []string
	Scanners       []string
	Custom         []string // stop a request wherever they appear
	Exceptions     []Exception
	Rules          []Rule
}

// Exception is written by the admin in keywords.yml. Path may end in *, an
// empty Param means every parameter and empty Groups mean every group.
type Exception struct {
	Path   string   `yaml:"path"`
	Param  string   `yaml:"param"`
	Groups []string `yaml:"groups"`
}

func (x *Exception) covers(path string, f *detect.Field, g detect.Group) bool {
	if !samePath(x.Path, path) {
		return false
	}
	if x.Param != "" && x.Param != "*" && !strings.EqualFold(x.Param, f.Name) {
		return false
	}
	if len(x.Groups) == 0 {
		return true
	}
	for _, n := range x.Groups {
		if n == string(g) || n == "all" {
			return true
		}
	}
	return false
}

// Engine scores requests. It is safe for concurrent use.
type Engine struct {
	Threshold int
	Headers   bool // inspect headers and cookies
	Body      bool // inspect the values in bodies
	Shape     bool // check how forms are built, also when Body is off
	words     atomic.Pointer[Words]
	learner   *learn.Store // may be nil
}

// New returns an engine. learner may be nil.
func New(words Words, threshold int, headers bool, learner *learn.Store) *Engine {
	if threshold < 1 {
		threshold = 5
	}
	e := &Engine{Threshold: threshold, Headers: headers, Body: true, Shape: true, learner: learner}
	e.SetWords(words)
	return e
}

// SetWords replaces the lists while requests are being checked.
func (e *Engine) SetWords(words Words) {
	lower := func(l []string) (out []string) {
		for _, s := range l {
			if s != "" {
				out = append(out, strings.ToLower(s))
			}
		}
		return
	}
	words.SensitivePaths, words.Webshells = lower(words.SensitivePaths), lower(words.Webshells)
	words.Scanners, words.Custom = lower(words.Scanners), lower(words.Custom)
	e.words.Store(&words)
}

// Verdict is the outcome for one request.
type Verdict struct {
	Block bool
	Score int
	Field learn.Key // the field with the highest score
	Hits  []detect.Hit
	Mask  string
	event learn.Event
}

// Check scores a request. Each field is judged on its own: a long form with a
// little oddity in many fields is not an attack.
func (e *Engine) Check(r *http.Request, body []byte) Verdict {
	var seen *shape.Problem
	if e.Shape {
		if seen = shape.Head(r); seen == nil && len(body) > 0 {
			seen = shape.Scan(r.Header.Get("Content-Type"), body)
		}
	}
	if !e.Body {
		body = nil
	}
	q := Parse(r, body, e.Headers)
	if seen != nil {
		q.Fields = append(q.Fields, detect.Field{Zone: detect.ZoneRaw, Name: "(shape)", Value: seen.Rule})
	}
	author := AuthorRequest(q)
	words := e.words.Load()
	var v Verdict
	pattern := ""
	var budget detect.Budget
	for i := range q.Fields {
		f := &q.Fields[i]
		own := words.rules(q, f)
		if author && IsContentField(f) && own == nil {
			continue
		}
		var res detect.Result
		if f.Zone == detect.ZonePath {
			res = e.path(q, f)
		} else if f.Name == "(shape)" && f.Zone == detect.ZoneRaw {
			res.Hits = []detect.Hit{{Rule: f.Value, Group: detect.Shape, Points: 5, Hard: seen.Hard}}
		} else {
			res = detect.InspectWithin(f, &budget)
			e.lists(f, &res)
			purpose(r, f, &res)
		}
		if own != nil {
			res.Hits = append(res.Hits[:len(res.Hits):len(res.Hits)], *own)
		}
		learnable := e.learner != nil && f.Zone != detect.ZonePath && f.Name != "(content)" && f.Name != "(rest)"
		if len(res.Hits) == 0 && (!learnable || (f.Zone != detect.ZoneQuery && f.Zone != detect.ZoneBody)) {
			continue
		}
		if pattern == "" {
			pattern = learn.PathPattern(q.Path)
		}
		k := learn.Key{Path: pattern, Zone: f.Zone, Name: learn.NamePattern(f.Name)}
		if f.Zone == detect.ZoneCookie || f.Zone == detect.ZoneHeader {
			k.Path = "*"
		}
		mask := ""
		if len(res.Hits) > 0 {
			if !Secret(f) {
				mask = detect.Mask(f.Value, 80)
			}
		}
		if learnable {
			v.event.Fields = append(v.event.Fields, learn.Seen{Key: k, Kind: res.Kind, Hits: res.Hits, Score: detect.Score(res.Hits), Mask: mask})
		}
		hits := e.excuse(q, f, k, &res)
		if s := detect.Score(hits); s > v.Score {
			v.Score, v.Field, v.Hits, v.Mask = s, k, hits, mask
		}
	}
	v.Block = v.Score >= e.Threshold
	return v
}

// CheckLate judges a problem that showed up while the rest of a large body
// streamed through.
func (e *Engine) CheckLate(r *http.Request, p *shape.Problem) Verdict {
	q := &Request{Method: r.Method, Path: r.URL.Path}
	f := &detect.Field{Zone: detect.ZoneRaw, Name: "(shape)", Value: p.Rule}
	k := learn.Key{Path: learn.PathPattern(q.Path), Zone: f.Zone, Name: f.Name}
	res := detect.Result{Hits: []detect.Hit{{Rule: p.Rule, Group: detect.Shape, Points: 5, Hard: p.Hard}}}
	v := Verdict{Field: k, Hits: e.excuse(q, f, k, &res)}
	v.Score = detect.Score(v.Hits)
	v.Block = v.Score >= e.Threshold
	v.event.Fields = []learn.Seen{{Key: k, Hits: res.Hits, Score: 5}}
	return v
}

// excuse removes the hits that are normal for this field and adds a point or
// two when the value is of a kind the field never has.
func (e *Engine) excuse(q *Request, f *detect.Field, k learn.Key, res *detect.Result) []detect.Hit {
	hits := res.Hits
	if e.learner != nil && f.Zone != detect.ZonePath {
		wide := e.learner.Resolve(k)
		if usual, ok := e.learner.Usual(wide); ok && len(hits) > 0 && res.Kind > usual && res.Kind >= detect.KindText {
			pts := 1
			if usual <= detect.KindToken {
				pts = 2
			}
			hits = append(hits[:len(hits):len(hits)], detect.Hit{Rule: "unusual-value", Group: detect.Unusual, Points: pts})
		}
		var kept []detect.Hit
		total := detect.Score(res.Hits)
		for i, h := range hits {
			who := e.learner.Excused(k, h.Group, total)
			if who == "" && wide != k {
				who = e.learner.Excused(wide, h.Group, total)
			}
			if who == "admin" || (who == "auto" && !h.Hard) {
				if kept == nil {
					kept = append(make([]detect.Hit, 0, len(hits)), hits[:i]...)
				}
				continue
			}
			if kept != nil {
				kept = append(kept, h)
			}
		}
		if kept != nil {
			hits = kept
		}
	}
	for i, l := 0, e.words.Load().Exceptions; i < len(l); i++ {
		x := &l[i]
		var kept []detect.Hit
		others := false // hits of a family that the exception does not name
		for _, h := range hits {
			if !x.covers(q.Path, f, h.Group) {
				kept = append(kept, h)
				others = others || (h.Group != detect.Model && h.Group != detect.Protocol && h.Group != detect.Unusual)
			}
		}
		if len(kept) < len(hits) {
			if hits = kept; !others {
				hits = nil // what is left only backed up the excused family
			}
		}
	}
	return hits
}

// path checks the address itself.
func (e *Engine) path(q *Request, f *detect.Field) detect.Result {
	res := detect.Inspect(f)
	low := detect.Normalize(f.Value)
	if strings.Contains(low, "/../") || strings.HasSuffix(low, "/..") {
		// Browsers resolve ".." before they send an address.
		res.Hits = append(res.Hits, detect.Hit{Rule: "path-dots", Group: detect.Traversal, Points: 5, Hard: true})
	}
	if strings.Contains(low, "/wp-content/upgrade/") || strings.Contains(low, "/wp-content/upgrade-temp-backup/") {
		// WordPress unpacks updates here and never asks for them over HTTP
		// (CVE-2026-119977).
		res.Hits = append(res.Hits, detect.Hit{Rule: "wp-upgrade-folder", Group: detect.Probe, Points: 5, Hard: true})
	}
	for _, w := range e.words.Load().SensitivePaths {
		if hasPath(low, w) {
			res.Hits = append(res.Hits, detect.Hit{Rule: "sensitive-path " + w, Group: detect.Probe, Points: 5, Hard: true})
			break
		}
	}
	for _, w := range e.words.Load().Webshells {
		if strings.Contains(low, w) {
			res.Hits = append(res.Hits, detect.Hit{Rule: "webshell " + w, Group: detect.Probe, Points: 5, Hard: true})
			break
		}
	}
	e.custom(low, &res)
	return res
}

// pageNames are entries of the shipped list that are also ordinary page names.
// They only count with what makes them a file: /serverless.yml is probed for,
// /blog/serverless-tips/ is an article.
var pageNames = map[string]bool{"/serverless": true, "/docker-compose": true, "/phpunit": true, "/dockerfile": true}

func hasPath(path, w string) bool {
	if !pageNames[w] {
		return strings.Contains(path, w)
	}
	for from := 0; ; {
		i := strings.Index(path[from:], w)
		if i < 0 {
			return false
		}
		from += i + len(w)
		if (from < len(path) && path[from] == '.') || (from == len(path) && w == "/dockerfile") {
			return true
		}
	}
}

func (e *Engine) lists(f *detect.Field, res *detect.Result) {
	if f.Zone == detect.ZoneHeader && f.Name == "user-agent" {
		low := strings.ToLower(f.Value)
		for _, w := range e.words.Load().Scanners {
			if strings.Contains(low, w) {
				res.Hits = append(res.Hits, detect.Hit{Rule: "scanner " + w, Group: detect.Probe, Points: 5, Hard: true})
				break
			}
		}
	}
	if len(e.words.Load().Custom) > 0 {
		e.custom(detect.Normalize(f.Value), res)
	}
}

func (e *Engine) custom(low string, res *detect.Result) {
	for _, w := range e.words.Load().Custom {
		if strings.Contains(low, w) {
			res.Hits = append(res.Hits, detect.Hit{Rule: "keyword " + w, Group: detect.Custom, Points: 5, Hard: true})
			return
		}
	}
}

// Secret tells whether a field may hold a password or a token. Nothing of its
// value is ever shown, not even its shape.
func Secret(f *detect.Field) bool {
	if f.Zone == detect.ZoneCookie {
		return true
	}
	n := strings.ToLower(f.Name)
	for _, w := range []string{"pass", "pwd", "token", "secret", "key", "auth", "otp", "pin", "card", "cvv", "nonce", "session", "sign", "credential"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// Learn passes what Check saw on to the learner.
func (e *Engine) Learn(v *Verdict, source uint32, trusted, blocked bool) {
	if e.learner == nil {
		return
	}
	v.event.Source, v.event.Trusted, v.event.Blocked = source, trusted, blocked
	for _, h := range v.Hits {
		v.event.Bad = v.event.Bad || h.Hard
		v.event.Probe = v.event.Probe || h.Group == detect.Probe
	}
	e.learner.Observe(v.event)
}
