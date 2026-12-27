package detect

import (
	"strings"

	"github.com/corazawaf/libinjection-go"
)

// maxScan bounds the work for one value. The start of a longer value is read
// in full and so is its end, where padding attacks put the payload.
const (
	maxScan   = 256 << 10
	maxBase64 = 4 << 10
)

// ruleBudget is how many bytes one rule may read in all values of a
// request together. Ordinary requests stay far below it; without it a body
// full of near misses would keep a CPU busy for seconds.
const ruleBudget = 48 << 10

// nearMisses is the hit for a rule that used up its budget without a match.
var nearMisses = Hit{Rule: "near-misses", Group: Protocol, Points: 2}

// Budget counts the work done for one request.
type Budget struct{ used [128]int }

// Result is what one field looks like.
type Result struct {
	Hits  []Hit
	Score int
	Model float32 // the classifier's opinion from 0 (harmless) to 1 (attack)
	Kind  Kind
}

// Hard tells whether an unmistakable attack was found.
func (r *Result) Hard() bool {
	for _, h := range r.Hits {
		if h.Hard {
			return true
		}
	}
	return false
}

// Inspect scores a single field.
func Inspect(f *Field) Result { return InspectWithin(f, &Budget{}) }

// InspectWithin is Inspect for one of many fields of a request.
func InspectWithin(f *Field, b *Budget) Result {
	// The same browser sends the same headers and cookies all day.
	if (f.Zone == ZoneHeader || f.Zone == ZoneCookie) && len(f.Value) <= 1024 {
		if res, ok := recent.get(f); ok {
			return res
		}
		res := inspect(f, b)
		res.Hits = res.Hits[:len(res.Hits):len(res.Hits)] // shared from now on
		recent.put(f, res)
		return res
	}
	return inspect(f, b)
}

func inspect(f *Field, b *Budget) Result {
	v := f.Value
	res := Result{Kind: KindOf(v)}
	if res.Kind <= KindToken && !strings.Contains(v, "..") {
		if f.Zone == ZonePath || len(v) < 12 {
			return res
		}
		// A token without any special character can only hide something when
		// it is base64.
		if len(v) > maxBase64 {
			return res
		}
		d, ok := unbase64(v)
		if !ok || KindOf(d) <= KindWords {
			return res
		}
		v = d
	}
	if len(v) > maxScan {
		v = v[:maxScan/2] + v[len(v)-maxScan/2:]
	}
	n, layers := normalize(v)
	res.scan(f, n, b)
	if len(v) > maxBase64 {
		// Longer base64 is an uploaded file.
	} else if d, ok := unbase64(v); ok {
		if d, _ = normalize(d); KindOf(d) > KindWords {
			res.scan(f, d, b)
		}
	}
	if layers >= 2 && len(res.Hits) > 0 {
		// Nobody encodes three times by accident.
		res.add(Hit{Rule: "enc-layers", Group: Protocol, Points: 1})
	}
	res.Score = score(res.Hits)
	return res
}

// Rules is the score without the model's opinion.
func (r *Result) Rules() int {
	var hits []Hit
	for _, h := range r.Hits {
		if h.Group != Model {
			hits = append(hits, h)
		}
	}
	return score(hits)
}

func (r *Result) add(h Hit) {
	for i := range r.Hits {
		if r.Hits[i].Rule == h.Rule {
			return
		}
	}
	r.Hits = append(r.Hits, h)
}

func (r *Result) scan(f *Field, n string, b *Budget) {
	ua := f.Zone == ZoneHeader && f.Name == "user-agent"
	sq := sqlForm(n)
	r.match(f, n, false, ua, b)
	r.match(f, sq, true, ua, b)
	if len(n) <= 8<<10 && KindOf(n) > KindWords {
		if ok, _ := libinjection.IsSQLi(n); ok && !ua {
			r.add(Hit{Rule: "libinjection-sqli", Group: SQLi, Points: 3})
		}
		if strings.IndexAny(n, "<>\"'`=:") >= 0 && libinjection.IsXSS(n) {
			r.add(Hit{Rule: "libinjection-xss", Group: XSS, Points: 3})
		}
	}
	if f.Zone == ZoneRaw && f.Name == "(xml)" {
		return // tags only: the model has never seen harmless XML
	}
	if p := Classify(n); p > r.Model {
		r.Model = p
		r.modelHit()
	}
}

func (r *Result) modelHit() {
	pts := modelPoints(r.Model)
	if pts == 0 {
		return
	}
	h := Hit{Rule: "model", Group: Model, Points: pts}
	for i := range r.Hits {
		if r.Hits[i].Rule == h.Rule {
			r.Hits[i] = h
			return
		}
	}
	r.Hits = append(r.Hits, h)
}

func (r *Result) match(f *Field, s string, sql, ua bool, b *Budget) {
	type span struct{ from, to int }
	var spans map[uint16][]span
	long := len(s) > 4*wideHit
	var seen [128]bool
	present := bytesOf(s)
	prefix.scan(s, func(id uint16, end int) {
		ru := &rules[id]
		if ru.sql != sql || (seen[id] && !long) {
			return
		}
		seen[id] = true
		if !long {
			return
		}
		if spans == nil {
			spans = map[uint16][]span{}
		}
		from, to := max(0, end-wideHit), min(len(s), end+wideHit)
		l := spans[id]
		if k := len(l); k > 0 && from <= l[k-1].to {
			l[k-1].to = to
			return
		}
		spans[id] = append(l, span{from, to})
	})
	for id := range rules {
		if !seen[id] {
			continue
		}
		ru := &rules[id]
		if (ru.maxLen > 0 && len(s) > ru.maxLen) || !present.has(&ru.mask) {
			continue
		}
		if ru.zones&noText != 0 && ua {
			continue
		}
		if ru.zones&onlyArgs != 0 && f.Zone != ZoneQuery && f.Zone != ZoneBody && f.Zone != ZoneCookie {
			continue
		}
		if ru.zones&onlyRaw != 0 && f.Zone != ZoneRaw {
			continue
		}
		hit := false
		if ru.tail > 0 {
			hit = ru.rx.MatchString(s[max(0, len(s)-ru.tail):])
		} else if !long {
			if b.used[id] > ruleBudget {
				r.add(nearMisses)
				continue
			}
			b.used[id] += len(s)
			hit = ru.rx.MatchString(s)
		} else {
			l := spans[uint16(id)]
			// First and last spans by turns: if the budget ends, it ends in
			// the middle.
			for i, j := 0, len(l)-1; i <= j && !hit; {
				sp := l[i]
				if (i+len(l)-1-j)%2 == 0 {
					i++
				} else {
					sp = l[j]
					j--
				}
				for from := sp.from; from < sp.to && !hit; from += spanStep {
					if b.used[id] > ruleBudget {
						r.add(nearMisses)
						i = j + 1
						break
					}
					to := min(sp.to, from+spanStep+wideHit)
					b.used[id] += to - from
					// The edge of a span is not the edge of the value, so a
					// match there only counts when its surroundings agree.
					hit = ru.rx.MatchString(s[from:to]) && (!ru.anchored || (from == 0 && to == len(s)) || ru.edge(s, from, to))
				}
			}
		}
		if hit {
			r.add(Hit{Rule: ru.id, Group: ru.group, Points: ru.points, Hard: ru.hard})
		}
	}
}

// score adds up the strongest attack family of a field and the model's
// opinion. Families are not added to each other: a long technical text has a
// little of everything and is still only a text.
func score(hits []Hit) int {
	type fam struct {
		g        Group
		max, sum int
	}
	var fams [16]fam
	n, extra := 0, 0
	for _, h := range hits {
		if h.Group == Model || h.Group == Protocol || h.Group == Unusual {
			extra += h.Points
			continue
		}
		i := 0
		for i < n && fams[i].g != h.Group {
			i++
		}
		if i == n {
			n++
			fams[i].g = h.Group
		}
		fams[i].sum += h.Points
	}
	best := 0
	for i := 0; i < n; i++ {
		best = max(best, fams[i].sum)
	}
	return best + extra
}

// Score is the sum that decides about a field when some hits are excused.
func Score(hits []Hit) int { return score(hits) }
