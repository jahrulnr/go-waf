package detect

import (
	"strings"
	"testing"
	"time"
)

// A body that is full of near misses must not keep a CPU busy.
func TestWorstCaseTime(t *testing.T) {
	var all []string
	for _, r := range ruleDefs {
		all = append(all, r.words...)
	}
	cases := map[string]string{
		"words":  strings.Repeat(strings.Join(all, " ")+" ", 100),
		"select": strings.Repeat("(select a ", 30000),
		"case":   strings.Repeat("case when a then ", 20000),
		"tags":   strings.Repeat("<a ' on x ", 30000),
		"dots":   strings.Repeat("{{ ${ #{ ", 30000),
		"quotes": strings.Repeat(`"'>`, 100000),
		"paths":  strings.Repeat("/var/a", 50000),
		"amp":    strings.Repeat("&amp;%2525", 30000),
	}
	for name, v := range cases {
		start := time.Now()
		res := Inspect(&Field{Zone: ZoneBody, Name: "x", Value: v})
		d := time.Since(start)
		t.Logf("%-7s %6d bytes %v score %d", name, len(v), d, res.Score)
		if d > 6*time.Second { // about 0.15 s; the race detector and slow CI machines get some room
			t.Errorf("%s took %v", name, d)
		}
	}
}
