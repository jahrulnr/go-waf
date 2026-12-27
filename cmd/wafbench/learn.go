package main

import (
	"flag"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/jahrulnr/go-waf/internal/waf"
	"github.com/jahrulnr/go-waf/internal/waf/learn"
)

// cmdLearn replays the traffic of one application. One half teaches, as if
// it came from a handful of networks over some days, the other half is judged. Then it measures the price: attacks are put into the very fields
// that were excused.
func cmdLearn(args []string) error {
	fs := flag.NewFlagSet("learn", flag.ExitOnError)
	corpus := fs.String("corpus", "corpus", "corpus folder")
	file := fs.String("file", "dev-legit-gitea", "corpus file of the application")
	source := fs.String("source", "", "source inside that file")
	attacks := fs.String("attacks", "dev-attack-cve,dev-attack-community", "corpus files with attack payloads")
	nets := fs.Int("networks", 6, "networks the visitors come from")
	days := fs.Int("days", 3, "days that the first half takes")
	rounds := fs.Int("rounds", 3, "how often the site sees the same kind of day")
	verbose := fs.Bool("v", false, "print what was learned")
	fs.Parse(args)

	cases, err := readCases(filepath.Join(*corpus, *file+".jsonl*"))
	if err != nil {
		return err
	}
	kept := cases[:0]
	for _, c := range cases {
		if *source == "" || c.Source == *source {
			kept = append(kept, c)
		}
	}
	cases = kept
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	store, err := learn.Open(learn.Config{Mode: learn.Auto, MinSources: 3, MinHits: 5, MinAge: 24 * time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		return err
	}
	defer store.Close()
	fresh, taught := waf.New(waf.Words{}, 5, true, nil), waf.New(waf.Words{}, 5, true, store)

	// Every other group of ten requests teaches, the rest is judged. Visitors
	// read before they write, so the reading half comes first.
	var teach, judge []Case
	for i, c := range cases {
		switch {
		case i/10%2 == 1:
			judge = append(judge, c)
		case c.Method == "GET":
			teach = append(teach, c)
		}
	}
	for i, c := range cases {
		if i/10%2 == 0 && c.Method != "GET" {
			teach = append(teach, c)
		}
	}
	day := teach
	for i := 1; i < *rounds; i++ {
		teach = append(teach, day...)
	}
	half := len(teach)
	cases = append(teach, judge...)
	step := time.Duration(*days) * 24 * time.Hour / time.Duration(half)
	send := func(e *waf.Engine, c *Case, net int) (waf.Verdict, bool) {
		r, err := c.request()
		if err != nil {
			return waf.Verdict{}, false
		}
		v := e.Check(r, c.body())
		if net >= 0 {
			e.Learn(&v, store.Source(netip.AddrFrom4([4]byte{100, byte(net), 1, 1})), false, v.Block)
		}
		return v, true
	}
	for i := 0; i < half; i++ {
		now = now.Add(step)
		send(taught, &cases[i], (i/5+i/(5*len(day)))%*nets)
		if i%500 == 0 {
			store.Flush()
		}
	}
	store.Flush()
	before, after, n := 0, 0, 0
	for i := half; i < len(cases); i++ {
		if v, ok := send(fresh, &cases[i], -1); ok {
			n++
			if v.Block {
				before++
			}
			if v, _ := send(taught, &cases[i], -1); v.Block {
				after++
			}
		}
	}
	name := *file
	if *source != "" {
		name = *source
	}
	fmt.Printf("%s: legit requests blocked in the half that was not learned from: %d of %d (%.2f%%) without learning, %d (%.2f%%) after learning\n",
		name, before, n, pct(before, n), after, pct(after, n))

	var excused []learn.Finding
	for _, f := range store.Findings() {
		if *verbose {
			fmt.Printf("  %-8s %s %s:%s %v hits %d networks %d suspects %d %s\n", f.State, f.Path, f.Zone, f.Name, f.Groups, f.Hits, f.Sources, f.Suspects, f.Missing)
		}
		if f.State == "auto" && f.Zone == "body" {
			excused = append(excused, f)
		}
	}
	fmt.Printf("  %d fields excused by learning: ", len(excused))
	for _, f := range excused {
		fmt.Printf("%s %s; ", f.Path, f.Name)
	}
	fmt.Println()

	var patterns []string
	for _, a := range strings.Split(*attacks, ",") {
		patterns = append(patterns, filepath.Join(*corpus, a+".jsonl*"))
	}
	bad, err := readCases(patterns...)
	if err != nil {
		return err
	}
	b, a, n := 0, 0, 0
	for _, f := range excused {
		for i := range bad {
			if bad[i].Payload == "" || i%max(1, len(bad)/3000) != 0 {
				continue
			}
			c := place(bad[i].Payload, "json", "", "")
			c.URI = strings.NewReplacer("{n}", "7", "{id}", "7").Replace(f.Path)
			c.Body = strings.Replace(c.Body, `"name":`, `"`+f.Name+`":`, 1)
			v1, ok := send(fresh, &c, -1)
			if !ok {
				continue
			}
			v2, _ := send(taught, &c, -1)
			n++
			if v1.Block {
				b++
			}
			if v2.Block {
				a++
			}
		}
	}
	if n > 0 {
		fmt.Printf("  attacks stopped in exactly these fields: %.1f%% before, %.1f%% after learning (%d tries)\n", pct(b, n), pct(a, n), n)
	}
	return nil
}

func pct(a, n int) float64 { return 100 * float64(a) / float64(max(1, n)) }
