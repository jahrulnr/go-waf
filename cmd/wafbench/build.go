package main

import (
	"flag"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// cmdBuild writes the three splits. Each source belongs to one split, so the
// test numbers come from applications, sites and payload lists that neither
// the rules nor the model have seen.
func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	src := fs.String("src", ".", "folder with the cloned sources (owner/repo)")
	raw := fs.String("raw", "raw", "folder with recorded traffic (raw-*.jsonl)")
	out := fs.String("out", "corpus", "output folder")
	fs.Parse(args)

	p := func(s string) string { return filepath.Join(*src, s) }
	urls := p("ada-url/url-various-datasets/top100/top100.txt")
	split := func(lo, hi uint32) func(string) bool {
		return func(h string) bool { b := hash32(h) % 10; return b >= lo && b < hi }
	}
	var firstErr error
	must := func(c []Case, err error) []Case {
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return c
	}
	rec := func(n string) string { return filepath.Join(*raw, "raw-"+n+".jsonl") }
	drop := func(cs []Case, sub string) (o []Case) {
		for _, c := range cs {
			if !strings.Contains(c.Cat, sub) {
				o = append(o, c)
			}
		}
		return
	}

	testLegit := map[string][]Case{
		"test-legit-wordpress": append(must(recorded(rec("wpb"), "wordpress-b", false)), must(recorded(rec("wpb"), "wordpress-b-clarity", true))...),
		"test-legit-apps":      append(must(recorded(rec("drp"), "drupal", false)), must(recorded(rec("pma"), "phpmyadmin", false))...),
		"test-legit-urls":      must(urlList(urls, "crawl-test", 400, split(7, 10))),
		"test-legit-tricky":    append(must(mgm(p("openappsec/mgm-web-attack-payloads"), true)), must(gotestwaf(p("wallarm/gotestwaf"), []string{"false-pos"}, "legit"))...),
	}
	testAttack := map[string][]Case{
		"test-attack-mgm":       must(mgm(p("openappsec/mgm-web-attack-payloads"), false)),
		"test-attack-gotestwaf": must(gotestwaf(p("wallarm/gotestwaf"), []string{"owasp"}, "attack")),
		"test-attack-wpcve":     must(nuclei(p("projectdiscovery/nuclei-templates"), "nuclei-wordpress", true)),
	}
	other := map[string][]Case{
		"train-legit-wordpress": must(recorded(rec("wpa"), "wordpress-a", false)),
		"train-legit-urls":      must(urlList(urls, "crawl-train", 400, split(0, 5))),
		"train-attack-patt":     must(payloadLists(p("swisskyrepo/payloadsallthethings"))),
		"train-attack-crs":      must(crs(p("coreruleset/coreruleset"))),
		"dev-legit-gitea":       must(recorded(rec("git"), "gitea", false)),
		"dev-legit-urls":        must(urlList(urls, "crawl-dev", 400, split(5, 7))),
		"dev-attack-cve":        must(nuclei(p("projectdiscovery/nuclei-templates"), "nuclei-other", false)),
		"dev-attack-community":  drop(must(gotestwaf(p("wallarm/gotestwaf"), []string{"community"}, "attack")), "kb-"),
	}
	if firstErr != nil {
		return firstErr
	}

	// Public payload lists copy from each other. A payload that is in the
	// test split is removed from the others, never the other way round.
	norm := func(s string) string {
		if u, err := url.QueryUnescape(s); err == nil {
			s = u
		}
		return strings.ToLower(strings.Join(strings.Fields(s), ""))
	}
	inTest := map[string]bool{}
	for _, cs := range testAttack {
		for _, c := range cs {
			if c.Payload != "" {
				inTest[norm(c.Payload)] = true
			}
			inTest[norm(c.URI+c.Body)] = true
		}
	}
	for name, cs := range other {
		if !strings.Contains(name, "attack") {
			continue
		}
		kept := cs[:0]
		for _, c := range cs {
			if !(c.Payload != "" && inTest[norm(c.Payload)]) && !inTest[norm(c.URI+c.Body)] {
				kept = append(kept, c)
			}
		}
		fmt.Printf("%-26s dropped %d copies of test payloads\n", name, len(cs)-len(kept))
		other[name] = kept
	}
	for _, m := range []map[string][]Case{testLegit, testAttack, other} {
		for name, cs := range m {
			if err := writeCases(filepath.Join(*out, name+".jsonl.gz"), cs); err != nil {
				return err
			}
			fmt.Printf("%-26s %6d\n", name, len(cs))
		}
	}
	return nil
}
