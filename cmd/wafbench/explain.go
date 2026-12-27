package main

import (
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf"
)

// cmdExplain prints which field and which rules decided about the wrong
// verdicts of a corpus.
func cmdExplain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	corpus := fs.String("corpus", "corpus", "corpus folder")
	set := fs.String("set", "dev", "corpus prefix; do not tune on test")
	only := fs.String("source", "", "only sources whose name contains this")
	label := fs.String("label", "legit", "legit: false positives, attack: misses")
	limit := fs.Int("n", 50, "how many")
	fs.Parse(args)
	files, _ := filepath.Glob(filepath.Join(*corpus, *set+"-"+*label+"-*.jsonl*"))
	e := waf.New(waf.Words{}, 5, true, nil)
	for _, f := range files {
		cases, err := readCaseFile(f)
		if err != nil {
			return err
		}
		for i := range cases {
			c := &cases[i]
			r, err := c.request()
			if err != nil || !strings.Contains(c.Source, *only) {
				continue
			}
			v := e.Check(r, c.body())
			if v.Block == (*label == "attack") || *limit == 0 {
				continue
			}
			*limit--
			q := waf.Parse(r, c.body(), true)
			val := ""
			for _, f := range q.Fields {
				if f.Zone == v.Field.Zone && f.Name == v.Field.Name {
					val = f.Value
				}
			}
			fmt.Printf("%d %s %.80s\n   %s %v\n   %.300q\n", v.Score, c.Method, c.URI, v.Field, v.Hits, val)
		}
	}
	return nil
}
