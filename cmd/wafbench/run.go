package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/middleware/waf"
	service_waf "github.com/jahrulnr/go-waf/internal/service/waf"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

type verdict int

const (
	passed verdict = iota
	blocked
	rejected // not valid HTTP: any Go server answers 400 before the WAF runs
)

type target func(c *Case) (verdict, error)

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	corpus := fs.String("corpus", "corpus", "corpus folder")
	set := fs.String("set", "test", "corpus prefix: train, dev or test")
	body := fs.Bool("body", true, "inspect request bodies")
	url := fs.String("url", "", "test a running WAF at host:port instead of the code in this repository")
	show := fs.Int("show", 0, "print this many wrong verdicts per group")
	only := fs.String("only", "", "only corpus files whose name contains this")
	engine := fs.String("engine", "score", "score or legacy")
	threshold := fs.Int("threshold", 5, "points that stop a request")
	workers := fs.Int("workers", 4, "requests in flight")
	fs.Parse(args)

	files, _ := filepath.Glob(filepath.Join(*corpus, *set+"-*.jsonl*"))
	if len(files) == 0 {
		return fmt.Errorf("no corpus files %s/%s-*", *corpus, *set)
	}
	var t target
	if *url != "" {
		t = remote(*url)
	} else {
		t = inProcess(*engine, *threshold, *body)
	}

	type row struct{ n, blocked, rejected int }
	rows := map[[3]string]*row{}
	wrong := map[[3]string]int{}
	var spent time.Duration
	total := 0
	for _, f := range files {
		if !strings.Contains(f, *only) {
			continue
		}
		cases, err := readCaseFile(f)
		if err != nil {
			return err
		}
		verdicts, took, err := judge(t, cases, *workers)
		if err != nil {
			return err
		}
		spent += took
		for i := range cases {
			c, v := &cases[i], verdicts[i]
			total++
			k := [3]string{c.Label, c.Source, c.Cat}
			if rows[k] == nil {
				rows[k] = &row{}
			}
			rows[k].n++
			switch v {
			case blocked:
				rows[k].blocked++
			case rejected:
				rows[k].rejected++
			}
			if bad := (c.Label == "legit") == (v != passed); bad && wrong[k] < *show {
				wrong[k]++
				u, b := c.URI, string(c.body())
				fmt.Printf("%-7s %-18s %-14s %s %.180s | %.200q\n", map[bool]string{true: "FALSE+", false: "MISSED"}[c.Label == "legit"], c.Source, c.Cat, c.Method, u, b)
			}
		}
	}
	keys := make([][3]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.Join(keys[i][:], " ") < strings.Join(keys[j][:], " ") })
	fmt.Printf("\n%-7s %-20s %-34s %7s %8s %8s\n", "label", "source", "category", "n", "stopped", "rate")
	sums := map[[2]string]*row{}
	for _, k := range keys {
		r := rows[k]
		stopped := r.blocked + r.rejected
		fmt.Printf("%-7s %-20s %-34s %7d %8d %7.2f%%\n", k[0], k[1], k[2], r.n, stopped, 100*float64(stopped)/float64(r.n))
		s := [2]string{k[0], k[1]}
		if sums[s] == nil {
			sums[s] = &row{}
		}
		sums[s].n += r.n
		sums[s].blocked += stopped
		sums[s].rejected += r.rejected
	}
	fmt.Println()
	ks := make([][2]string, 0)
	for k := range sums {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i][0]+ks[i][1] < ks[j][0]+ks[j][1] })
	for _, k := range ks {
		r := sums[k]
		what := "attacks missed "
		x := r.n - r.blocked
		if k[0] == "legit" {
			what, x = "legit blocked  ", r.blocked
		}
		fmt.Printf("%s %-20s %6d of %6d  %6.2f%%  (invalid HTTP: %d)\n", what, k[1], x, r.n, 100*float64(x)/float64(r.n), r.rejected)
	}
	fmt.Printf("\n%d requests, %.1f µs each\n", total, float64(spent.Microseconds())/float64(total))
	return nil
}

// judge runs the cases and returns the verdicts with the summed time per request.
func judge(t target, cases []Case, workers int) ([]verdict, time.Duration, error) {
	out := make([]verdict, len(cases))
	var next, spent atomic.Int64
	var firstErr atomic.Pointer[error]
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(cases) || firstErr.Load() != nil {
					return
				}
				start := time.Now()
				v, err := t(&cases[i])
				spent.Add(int64(time.Since(start)))
				if err != nil {
					err = fmt.Errorf("%s: %w", cases[i].ID, err)
					firstErr.CompareAndSwap(nil, &err)
					return
				}
				out[i] = v
			}
		}()
	}
	wg.Wait()
	if e := firstErr.Load(); e != nil {
		return nil, 0, *e
	}
	return out, time.Duration(spent.Load()), nil
}

func inProcess(engine string, threshold int, body bool) target {
	gin.SetMode(gin.ReleaseMode)
	logger.SetOutput(io.Discard)
	conf := &config.Config{USE_WAF: true, WAF_PROTECT_HEADER: true, WAF_PROTECT_BODY: body, WAF_PROTECT_PHP: true, WAF_BODY_LIMIT: 1 << 20,
		WAF_ENGINE: engine, WAF_SCORE_THRESHOLD: threshold, WAF_LEARN: "off"}
	if v := os.Getenv("WAF_CONFIG"); v != "" {
		conf.WAF_CONFIG = v
	} else {
		conf.WAF_CONFIG = "config/keywords.yml"
	}
	e := gin.New()
	e.Use(waf.NewWAFMiddleware(service_waf.NewWAFService(conf, conf.WAF_CONFIG)))
	e.Any("/*path", func(c *gin.Context) { c.Status(204) })
	return func(c *Case) (verdict, error) {
		r, err := c.request()
		if err != nil {
			return rejected, nil
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code == http.StatusForbidden {
			return blocked, nil
		}
		return passed, nil
	}
}
