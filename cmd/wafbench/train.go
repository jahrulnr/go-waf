package main

import (
	"flag"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf"
	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

type example struct {
	pos    []int
	ids    []uint32
	attack bool
	weight float64
}

// cmdTrain fits the linear model of package detect on the train split. The
// dev split is only used to print how well it generalises.
func cmdTrain(args []string) error {
	fs := flag.NewFlagSet("train", flag.ExitOnError)
	corpus := fs.String("corpus", "corpus", "corpus folder")
	text := fs.String("text", "", "folder with *.txt files, one harmless sentence per line")
	out := fs.String("out", "internal/waf/detect/model.bin", "output file")
	epochs := fs.Int("epochs", 12, "passes over the data")
	fs.Parse(args)

	legit, attack, err := trainingValues(*corpus, "train")
	if err != nil {
		return err
	}
	if *text != "" {
		files, _ := filepath.Glob(filepath.Join(*text, "*.txt"))
		for _, f := range files {
			ls, err := readLines(f)
			if err != nil {
				return err
			}
			for _, l := range ls {
				if u, err := strconv.Unquote(l); err == nil {
					l = u // several lines in one JSON string
				}
				legit[detect.Normalize(l)] = true
			}
		}
	}
	for v := range attack {
		delete(legit, v)
	}
	fmt.Printf("training on %d harmless and %d attack values\n", len(legit), len(attack))
	var ex []example
	load := func(m map[string]bool, isAttack bool, w float64) {
		keys := make([]string, 0, len(m))
		for v := range m {
			keys = append(keys, v)
		}
		sort.Strings(keys)
		for _, v := range keys {
			if len(v) > 20000 {
				v = v[:20000]
			}
			e := example{attack: isAttack, weight: w}
			detect.Features(v, func(p int, id uint32) {
				e.pos = append(e.pos, p)
				e.ids = append(e.ids, id)
			})
			ex = append(ex, e)
		}
	}
	load(legit, false, 1)
	load(attack, true, min(4, float64(len(legit))/float64(len(attack))))

	w := make([]float64, 1<<detect.ModelBits)
	g2 := make([]float64, len(w))
	bias, bg2 := -2.0, 0.0
	const rate, l2, clip = 0.25, 3e-6, 3.0
	rng := rand.New(rand.NewSource(7))
	for ep := 0; ep < *epochs; ep++ {
		rng.Shuffle(len(ex), func(i, j int) { ex[i], ex[j] = ex[j], ex[i] })
		loss := 0.0
		for i := range ex {
			e := &ex[i]
			from, to, s := bestWindow(e, w)
			y := 0.0
			if e.attack {
				y = 1
			}
			p := 1 / (1 + math.Exp(-(s + bias)))
			loss -= e.weight * (y*math.Log(p+1e-12) + (1-y)*math.Log(1-p+1e-12))
			grad := e.weight * (p - y)
			if math.Abs(grad) < 1e-5 {
				continue
			}
			for _, id := range e.ids[from:to] {
				g := grad + l2*w[id]
				g2[id] += g * g
				w[id] = max(-clip, min(clip, w[id]-rate*g/math.Sqrt(g2[id]+1)))
			}
			bg2 += grad * grad
			bias -= rate * grad / math.Sqrt(bg2+1)
		}
		fmt.Printf("epoch %2d loss %.4f bias %.2f\n", ep+1, loss/float64(len(ex)), bias)
	}
	m := &detect.ModelWeights{W: make([]int8, len(w)), Scale: clip / 127, Bias: float32(bias)}
	for i := range w {
		m.W[i] = int8(math.Round(w[i] / clip * 127))
	}
	if err := os.WriteFile(*out, m.Pack(), 0o644); err != nil {
		return err
	}
	detect.SetModel(m)
	dl, da, err := trainingValues(*corpus, "dev")
	if err != nil {
		return err
	}
	for _, t := range []float32{0.6, 0.85, 0.97, 0.995, 0.9999} {
		rate := func(m map[string]bool) float64 {
			n := 0
			for v := range m {
				if detect.Classify(v) >= t {
					n++
				}
			}
			return 100 * float64(n) / float64(len(m))
		}
		fmt.Printf("dev p>=%.4f: %6.2f%% of %d harmless, %6.2f%% of %d attack values\n", t, rate(dl), len(dl), rate(da), len(da))
	}
	return nil
}

func bestWindow(e *example, w []float64) (from, to int, sum float64) {
	lo, s := 0, 0.0
	for i := range e.ids {
		for e.pos[i]-e.pos[lo] >= detect.ModelWindow {
			s -= w[e.ids[lo]]
			lo++
		}
		s += w[e.ids[i]]
		if i == 0 || s > sum {
			from, to, sum = lo, i+1, s
		}
	}
	if sum < 0 {
		sum = 0
	}
	return
}

// trainingValues collects the distinct field values of a split. In an attack
// request only the field with the payload counts as an attack; the others are
// ordinary and are ignored.
func trainingValues(corpus, split string) (legit, attack map[string]bool, err error) {
	files, _ := filepath.Glob(filepath.Join(corpus, split+"-*.jsonl*"))
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no %s files in %s", split, corpus)
	}
	legit, attack = map[string]bool{}, map[string]bool{}
	for _, f := range files {
		cases, err := readCaseFile(f)
		if err != nil {
			return nil, nil, err
		}
		for i := range cases {
			c := &cases[i]
			r, err := c.request()
			if err != nil {
				continue
			}
			q := waf.Parse(r, c.body(), true)
			if c.Label == "legit" {
				author := waf.AuthorRequest(q)
				for _, f := range q.Fields {
					if author && waf.IsContentField(&f) || f.Name == "sql_query" {
						continue // source code in an article is not a sample of ordinary input
					}
					if n := detect.Normalize(f.Value); len(n) > 2 {
						legit[n] = true
					}
				}
				continue
			}
			best, at := 0, -1
			for j := range q.Fields {
				f := &q.Fields[j]
				if c.Payload != "" && strings.Contains(f.Value, c.Payload) {
					at = j
					break
				}
				if res := detect.Inspect(f); res.Rules() > best {
					best, at = res.Rules(), j
				}
			}
			// The documentation mixes payloads with ordinary code.
			if at >= 0 && c.Source == "patt-docs" {
				if res := detect.Inspect(&q.Fields[at]); res.Rules() < 3 {
					at = -1
				}
			}
			if at >= 0 {
				if n := detect.Normalize(q.Fields[at].Value); len(n) > 2 {
					attack[n] = true
				}
			}
		}
	}
	return legit, attack, nil
}
