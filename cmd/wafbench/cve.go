package main

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf"
	"gopkg.in/yaml.v2"
)

// visible are the tags of flaws whose attack looks different from ordinary
// use. A missing permission check or a leaked list looks like any other
// request, so no WAF without a rule for that one plugin can see it.
var visible = regexp.MustCompile(`(^|,)(sqli|time-based-sqli|xss|lfi|rfi|rce|ssti|xxe|traversal|path-traversal|injection|cmdi|deserialization|file-upload|ssrf|php2shell)(,|$)`)

// cmdCVE sends the recent CVE templates of nuclei through the engine, one CVE
// at a time. A CVE counts as stopped when its chain of requests breaks: one
// request of a sequence, or all alternatives of a step.
func cmdCVE(args []string) error {
	fs := flag.NewFlagSet("cve", flag.ExitOnError)
	src := fs.String("src", "", "folder with a clone of nuclei-templates")
	year := fs.Int("year", 2026, "year of the CVE")
	from := fs.Int("from", 109000, "first CVE number")
	to := fs.Int("to", 1<<30, "last CVE number")
	engine := fs.String("engine", "score", "score or legacy")
	body := fs.Bool("body", true, "inspect request bodies")
	list := fs.Bool("list", false, "print every CVE")
	fs.Parse(args)
	files, _ := filepath.Glob(filepath.Join(*src, "http", "cves", strconv.Itoa(*year), "CVE-*.yaml"))
	if len(files) == 0 {
		return fmt.Errorf("no templates in %s", *src)
	}
	send := inProcess(*engine, 5, *body)
	explain := waf.New(waf.Words{}, 5, true, nil)
	explain.Body = *body
	type count struct{ n, stopped, wp, wpStopped int }
	var seen, hidden count
	passive := 0
	sort.Slice(files, func(i, j int) bool { return number(files[i]) < number(files[j]) })
	for _, f := range files {
		if n := number(f); n < *from || n > *to {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var t template
		if err := yaml.Unmarshal(b, &t); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		tags := t.tags()
		tags = strings.Trim(tags, "[]")
		if strings.Contains(tags, "passive") {
			passive++ // only reads a version number
			continue
		}
		stopped, requests, why := false, 0, ""
		try := func(c *Case) bool {
			requests++
			c.URI = strings.NewReplacer(" ", "%20", "\t", "%09", "\"", "%22", "<", "%3C", ">", "%3E").Replace(c.URI)
			v, err := send(c)
			if err != nil || v != blocked {
				return false
			}
			if r, err := c.request(); err == nil && why == "" {
				for _, h := range explain.Check(r, c.body()).Hits {
					why += h.Rule + " "
				}
			}
			return true
		}
		for i := range t.HTTP {
			paths, raw := t.requests(i, dsl)
			all := len(paths) > 0
			for j := range paths {
				all = try(&paths[j]) && all
			}
			stopped = stopped || all
			for j := range raw {
				stopped = try(&raw[j]) || stopped
			}
		}
		to, kind := &hidden, "logic"
		if visible.MatchString(tags) {
			to, kind = &seen, "payload"
		}
		wp := strings.Contains(tags, "wordpress") || strings.Contains(tags, "wp-plugin")
		to.n++
		if stopped {
			to.stopped++
		}
		if wp {
			to.wp++
			if stopped {
				to.wpStopped++
			}
		}
		if *list {
			fmt.Printf("%-8s %-8s %-16s %2d requests  %.70s  [%s]\n", map[bool]string{true: "stopped", false: "passed"}[stopped], kind, strings.TrimSuffix(filepath.Base(f), ".yaml"), requests, t.Info.Name, why)
		}
	}
	fmt.Printf("CVEs with an attack in the request: %d of %d stopped (%.0f%%), WordPress %d of %d\n", seen.stopped, seen.n, pct(seen.stopped, seen.n), seen.wpStopped, seen.wp)
	fmt.Printf("CVEs that look like ordinary use:   %d of %d stopped (%.0f%%), WordPress %d of %d\n", hidden.stopped, hidden.n, pct(hidden.stopped, hidden.n), hidden.wpStopped, hidden.wp)
	fmt.Printf("%d templates only read a version and were left out\n", passive)
	return nil
}

func number(file string) int {
	n, _ := strconv.Atoi(strings.TrimSuffix(file[strings.LastIndexByte(file, '-')+1:], ".yaml"))
	return n
}

// expand replaces {{expressions}}, which may hold braces inside quotes.
func expand(s string, eval func(string) (string, bool)) string {
	var out strings.Builder
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			break
		}
		end, quote := -1, byte(0)
		for j := i + 2; j+1 < len(s); j++ {
			switch c := s[j]; {
			case quote != 0:
				if c == '\\' {
					j++
				} else if c == quote {
					quote = 0
				}
			case c == '\'' || c == '"':
				quote = c
			case c == '}' && s[j+1] == '}':
				end = j
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			out.WriteString(s[:i+2])
			s = s[i+2:]
			continue
		}
		out.WriteString(s[:i])
		if v, ok := eval(strings.TrimSpace(s[i+2 : end])); ok {
			out.WriteString(v)
		} else {
			out.WriteString(s[i : end+2])
		}
		s = s[end+2:]
	}
	out.WriteString(s)
	return out.String()
}

// dsl works out the few functions that templates use to build a request.
func dsl(x string, vars map[string]string) (string, bool) {
	x = strings.TrimSpace(x)
	if v, ok := vars[x]; ok {
		return expand(v, func(y string) (string, bool) {
			if y == x {
				return "", false
			}
			return dsl(y, vars)
		}), true
	}
	if len(x) > 1 && (x[0] == '\'' || x[0] == '"') && x[len(x)-1] == x[0] {
		return strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\'`, "'", `\"`, `"`, `\\`, `\`).Replace(x[1 : len(x)-1]), true
	}
	if _, err := strconv.Atoi(x); err == nil {
		return x, true
	}
	open := strings.IndexByte(x, '(')
	if open < 0 || x[len(x)-1] != ')' {
		return "", false
	}
	var a []string
	depth, quote, from := 0, byte(0), open+1
	for i := open + 1; i < len(x); i++ {
		switch c := x[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case (c == ',' && depth == 0) || i == len(x)-1:
			if arg := strings.TrimSpace(x[from:i]); arg != "" {
				v, ok := dsl(arg, vars)
				if !ok {
					v = "2wq8Zk31"
				}
				a = append(a, v)
			}
			from = i + 1
		}
	}
	name := x[:open]
	if len(a) == 0 {
		return "2wq8Zk31", strings.HasPrefix(name, "rand")
	}
	switch name {
	case "concat":
		return strings.Join(a, ""), true
	case "base64":
		return base64.StdEncoding.EncodeToString([]byte(a[0])), true
	case "base64_decode":
		b, err := base64.StdEncoding.DecodeString(a[0])
		return string(b), err == nil
	case "url_encode":
		return url.QueryEscape(a[0]), true
	case "url_decode":
		v, err := url.QueryUnescape(a[0])
		return v, err == nil
	case "hex_encode":
		return hex.EncodeToString([]byte(a[0])), true
	case "hex_decode":
		b, err := hex.DecodeString(a[0])
		return string(b), err == nil
	case "md5":
		return fmt.Sprintf("%x", md5.Sum([]byte(a[0]))), true
	case "to_lower", "tolower":
		return strings.ToLower(a[0]), true
	case "to_upper", "toupper":
		return strings.ToUpper(a[0]), true
	case "trim_space":
		return strings.TrimSpace(a[0]), true
	case "repeat":
		if len(a) == 2 {
			n, _ := strconv.Atoi(a[1])
			return strings.Repeat(a[0], min(max(n, 0), 1<<20/max(1, len(a[0])))), true
		}
	case "replace":
		if len(a) == 3 {
			return strings.ReplaceAll(a[0], a[1], a[2]), true
		}
	case "rand_int":
		return a[0], true
	}
	return "2wq8Zk31", strings.HasPrefix(name, "rand")
}
