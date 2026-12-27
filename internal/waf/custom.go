package waf

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

// Rule is written by the admin in keywords.yml to close one hole until the
// plugin behind it is updated. Path may end in *. Without Param and Match it
// stops every request for the path.
type Rule struct {
	ID    string `yaml:"id"`
	Path  string `yaml:"path"`
	Param string `yaml:"param"`
	Match string `yaml:"match"` // regular expression for the decoded value
	rx    *regexp.Regexp
}

// Compile checks a rule and prepares it for use.
func (x *Rule) Compile() (err error) {
	if x.ID == "" {
		return fmt.Errorf("a rule has no id")
	}
	if strings.Trim(x.Path, "*/") == "" && x.Match == "" {
		return fmt.Errorf("rule %s would stop everything", x.ID)
	}
	if x.Path != "" && x.Path[0] != '/' {
		return fmt.Errorf("rule %s: path must start with /", x.ID)
	}
	if x.Match != "" {
		if x.rx, err = regexp.Compile("(?is)" + x.Match); err != nil {
			return fmt.Errorf("rule %s: %w", x.ID, err)
		}
		if x.rx.MatchString("") {
			return fmt.Errorf("rule %s: match also fits an empty value", x.ID)
		}
	}
	return nil
}

func samePath(want, path string) bool {
	if want == "" || want == path {
		return true
	}
	p, star := strings.CutSuffix(want, "*")
	return star && strings.HasPrefix(path, p)
}

// places are the addresses that lead to the same page: PHP ignores double
// slashes, and WordPress takes the path of its API as a parameter too.
func places(q *Request) []string {
	out := []string{q.Path, path.Clean(q.Path)}
	if p, ok := strings.CutPrefix(out[1], "/index.php/"); ok {
		out = append(out, "/"+p)
	}
	for i := range q.Fields {
		if f := &q.Fields[i]; f.Name == "rest_route" {
			out = append(out, "/wp-json"+path.Clean("/"+f.Value))
		}
	}
	return out
}

// rules returns the hit when one of the admin's rules fits this field.
func (w *Words) rules(q *Request, f *detect.Field) *detect.Hit {
	if len(w.Rules) == 0 {
		return nil
	}
	if q.places == nil {
		q.places = places(q)
	}
	low := ""
	for i := range w.Rules {
		x := &w.Rules[i]
		here := false
		for _, p := range q.places {
			here = here || samePath(x.Path, p) || samePath(strings.ToLower(x.Path), strings.ToLower(p))
		}
		if !here {
			continue
		}
		switch {
		case x.Param == "" && x.rx == nil:
			if f.Zone != detect.ZonePath {
				continue
			}
		case x.Param != "" && (f.Zone != detect.ZoneQuery && f.Zone != detect.ZoneBody || !strings.EqualFold(x.Param, f.Name) && !strings.EqualFold(x.Param, lastName(f.Name))):
			continue
		}
		if x.rx != nil {
			if low == "" {
				low = detect.Normalize(f.Value)
			}
			if !x.rx.MatchString(low) {
				continue
			}
		}
		return &detect.Hit{Rule: "rule " + x.ID, Group: detect.Custom, Points: 5, Hard: true}
	}
	return nil
}
