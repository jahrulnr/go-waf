// Package learn remembers what normal traffic of a site looks like. It stores
// shapes and counts, never the values that visitors send.
package learn

import (
	"hash/fnv"
	"strconv"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

// Key names one field of the site: a parameter at an address pattern.
type Key struct {
	Path string
	Zone detect.Zone
	Name string
}

func (k Key) String() string { return k.Path + " " + k.Zone.String() + ":" + k.Name }

// ID is a short stable name for the key, used by the admin.
func (k Key) ID() string {
	h := fnv.New32a()
	h.Write([]byte(k.String()))
	return strconv.FormatUint(uint64(h.Sum32())|1<<32, 36)[1:]
}

// PathPattern replaces the changing parts of a path, so /post/12 and /post/98
// are one address. It also keeps tokens and e-mail addresses out of the store.
func PathPattern(p string) string {
	if len(p) > 512 {
		p = p[:512]
	}
	segs := strings.Split(p, "/")
	if len(segs) > 12 {
		segs = append(segs[:12], "*")
	}
	for i, s := range segs {
		segs[i] = pattern(s)
	}
	return strings.Join(segs, "/")
}

// NamePattern does the same for parameter names, like widget[12][text].
func NamePattern(n string) string {
	if len(n) > 80 {
		return "{long}"
	}
	digits := false
	for i := 0; i < len(n); i++ {
		digits = digits || (n[i] >= '0' && n[i] <= '9')
	}
	if !digits {
		return n
	}
	if secret(n) {
		return "{id}"
	}
	return numbers(n)
}

func pattern(s string) string {
	if s == "" {
		return s
	}
	if strings.IndexByte(s, '@') >= 0 || secret(s) {
		return "{id}"
	}
	return numbers(s)
}

// secret recognises hashes, keys and other generated strings: long runs that
// mix letters and digits.
func secret(s string) bool {
	run, letters, digits, upper := 0, 0, 0, 0
	for i := 0; i <= len(s); i++ {
		var c byte
		if i < len(s) {
			c = s[i]
		}
		switch {
		case c >= '0' && c <= '9':
			digits++
			run++
		case c >= 'a' && c <= 'z':
			letters++
			run++
		case c >= 'A' && c <= 'Z':
			upper++
			run++
		default:
			if run >= 16 && digits >= 2 && letters+upper >= 2 {
				return true
			}
			if c != '_' || run == 0 {
				run, letters, digits, upper = 0, 0, 0, 0
			}
		}
	}
	return len(s) > 60
}

func numbers(s string) string {
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '0' && c <= '9' {
			if !in {
				b.WriteString("{n}")
			}
			in = true
		} else {
			b.WriteByte(c)
			in = false
		}
	}
	return b.String()
}
