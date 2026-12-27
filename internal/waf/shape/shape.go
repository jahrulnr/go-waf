// Package shape checks how a request is built, not what its values say. PHP
// reads forms, sessions and FastCGI records before a script runs, so flaws in
// that part of PHP (php2shell and its relatives in 2026) are reached by forms
// that no browser sends: names with dozens of brackets, thousands of parts, or
// the field that PHP takes as a command to track an upload.
//
// The check reads names and part headers, never values, and works while a body
// streams through. It is not a fix: only an updated PHP is.
package shape

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	maxDepth    = 16      // PHP stops at 64, real forms stay below 10
	maxParts    = 1500    // PHP reads 1020 by default
	maxFiles    = 100     // PHP takes 20
	maxHeader   = 8 << 10 // headers of one part
	maxName     = 1 << 10
	maxFormName = 64 << 10 // a form sent as JSON by mistake is one long name
	maxBoundary = 200      // the standard says 70
)

// Rules that a Problem can name.
const (
	UploadProgress = "php-upload-progress"
	DeepName       = "php-deep-name"
	LongName       = "php-long-name"
	OddName        = "php-odd-name"
	CodeInName     = "php-code-in-name"
	ManyParts      = "php-many-parts"
	PartHeader     = "php-part-header"
	OddForm        = "php-odd-form"
	FastCGI        = "php-fastcgi-record"
	SessionID      = "php-session-id"
)

// Problem is the error for a request that no real client sends.
type Problem struct {
	Rule string
	Hard bool // unmistakable
}

func (p *Problem) Error() string { return "request stopped: " + p.Rule }

var (
	deep = regexp.MustCompile(`(?:\[[^\]]*\]?){16}`)
	code = regexp.MustCompile(`<\?(?:php|=)|\b[OoCc]:\+?\d+:"|\ba:\d+:\{`)
	// A FastCGI parameter is its name after the lengths of name and value. No
	// text has the byte 15 there.
	fcgi = [][]byte{[]byte("SCRIPT_FILENAME"), []byte("PHP_ADMIN_VALUE")}
)

// name checks the decoded name of a field.
func name(s string, limit int) *Problem {
	if len(s) < maxDepth && strings.IndexAny(s, "?:\x00") < 0 {
		return nil // too short for any of these
	}
	plain := strings.ReplaceAll(s, `\`, "")
	// PHP turns " a.b" into "a_b".
	switch flat := strings.TrimLeft(strings.NewReplacer(".", "_", " ", "_").Replace(plain), "_"); {
	case strings.HasPrefix(strings.ToUpper(flat), "PHP_SESSION_UPLOAD_PROGRESS"):
		return &Problem{UploadProgress, true}
	case len(s) > limit:
		return &Problem{LongName, false}
	case strings.IndexByte(s, 0) >= 0:
		return &Problem{OddName, false}
	case strings.Count(s, "[") >= maxDepth && deep.MatchString(s):
		return &Problem{DeepName, true}
	case code.MatchString(plain):
		return &Problem{CodeInName, true}
	}
	return nil
}

// Head checks everything that comes before the body.
func Head(r *http.Request) *Problem {
	if len(r.Header.Values("Content-Type")) > 1 {
		return &Problem{OddForm, false}
	}
	if q := r.URL.RawQuery; q != "" {
		s := &Scanner{kind: form}
		if p := s.end(s.scan([]byte(q))); p != nil {
			return p
		}
	}
	for _, line := range r.Header.Values("Cookie") {
		for _, c := range strings.Split(line, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(c), "=")
			if !strings.HasPrefix(k, "PHPSESSID") {
				continue
			}
			if d, err := url.QueryUnescape(v); err == nil {
				v = d
			}
			if k != "PHPSESSID" || len(v) > 256 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,-") != "" {
				return &Problem{SessionID, false}
			}
		}
	}
	return nil
}

type kind uint8

const (
	other kind = iota
	form
	parted
)

// Scanner reads a body piece by piece.
type Scanner struct {
	kind  kind
	delim []byte // "\n--boundary"
	bad   *Problem

	tail     []byte // the end of the last piece, for FastCGI
	buf      []byte // multipart: what may still become a boundary, or the headers of a part
	inHeader bool
	started  bool
	parts    int
	files    int

	field   []byte // form: the name so far
	size    int
	inValue bool
}

// NewScanner prepares for a body with this Content-Type.
func NewScanner(contentType string) *Scanner {
	s := &Scanner{}
	low := strings.ToLower(strings.TrimSpace(contentType))
	media := low
	if i := strings.IndexAny(low, ";, \t"); i >= 0 {
		media = low[:i]
	}
	switch media {
	case "application/x-www-form-urlencoded":
		s.kind = form
	case "multipart/form-data":
		s.kind = parted
		// PHP and other parsers disagree about unusual spellings, so only the
		// usual one is let through.
		rest := strings.TrimSpace(low[len(media):])
		at := strings.Index(low, "boundary=")
		if !strings.HasPrefix(rest, ";") || strings.Count(low, "boundary") != 1 || at < 0 {
			if strings.Contains(rest, "boundary") {
				s.bad = &Problem{OddForm, false}
			}
			s.kind = other // without a boundary nobody can read it
			return s
		}
		b := strings.TrimSpace(contentType)[at+len("boundary="):]
		if strings.HasPrefix(b, `"`) {
			b, _, _ = strings.Cut(b[1:], `"`)
		} else if i := strings.IndexAny(b, ",;"); i >= 0 {
			b = b[:i]
		}
		if b = strings.TrimRight(b, " \t"); b == "" || len(b) > maxBoundary {
			s.bad = &Problem{OddForm, false}
			return s
		}
		s.delim = []byte("\n--" + b)
	}
	return s
}

// Scan checks a complete body, or the start of one.
func Scan(contentType string, body []byte) *Problem {
	s := NewScanner(contentType)
	return s.end(s.scan(body))
}

func (s *Scanner) scan(p []byte) *Problem {
	if s.bad != nil {
		return s.bad
	}
	s.fastcgi(p)
	switch s.kind {
	case form:
		s.form(p)
	case parted:
		s.multipart(p)
	}
	return s.bad
}

func (s *Scanner) fail(p *Problem) {
	if s.bad == nil && p != nil {
		s.bad = p
	}
}

// fastcgi looks for the parameters of a FastCGI request inside the body.
func (s *Scanner) fastcgi(p []byte) {
	const keep = 24
	look := func(b []byte) {
		for _, w := range fcgi {
			for at := 0; ; {
				i := bytes.Index(b[at:], w)
				if i < 0 {
					break
				}
				at += i
				// one length byte for the value, or four
				if (at >= 2 && b[at-2] == byte(len(w))) || (at >= 5 && b[at-5] == byte(len(w)) && b[at-4]&0x80 != 0) {
					s.fail(&Problem{FastCGI, true})
				}
				at += len(w)
			}
		}
	}
	// Only the seam needs the bytes of the last piece.
	seam := append(s.tail, p[:min(len(p), keep)]...)
	look(seam)
	look(p)
	if len(p) >= keep {
		s.tail = append(s.tail[:0], p[len(p)-keep:]...)
	} else {
		s.tail = append([]byte(nil), seam[max(0, len(seam)-keep):]...)
	}
}

func (s *Scanner) form(p []byte) {
	for len(p) > 0 && s.bad == nil {
		if s.inValue {
			i := bytes.IndexByte(p, '&')
			if i < 0 {
				return
			}
			p, s.inValue = p[i+1:], false
			continue
		}
		i := bytes.IndexAny(p, "=&")
		n := p
		if i >= 0 {
			n = p[:i]
		}
		s.size += len(n)
		s.field = append(s.field, n[:min(len(n), maxFormName-min(len(s.field), maxFormName))]...)
		if s.size > maxFormName && !bytes.ContainsAny(s.field[:1], "{[<") {
			s.fail(&Problem{LongName, false})
		}
		if i < 0 {
			return
		}
		s.formName()
		s.inValue = p[i] == '='
		p = p[i+1:]
	}
}

func (s *Scanner) formName() {
	if len(s.field) > 0 {
		n := string(s.field)
		if strings.IndexAny(n, "%+") >= 0 {
			if d, err := url.QueryUnescape(n); err == nil {
				n = d
			} else {
				n = strings.NewReplacer("%5B", "[", "%5b", "[", "%5D", "]", "%5d", "]", "%5F", "_", "%5f", "_", "%00", "\x00").Replace(n)
			}
		}
		if strings.IndexByte("{[<", n[0]) < 0 {
			s.fail(name(n, maxFormName))
		} else if strings.Count(n, "[") >= maxDepth && deep.MatchString(n) { // else it is JSON that was sent as a form
			s.fail(&Problem{DeepName, true})
		}
	}
	s.field, s.size = s.field[:0], 0
}

// end checks what has no end mark.
func (s *Scanner) end(*Problem) *Problem {
	if s.kind == form && !s.inValue && s.bad == nil {
		s.formName()
	}
	return s.bad
}

func (s *Scanner) multipart(p []byte) {
	s.buf = append(s.buf, p...)
	if !s.started { // the first boundary may stand at the very start
		s.buf = append([]byte{'\n'}, s.buf...)
		s.started = true
	}
	b := s.buf
	for s.bad == nil {
		if !s.inHeader {
			i := bytes.Index(b, s.delim)
			if i < 0 {
				b = b[max(0, len(b)-len(s.delim)+1):]
				break
			}
			b = b[i+len(s.delim):]
			s.inHeader = true
			continue
		}
		if bytes.HasPrefix(b, []byte("--")) { // the last boundary; PHP stops here
			s.inHeader = false
			b = b[2:]
			continue
		}
		end, size := headerEnd(b)
		if end < 0 {
			if len(b) > maxHeader {
				s.fail(&Problem{PartHeader, false})
			}
			break
		}
		if end > maxHeader {
			s.fail(&Problem{PartHeader, false})
			break
		}
		s.part(string(b[:end]))
		// Leave the last line break: the next boundary may follow at once.
		b = b[end+size-1:]
		s.inHeader = false
	}
	s.buf = append(s.buf[:0], b...)
}

// headerEnd finds the empty line after the headers of a part.
func headerEnd(b []byte) (end, size int) {
	for at := 0; ; {
		i := bytes.IndexByte(b[at:], '\n')
		if i < 0 {
			return -1, 0
		}
		at += i + 1
		if at < len(b) && b[at] == '\n' {
			return at, 1
		}
		if at+1 < len(b) && b[at] == '\r' && b[at+1] == '\n' {
			return at, 2
		}
	}
}

var (
	disposition = regexp.MustCompile(`(?im)^\s*content-disposition\s*:\s*(.*)$`)
	param       = regexp.MustCompile(`(?i)[;\s](name|filename)\*?\s*=\s*("(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^;\s]*)`)
)

func (s *Scanner) part(header string) {
	s.parts++
	if s.parts > maxParts {
		s.fail(&Problem{ManyParts, true})
		return
	}
	if strings.Count(header, "\n") > 20 {
		s.fail(&Problem{PartHeader, false})
		return
	}
	lines := disposition.FindAllStringSubmatch(header, -1)
	if len(lines) != 1 || !strings.HasPrefix(strings.ToLower(lines[0][1]), "form-data") {
		s.fail(&Problem{OddForm, false})
		return
	}
	named, file := false, false
	for _, m := range param.FindAllStringSubmatch(lines[0][1], -1) {
		v := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		if strings.EqualFold(m[1], "name") {
			if named || v == "" {
				s.fail(&Problem{OddName, false})
			}
			named = true
			s.fail(name(v, maxName))
			continue
		}
		file = true
		if plain := strings.ReplaceAll(v, `\`, ""); len(v) > maxName || strings.IndexByte(v, 0) >= 0 {
			s.fail(&Problem{LongName, false})
		} else if code.MatchString(plain) {
			s.fail(&Problem{CodeInName, true})
		}
	}
	if !named {
		s.fail(&Problem{OddName, false})
	}
	if file {
		if s.files++; s.files > maxFiles {
			s.fail(&Problem{ManyParts, true})
		}
	}
}

// Guard passes a body through and ends it with the Problem as error as soon as
// one shows up. The backend then has an unfinished request, which it drops.
func Guard(body io.ReadCloser, contentType string, stop func(*Problem) bool) io.ReadCloser {
	return &guard{body, NewScanner(contentType), stop}
}

type guard struct {
	io.ReadCloser
	s    *Scanner
	stop func(*Problem) bool // false: let it pass
}

func (g *guard) Read(p []byte) (int, error) {
	n, err := g.ReadCloser.Read(p)
	if g.s != nil {
		bad := g.s.scan(p[:n])
		if err == io.EOF {
			bad = g.s.end(bad)
		}
		if bad != nil {
			if g.stop(bad) {
				return 0, bad
			}
			g.s = nil
		}
	}
	return n, err
}
