package detect

import (
	"encoding/base64"
	"html"
	"strings"
)

// maxDecode is how many layers of encoding are removed from a value.
const maxDecode = 3

// normalize undoes the encodings that are used to hide a payload and folds the
// result to lower case. layers counts the URL encodings that were still there
// after the server's own decoding.
func normalize(v string) (n string, layers int) {
	n = v
	for i := 0; i < maxDecode; i++ {
		before := n
		if strings.IndexByte(n, '%') >= 0 {
			if d := unescapeURL(n, false); d != n {
				n = d
				layers++
			}
		}
		if strings.IndexByte(n, '&') >= 0 {
			n = html.UnescapeString(n)
		}
		if strings.IndexByte(n, '\\') >= 0 {
			n = unescapeBackslash(n)
		}
		if n == before {
			break
		}
	}
	return fold(n), layers
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// unescapeURL is a lenient URL decoder: what is not a valid escape stays as it
// is, like PHP and most frameworks do. It also reads the old %uXXXX form.
func unescapeURL(s string, plus bool) string {
	if strings.IndexByte(s, '%') < 0 && !(plus && strings.IndexByte(s, '+') >= 0) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' && plus {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) {
			if h, l := hexVal(s[i+1]), hexVal(s[i+2]); h >= 0 && l >= 0 {
				b.WriteByte(byte(h<<4 | l))
				i += 2
				continue
			}
			if (s[i+1] == 'u' || s[i+1] == 'U') && i+5 < len(s) {
				if r, ok := hex4(s[i+2:]); ok {
					writeFolded(&b, r)
					i += 5
					continue
				}
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func hex4(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		h := hexVal(s[i])
		if h < 0 {
			return 0, false
		}
		r = r<<4 | rune(h)
	}
	return r, true
}

func writeFolded(b *strings.Builder, r rune) {
	if r >= 0xff01 && r <= 0xff5e { // full-width forms of ASCII
		r -= 0xfee0
	}
	b.WriteRune(r)
}

// unescapeBackslash reads \xHH, \uXXXX and \/ and leaves other backslashes,
// which are common in Windows paths and code, alone.
func unescapeBackslash(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'x', 'X':
				if i+3 < len(s) {
					if h, l := hexVal(s[i+2]), hexVal(s[i+3]); h >= 0 && l >= 0 {
						b.WriteByte(byte(h<<4 | l))
						i += 3
						continue
					}
				}
			case 'u', 'U':
				if i+5 < len(s) {
					if r, ok := hex4(s[i+2:]); ok {
						writeFolded(&b, r)
						i += 5
						continue
					}
				}
			case '/':
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// fold lowers ASCII letters, drops NUL bytes and maps the overlong UTF-8 and
// full-width spellings of ". / \ < >" to the plain character.
func fold(s string) string {
	dirty := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c >= 'A' && c <= 'Z') || c == 0 || c >= 0xc0 {
			dirty = true
			break
		}
	}
	if !dirty {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c == 0:
			continue
		case (c == 0xc0 || c == 0xc1) && i+1 < len(s):
			// Never valid UTF-8: only used to smuggle ASCII.
			c = (c&1)<<6 | s[i+1]&0x3f
			i++
		case c == 0xe0 && i+2 < len(s) && s[i+1] == 0x80:
			c = s[i+2] & 0x3f
			i += 2
		case c == 0xef && i+2 < len(s) && (s[i+1] == 0xbc || s[i+1] == 0xbd):
			r := rune(0xf000) | rune(s[i+1]&0x3f)<<6 | rune(s[i+2]&0x3f)
			if r >= 0xff01 && r <= 0xff5e {
				c = byte(r - 0xfee0)
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				i += 2
			}
		}
		b = append(b, c)
	}
	return string(b)
}

// sqlForm removes what SQL ignores, so "UN/**/ION" style tricks and odd
// spacing do not hide a statement.
func sqlForm(n string) string {
	if !strings.Contains(n, "/*") && strings.IndexAny(n, "\t\n\r\v\f\u00a0+") < 0 && !strings.Contains(n, "  ") {
		return n
	}
	var b strings.Builder
	b.Grow(len(n))
	space := false
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c == '/' && i+1 < len(n) && n[i+1] == '*' {
			if i+2 < len(n) && n[i+2] == '!' { // MySQL runs /*!50000 ... */
				i += 2
				for i+1 < len(n) && n[i+1] >= '0' && n[i+1] <= '9' {
					i++
				}
				space = true
				continue
			}
			end := strings.Index(n[i+2:], "*/")
			if end < 0 {
				b.WriteString("/*")
				i++
				continue
			}
			i += end + 3
			space = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == 0xa0 {
			space = true
			continue
		}
		if c == '*' && i+1 < len(n) && n[i+1] == '/' {
			i++
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteByte(c)
	}
	return b.String()
}

// unbase64 decodes a value that is plain text in base64. Random tokens decode
// to binary and are left alone.
func unbase64(v string) (string, bool) {
	t := strings.TrimRight(v, "=")
	if len(t) < 12 || len(t) > 1<<16 {
		return "", false
	}
	std, url := false, false
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '/':
			std = true
		case c == '-' || c == '_':
			url = true
		default:
			return "", false
		}
	}
	if std && url {
		return "", false
	}
	enc := base64.RawStdEncoding
	if url {
		enc = base64.RawURLEncoding
	}
	d, err := enc.DecodeString(t)
	if err != nil {
		return "", false
	}
	for _, c := range d {
		if c >= 0x7f || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return "", false
		}
	}
	return string(d), true
}

// DecodeText returns the text in a value that is entirely base64.
func DecodeText(s string) (string, bool) { return unbase64(s) }

// Unescape decodes a URL-encoded parameter once, the way the backend does.
func Unescape(s string) string { return unescapeURL(s, true) }

// Unescape2 is Unescape for values where "+" is a plus sign.
func Unescape2(s string) string { return unescapeURL(s, false) }

// Normalize is the form of a value that rules and model read.
func Normalize(v string) string {
	n, _ := normalize(v)
	return n
}
