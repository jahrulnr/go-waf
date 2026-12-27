package detect

import "strings"

// known are the words of the attack rules. They may be shown to the admin;
// every other word of a visitor's input is blanked out.
var known = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range ruleDefs {
		for _, w := range r.words {
			for _, t := range strings.FieldsFunc(w, func(c rune) bool { return c < 'a' || c > 'z' }) {
				if len(t) > 1 {
					m[t] = true
				}
			}
		}
	}
	for _, w := range strings.Fields("select from where insert update delete drop table and or not null like script img src href div span http https www com cat ls id php html http css style class color") {
		m[w] = true
	}
	return m
}()

// Mask makes a value safe to store and log: words that are not part of an
// attack pattern become x, digits become 9. At most limit bytes are kept,
// around the first special character.
func Mask(v string, limit int) string {
	n := Normalize(v)
	if at := strings.IndexAny(n, "<>'\"`|;(){}$\\"); at > limit/2 {
		n = "…" + strings.ToValidUTF8(n[at-limit/2:], "")
	}
	var b strings.Builder
	for i := 0; i < len(n) && b.Len() < limit; {
		c := n[i]
		switch {
		case isWord(uint32(c)):
			j := i
			for j < len(n) && isWord(uint32(n[j])) {
				j++
			}
			if w := n[i:j]; known[w] {
				b.WriteString(w)
			} else {
				b.WriteString(strings.Repeat("x", min(j-i, 6)))
			}
			i = j
		case c >= '0' && c <= '9':
			b.WriteByte('9')
			for i < len(n) && n[i] >= '0' && n[i] <= '9' {
				i++
			}
		case c >= 0x80:
			for i < len(n) && n[i] >= 0x80 {
				i++
			}
			b.WriteByte('x')
		case c < ' ':
			b.WriteByte(' ')
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}
