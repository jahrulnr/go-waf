package detect

// Kind is the coarse shape of a value. Profiles store only this, never the
// value itself.
type Kind uint8

const (
	KindEmpty  Kind = iota
	KindNumber      // digits, a sign and one dot
	KindToken       // letters, digits, - and _ and .
	KindWords       // plus spaces, commas, @, : / + and non-ASCII letters
	KindText        // plus ordinary punctuation
	KindMarkup      // anything else: quotes, brackets, code
)

var kindNames = [...]string{"empty", "number", "token", "words", "text", "markup"}

func (k Kind) String() string { return kindNames[k] }

var byteKind = func() (t [256]Kind) {
	for i := range t {
		c := byte(i)
		switch {
		case c >= '0' && c <= '9':
			t[i] = KindNumber
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-', c == '_', c == '.':
			t[i] = KindToken
		case c >= 0x80, c == ' ', c == ',', c == '@', c == ':', c == '/', c == '+':
			t[i] = KindWords
		case c == '!', c == '?', c == '#', c == '*', c == '%', c == '&', c == '=', c == '\n', c == '\r', c == '\t', c == '~':
			t[i] = KindText
		default:
			t[i] = KindMarkup
		}
	}
	return
}()

// KindOf returns the simplest kind that fits the whole value.
func KindOf(v string) Kind {
	if v == "" {
		return KindEmpty
	}
	k := KindEmpty
	dots := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if b := byteKind[c]; b > k {
			k = b
		}
		if c == '.' {
			dots++
		}
	}
	if k == KindToken { // a signed or decimal number is still a number
		num := dots <= 1
		for i := 0; i < len(v) && num; i++ {
			c := v[i]
			num = (c >= '0' && c <= '9') || c == '.' || (c == '-' && i == 0 && len(v) > 1)
		}
		if num {
			return KindNumber
		}
	}
	return k
}
