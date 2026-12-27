package detect

// matcher is an Aho-Corasick automaton. It finds in one pass which rules have
// one of their words in a value, so the regular expressions of all other rules
// never run.
type matcher struct {
	class  [256]uint8 // byte -> column
	width  int
	next   []uint16 // state*width + column -> state
	output [][]uint16
}

func newMatcher(words map[string][]uint16) *matcher {
	m := &matcher{width: 1}
	for w := range words {
		for i := 0; i < len(w); i++ {
			if m.class[w[i]] == 0 {
				m.class[w[i]] = uint8(m.width)
				m.width++
			}
		}
	}
	row := make([]uint16, m.width)
	m.next = append(m.next, row...)
	m.output = append(m.output, nil)
	for w, ids := range words {
		s := 0
		for i := 0; i < len(w); i++ {
			at := s*m.width + int(m.class[w[i]])
			if m.next[at] == 0 {
				m.next = append(m.next, row...)
				m.output = append(m.output, nil)
				m.next[at] = uint16(len(m.output) - 1)
			}
			s = int(m.next[at])
		}
		m.output[s] = append(m.output[s], ids...)
	}
	// Breadth first: complete the failure transitions.
	fail := make([]int, len(m.output))
	var queue []int
	for c := 1; c < m.width; c++ {
		if s := int(m.next[c]); s != 0 {
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		m.output[s] = append(m.output[s], m.output[fail[s]]...)
		for c := 1; c < m.width; c++ {
			at := s*m.width + c
			f := m.next[fail[s]*m.width+c]
			if t := int(m.next[at]); t != 0 {
				fail[t] = int(f)
				queue = append(queue, t)
			} else {
				m.next[at] = f
			}
		}
	}
	return m
}

// scan calls found for each word that ends at byte end of s.
func (m *matcher) scan(s string, found func(rule uint16, end int)) {
	state := 0
	for i := 0; i < len(s); i++ {
		c := m.class[s[i]]
		if c == 0 {
			state = 0
			continue
		}
		state = int(m.next[state*m.width+int(c)])
		for _, r := range m.output[state] {
			found(r, i+1)
		}
	}
}
