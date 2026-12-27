package detect

import (
	_ "embed"
	"encoding/binary"
	"math"
)

// The classifier is a small linear model over byte triples and words. It is
// trained offline by "wafbench train" on public payload lists and recorded
// traffic (see bench/README.md) and never changes at run time.
//
// Each byte adds the weights of the features that end there. The score is the
// highest sum over any ModelWindow neighbouring bytes, so a payload weighs the
// same alone and in the middle of a long text.
const (
	ModelBits   = 16
	ModelWindow = 48
)

//go:embed model.bin
var modelFile []byte

// ModelWeights is the unpacked form of model.bin.
type ModelWeights struct {
	Bias, Scale float32
	W           []int8
}

var model = unpackModel(modelFile)

func unpackModel(b []byte) *ModelWeights {
	m := &ModelWeights{W: make([]int8, 1<<ModelBits), Bias: -20, Scale: 1}
	if len(b) != 8+1<<ModelBits {
		return m
	}
	m.Bias = math.Float32frombits(binary.LittleEndian.Uint32(b))
	m.Scale = math.Float32frombits(binary.LittleEndian.Uint32(b[4:]))
	for i, x := range b[8:] {
		m.W[i] = int8(x)
	}
	return m
}

// Pack is the inverse of unpackModel.
func (m *ModelWeights) Pack() []byte {
	b := binary.LittleEndian.AppendUint32(nil, math.Float32bits(m.Bias))
	b = binary.LittleEndian.AppendUint32(b, math.Float32bits(m.Scale))
	for _, w := range m.W {
		b = append(b, byte(w))
	}
	return b
}

// SetModel replaces the built-in weights. Only the trainer uses it.
func SetModel(m *ModelWeights) { model = m }

var modelClass = func() (t [256]uint32) {
	for i := range t {
		c := byte(i)
		switch {
		case c >= '0' && c <= '9':
			t[i] = '0'
		case c >= 0x80:
			t[i] = 0x80
		case c == '\n' || c == '\r':
			t[i] = '\n'
		case c < ' ':
			t[i] = ' '
		default:
			t[i] = uint32(c)
		}
	}
	return
}()

func isWord(c uint32) bool { return (c >= 'a' && c <= 'z') || c == '_' }

func mix(x uint32) uint32 { return (x * 0x9e3779b1) >> (32 - ModelBits) }

// Features calls add for every feature of a normalized value, with the
// position where the feature ends. The end of the value counts as one more
// position, because "--" at the very end means something else than inside.
func Features(n string, add func(pos int, id uint32)) {
	a, b := uint32(2), uint32(2) // start of value
	var word, prevWord, before uint32
	inWord := false
	for i := 0; i <= len(n); i++ {
		c := uint32(3) // end of value
		if i < len(n) {
			c = modelClass[n[i]]
		}
		if c == ' ' && b == ' ' {
			continue
		}
		add(i, mix(a<<16|b<<8|c))
		if isWord(c) {
			if !inWord {
				word, inWord, before = 2166136261, true, b
			}
			word = (word ^ c) * 16777619
		} else if inWord {
			inWord = false
			add(i, mix(word^0x5bd1e995))
			add(i, mix(word*31+before))
			add(i, mix(word*37+c+0x10000))
			add(i, mix(word*41^prevWord))
			prevWord = word
		}
		a, b = b, c
	}
}

// Classify returns the probability that a normalized value is an attack.
func Classify(n string) float32 {
	if len(n) < 3 {
		return 0
	}
	var ring [ModelWindow]int32
	var sum, best int32
	m := model
	last := 0
	Features(n, func(pos int, id uint32) {
		for last < pos {
			last++
			at := last % ModelWindow
			sum -= ring[at]
			ring[at] = 0
		}
		w := int32(m.W[id])
		ring[pos%ModelWindow] += w
		sum += w
		best = max(best, sum)
	})
	x := float64(m.Bias + m.Scale*float32(best))
	if len(n) > ModelWindow {
		// A long text has more chances to hold an odd spot.
		x -= math.Log(float64(len(n)) / ModelWindow)
	}
	return float32(1 / (1 + math.Exp(-x)))
}

func modelPoints(p float32) int {
	switch {
	case p >= 0.9999:
		return 5
	case p >= 0.995:
		return 4
	case p >= 0.97:
		return 3
	case p >= 0.85:
		return 2
	case p >= 0.6:
		return 1
	}
	return 0
}
