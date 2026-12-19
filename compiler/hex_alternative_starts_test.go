package compiler

import (
	"slices"
	"testing"
)

func TestHexAlternativeStarts(t *testing.T) {
	for _, tc := range []struct {
		source string
		keys   []byte
		data   string
		want   []int64
	}{
		{"{ ( 41 | 41 42 | 41 | 42 ) }", nil, "XAB", []int64{1, 1, 1, 2}},
		{"{ ( 41 | 42 ) }", []byte{0x20}, "Xab", []int64{1, 2}},
		{"{ ( 41 | 42 ) }", []byte{0x20, 0}, "AaBb", []int64{0, 1, 2, 3}},
		{"{ ( 41 | ~42 ) }", nil, "XAB", []int64{0, 1, 1}},
		{"{ ( 41 | 5? ) }", nil, "XAB", []int64{0, 1}},
		{"{ ( 41 | ( 42 | 43 ) ) }", nil, "XABC", []int64{1, 2, 3}},
	} {
		pattern, err := newStringCompiler().parseHexPattern(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		pattern.XorKeys = tc.keys
		var offsets []int64
		findHexMatchesEach(pattern, []byte(tc.data), nil, nil, func(m Match) bool {
			offsets = append(offsets, m.Offset)
			return true
		})
		if !slices.Equal(offsets, tc.want) {
			t.Errorf("%s keys %x: offsets %v, want %v", tc.source, tc.keys, offsets, tc.want)
		}
	}
}

func BenchmarkHexLeadingAlternatives(b *testing.B) {
	pattern, err := newStringCompiler().parseHexPattern("{ ( 41 42 | 43 44 | 45 46 | 47 48 ) ?? ( 59 | 5A ) }")
	if err != nil {
		b.Fatal(err)
	}
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte(i)
	}
	var scratch hexMatchScratch
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		findHexMatchesEach(pattern, data, nil, &scratch, func(Match) bool {
			b.Fatal("unexpected match")
			return false
		})
	}
}
