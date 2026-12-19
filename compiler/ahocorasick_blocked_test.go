package compiler

import (
	"bytes"
	"context"
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"

	"github.com/cawalch/go-yara/regex"
)

func TestBlockedTransitionsParity(t *testing.T) {
	trie := newacAutomaton()
	// The folded xa must fall back to the case-sensitive a only for lowercase input.
	for i, p := range []string{"xa", "a", "ab", "abc", "abc", "bc", "c", "xabc", "\xff\x00a", "de", "ad", "a\xff"} {
		var flags regex.Flags
		if i == 0 {
			flags = regex.FlagsNoCase
		}
		if err := trie.AddStringWithFlags(strconv.Itoa(i), []byte(p), false, false, flags); err != nil {
			t.Fatal(err)
		}
	}
	flat := trie.Clone()
	if err := flat.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, hot := range []int{1, 2} {
		ac := trie.Clone()
		ac.collectRootBytes()
		n := len(ac.trieStates)
		b := &sparseBuildState{ac: ac, numStates: n, hasOutput: make([]bool, n), outputRanges: make([][2]int32, n)}
		ac.blocked = buildBlockedTransitions(b, hot)
		ac.hasOutput, ac.outputs, ac.outputRanges = b.hasOutput, b.retainedOutputs, b.outputRanges
		ac.stateCount, ac.compiled = b.numStates, true
		checkBlockedRows(t, flat, ac)
		gate := &compactPrefilter{automaton: ac, accepting: make([]bool, ac.stateCount)}
		for i, r := range ac.outputRanges {
			gate.accepting[i] = slices.Contains(ac.outputs[r[0]:r[1]], int32(1))
		}
		for _, input := range []string{"xA", "Xa", "xabcabc", "xbcde", "xAbc", "\xff\x00a", "ada\xffabc", "miss"} {
			data := []byte(input)
			want := collectACBuildMatches(flat, data)
			if got := collectACBuildMatches(ac, data); !slices.Equal(got, want) {
				t.Fatalf("hot=%d input=%q: got %v, want %v", hot, input, got, want)
			}
			accepted := slices.ContainsFunc(want, func(m acMatch) bool { return m.StringIndex == 1 })
			if compactPrefilterMatchesAbsent(data, gate) == accepted {
				t.Fatalf("hot=%d input=%q: want accepting=%v", hot, input, accepted)
			}
		}
		var stopped []acMatch
		ac.Search([]byte("abcabc"), func(m acMatch) bool {
			stopped = append(stopped, m)
			return len(stopped) < 3
		})
		if want := collectACBuildMatches(flat, []byte("abcabc"))[:3]; !slices.Equal(stopped, want) {
			t.Fatalf("early stop: got %v, want %v", stopped, want)
		}
		if got, want := canceledACMatches(ac.Clone()), canceledACMatches(flat); !slices.Equal(got, want) {
			t.Fatalf("cancellation: got %d matches, want %d", len(got), len(want))
		}
	}
}

// State IDs differ. Walk both machines together and compare every reachable
// transition, including failure edges and the order of inherited outputs.
func checkBlockedRows(t *testing.T, flat, ac *acAutomaton) {
	t.Helper()
	queue := []uint16{0}
	ids := map[uint16]int32{0: 0}
	for head := 0; head < len(queue); head++ {
		f := queue[head]
		s := ids[f]
		x, y := flat.outputRanges[f], ac.outputRanges[s]
		if flat.hasOutput[f] != ac.hasOutput[s] || !slices.Equal(flat.outputs[x[0]:x[1]], ac.outputs[y[0]:y[1]]) {
			t.Fatalf("different outputs for flat state %d and blocked state %d", f, s)
		}
		for c, next := range &flat.transitions16[f] {
			got := ac.blocked.next(s, byte(c))
			if want, seen := ids[next]; !seen {
				ids[next] = got
				queue = append(queue, next)
			} else if got != want {
				t.Fatalf("blocked state %d byte %x reached %d, want %d", s, c, got, want)
			}
		}
	}
}

func canceledACMatches(ac *acAutomaton) []acMatch {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var matches []acMatch
	ac.SearchWithCancel(bytes.Repeat([]byte("a"), 2*scanCancellationInterval), ctx.Done(), func(m acMatch) bool {
		matches = append(matches, m)
		if len(matches) == 10 {
			cancel()
		}
		return true
	})
	return matches
}

// Exercise the production selection threshold with all root bytes and deep
// suffixes, including a transition out of the last block of each row.
func TestLargeAlphabetBlockedTable(t *testing.T) {
	ac := newacAutomaton()
	for i := range 256 {
		if err := ac.AddString(strconv.Itoa(i), bytes.Repeat([]byte{byte(i)}, 513), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := ac.Compile(); err != nil {
		t.Fatal(err)
	}
	if err := ac.Validate(); err != nil {
		t.Fatal(err)
	}
	if ac.blocked == nil || len(ac.transitions32) != 0 || ac.EstimateMemoryUsage() >= ac.stateCount*512 {
		t.Fatalf("expected compressed rows for %d states, estimated %d bytes", ac.stateCount, ac.EstimateMemoryUsage())
	}
	data := bytes.Repeat([]byte{255}, 514)
	data = append(data, make([]byte, 513)...)
	matches := collectACBuildMatches(ac, data)
	if len(matches) != 3 || matches[0].StringIndex != 255 || matches[1].Backtrack != 1 || matches[2].StringIndex != 0 || matches[2].Backtrack != 514 {
		t.Fatalf("matches = %v", matches)
	}
	ac.Reset()
	if ac.blocked != nil {
		t.Fatal("Reset retained blocked transitions")
	}
}

// A path with no internal suffixes needs just one inline edge per state.
// Introduce a second path falling back to it to exercise lazy promotion.
func TestBlockedInlineSuffix(t *testing.T) {
	for _, shared := range []bool{false, true} {
		ac := newacAutomaton()
		word := []byte("abcdefghijklmnopqrstuvwxyz")
		if err := ac.AddString("a", word, false, false); err != nil {
			t.Fatal(err)
		}
		if shared {
			if err := ac.AddString("b", []byte("!abcd?"), false, false); err != nil {
				t.Fatal(err)
			}
		}
		flat := ac.Clone()
		if err := flat.Compile(); err != nil {
			t.Fatal(err)
		}
		ac.collectRootBytes()
		n := len(ac.trieStates)
		b := &sparseBuildState{ac: ac, numStates: n, hasOutput: make([]bool, n), outputRanges: make([][2]int32, n)}
		ac.blocked = buildBlockedTransitions(b, 1)
		ac.hasOutput, ac.outputs, ac.outputRanges = b.hasOutput, b.retainedOutputs, b.outputRanges
		checkBlockedRows(t, flat, ac)
		want := 0
		if shared {
			want = 1 // Only the divergent edge after abcd needs a complete fallback.
		}
		if got := len(ac.blocked.rows); got != want {
			t.Fatalf("shared=%v: materialized %d rows, want %d", shared, got, want)
		}
	}
}

// Exercise both mostly independent paths and a failure link at every depth.
func BenchmarkBlockedPaths(b *testing.B) {
	for _, kind := range []string{"distinct", "repeated"} {
		b.Run(kind, func(b *testing.B) {
			rng := rand.New(rand.NewPCG(1, 2))
			var patterns [256][]byte
			for i := range patterns {
				pattern := bytes.Repeat([]byte{byte(i)}, 513)
				if kind == "distinct" {
					for j := 1; j < len(pattern); j++ {
						pattern[j] = byte(rng.Uint32())
					}
				}
				patterns[i] = pattern
			}
			var ac *acAutomaton
			b.ReportAllocs()
			for b.Loop() {
				ac = newacAutomaton()
				for i, p := range patterns {
					if err := ac.AddString(strconv.Itoa(i), p, false, false); err != nil {
						b.Fatal(err)
					}
				}
				if err := ac.Compile(); err != nil {
					b.Fatal(err)
				}
			}
			if ac.blocked == nil {
				b.Fatal("expected blocked table")
			}
			b.ReportMetric(float64(ac.EstimateMemoryUsage()), "estimated-B")
		})
	}
}
