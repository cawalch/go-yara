package compiler

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cawalch/go-yara/regex"
)

func TestSearchIterWithCancelStopsDenseScan(t *testing.T) {
	automaton := newacAutomaton()
	if err := automaton.AddString("$a", []byte("a"), false, false); err != nil {
		t.Fatalf("AddString() error = %v", err)
	}
	if err := automaton.Compile(); err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	data := []byte(strings.Repeat("a", 4*scanCancellationInterval))
	count := 0
	for range automaton.searchIterWithCancel(data, ctx.Done()) {
		count++
		if count == 100 {
			cancel()
		}
	}
	if count != scanCancellationInterval {
		t.Fatalf(
			"context-aware scan yielded %d matches after cancellation, want %d",
			count,
			scanCancellationInterval,
		)
	}
}

func TestSearchIterWithCancelPreservesSparseBoundaryMatches(t *testing.T) {
	automaton := newacAutomaton()
	pattern := []byte("boundary-pattern")
	if err := automaton.AddString("$a", pattern, false, false); err != nil {
		t.Fatalf("AddString() error = %v", err)
	}
	if err := automaton.Compile(); err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	data := []byte(strings.Repeat("x", 2*cancelableSearchWindow))
	start := cancelableSearchWindow - len(pattern)/2
	copy(data[start:], pattern)
	ctx := t.Context()

	want := slices.Collect(automaton.SearchIter(data))
	got := slices.Collect(automaton.searchIterWithCancel(data, ctx.Done()))
	if !slices.Equal(got, want) {
		t.Fatalf("context-aware matches = %+v, want %+v", got, want)
	}
}

func TestSearchIterWithCancelPreservesSparseRootMatches(t *testing.T) {
	automaton := newacAutomaton()
	for id, pattern := range map[string]string{
		"$a": "alpha-pattern",
		"$b": "bravo-pattern",
	} {
		if err := automaton.AddString(id, []byte(pattern), false, false); err != nil {
			t.Fatalf("AddString(%s) error = %v", id, err)
		}
	}
	if err := automaton.Compile(); err != nil {
		t.Fatalf("Compile() error = %v", err)
	}

	data := []byte(strings.Repeat("x", 2*cancelableSearchWindow))
	copy(data[cancelableSearchWindow-4:], "alpha-pattern")
	copy(data[len(data)-32:], "bravo-pattern")
	ctx := t.Context()

	want := slices.Collect(automaton.SearchIter(data))
	got := slices.Collect(automaton.searchIterWithCancel(data, ctx.Done()))
	if !slices.Equal(got, want) {
		t.Fatalf("context-aware sparse-root matches = %+v, want %+v", got, want)
	}
}

func (ac *acAutomaton) searchIterWithCancel(data []byte, done <-chan struct{}) iter.Seq[acMatch] {
	return func(yield func(acMatch) bool) {
		ac.SearchWithCancel(data, done, yield)
	}
}

func TestMustACIndex(t *testing.T) {
	if got := mustACIndex(math.MaxInt32); got != math.MaxInt32 {
		t.Fatalf("mustACIndex(MaxInt32) = %d", got)
	}

	invalid := []int{-1}
	tooLarge := int64(math.MaxInt32) + 1
	if strconv.IntSize == 64 {
		invalid = append(invalid, int(tooLarge))
	}
	for _, value := range invalid {
		t.Run(strconv.Itoa(value), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("mustACIndex(%d) did not panic", value)
				}
			}()
			mustACIndex(value)
		})
	}
}

// TestACAutomaton tests the Aho-Corasick automaton
func TestACAutomaton(t *testing.T) {
	ac := newacAutomaton()

	// Test adding strings
	testStrings := []struct {
		id   string
		data string
	}{
		{"test1", "hello"},
		{"test2", "world"},
		{"test3", "hello world"},
	}

	for _, ts := range testStrings {
		err := ac.AddString(ts.id, []byte(ts.data), false, false)
		if err != nil {
			t.Errorf("Failed to add string %s: %v", ts.id, err)
		}
	}

	// Test compilation
	err := ac.Compile()
	if err != nil {
		t.Errorf("Automaton compilation failed: %v", err)
	}

	// Test search
	testData := []byte("hello world")
	var matches []acMatch
	for match := range ac.SearchIter(testData) {
		matches = append(matches, match)
	}

	if len(matches) == 0 {
		t.Error("Expected matches but found none")
	}

	// Check that we found our test strings
	found := make(map[string]bool)
	for _, match := range matches {
		found[match.StringID] = true
	}

	for _, ts := range testStrings {
		if !found[ts.id] {
			t.Errorf("Expected to find string %s in matches", ts.id)
		}
	}
}

// TestACAutomatonSearch tests pattern searching
func TestACAutomatonSearch(t *testing.T) {
	ac := newacAutomaton()

	// Add test patterns
	patterns := []string{"test", "pattern", "search"}
	for i, pattern := range patterns {
		err := ac.AddString(fmt.Sprintf("p%d", i), []byte(pattern), false, false)
		if err != nil {
			t.Errorf("Failed to add pattern %s: %v", pattern, err)
		}
	}

	// Compile automaton
	err := ac.Compile()
	if err != nil {
		t.Errorf("Automaton compilation failed: %v", err)
	}

	// Test search
	testData := []byte("This is a test pattern for searching")
	var matches []acMatch
	for match := range ac.SearchIter(testData) {
		matches = append(matches, match)
	}

	if len(matches) == 0 {
		t.Error("Expected to find matches in test data")
	}

	// Verify matches
	foundPatterns := make(map[string]bool)
	for _, match := range matches {
		foundPatterns[match.StringID] = true
	}

	// Should find "test" and "pattern"
	if !foundPatterns["p0"] || !foundPatterns["p1"] {
		t.Error("Expected to find test and pattern matches")
	}
}

func TestACAutomatonSinglePatternFastPath(t *testing.T) {
	tests := []struct {
		name    string
		pattern []byte
		flags   regex.Flags
		data    []byte
		want    []int
	}{
		{
			name:    "case sensitive overlaps",
			pattern: []byte("aba"),
			data:    []byte("ababa"),
			want:    []int{0, 2},
		},
		{
			name:    "nocase overlaps",
			pattern: []byte("aba"),
			flags:   regex.FlagsNoCase,
			data:    []byte("AbABa"),
			want:    []int{0, 2},
		},
		{
			name:    "nocase frequent first byte without match",
			pattern: []byte("exp"),
			flags:   regex.FlagsNoCase,
			data:    bytes.Repeat([]byte("e"), 256),
		},
		{
			name:    "wide nocase",
			pattern: []byte{'h', 0, 'i', 0},
			flags:   regex.FlagsWide | regex.FlagsNoCase,
			data:    []byte{'x', 0, 'H', 0, 'I', 0, 'x'},
			want:    []int{2},
		},
		{
			name:    "pattern longer than data",
			pattern: []byte("long pattern"),
			data:    []byte("short"),
		},
		{
			name:    "dense matches fall back to automaton",
			pattern: []byte("aa"),
			data:    []byte("aaaaaaaaaaaa"),
			want:    []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ac := newacAutomaton()
			if err := ac.AddStringWithFlags("single", tt.pattern, false, false, tt.flags); err != nil {
				t.Fatal(err)
			}
			if err := ac.Compile(); err != nil {
				t.Fatal(err)
			}

			var got []int
			for match := range ac.SearchIter(tt.data) {
				got = append(got, match.Backtrack)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("match offsets = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRootCandidateCursorAdvancesEachLaneMonotonically(t *testing.T) {
	cursor := newRootCandidateCursor([]rootLane{{value: 'c'}, {value: 'n'}})
	data := []byte("nxn--c-n")
	for _, query := range []struct {
		from int
		want int
	}{
		{from: 0, want: 0},
		{from: 1, want: 2},
		{from: 3, want: 5},
		{from: 6, want: 7},
		{from: 8, want: -1},
	} {
		if got := cursor.next(data, query.from); got != query.want {
			t.Fatalf("next(from=%d) = %d, want %d", query.from, got, query.want)
		}
	}
}

func TestRootCandidateCursorFoldedLane(t *testing.T) {
	cursor := newRootCandidateCursor([]rootLane{{value: 'c', isFold: true}, {value: 'n', isFold: true}})
	data := []byte("NxN--C-n")
	for _, query := range []struct {
		from int
		want int
	}{
		{from: 0, want: 0},
		{from: 1, want: 2},
		{from: 3, want: 5},
		{from: 6, want: 7},
		{from: 8, want: -1},
	} {
		if got := cursor.next(data, query.from); got != query.want {
			t.Fatalf("next(from=%d) = %d, want %d", query.from, got, query.want)
		}
	}
}

func TestACAutomatonSparseRootsWithAbsentAndDenseLanes(t *testing.T) {
	patterns := []string{"cardnumber", "cardnum", "ccnumber", "cardholder", "nameoncard"}
	ac := newacAutomaton()
	for _, pattern := range patterns {
		if err := ac.AddString(pattern, []byte(pattern), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := ac.Compile(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ac.rootBytes, []byte{'c', 'n'}) {
		t.Fatalf("root bytes = %q, want %q", ac.rootBytes, []byte{'c', 'n'})
	}

	data := bytes.Repeat([]byte("benignFillerCode123 "), 32)
	data = append(data, []byte("cardnumber cardnum ccnumber cardholder nameoncard")...)
	counts := make(map[string]int, len(patterns))
	for match := range ac.SearchIter(data) {
		counts[match.StringID]++
	}
	for _, pattern := range patterns {
		want := 1
		if pattern == "cardnum" {
			want = 2
		}
		if counts[pattern] != want {
			t.Errorf("%s matches = %d, want %d", pattern, counts[pattern], want)
		}
	}
}

// TestACAutomatonClone tests Clone method
func TestACAutomatonClone(t *testing.T) {
	ac := newacAutomaton()
	if err := ac.AddString("test", []byte("test"), false, false); err != nil {
		t.Fatalf("Failed to add string: %v", err)
	}
	if err := ac.Compile(); err != nil {
		t.Fatalf("Failed to compile: %v", err)
	}

	cloned := ac.Clone()
	if cloned == nil {
		t.Errorf("Clone() returned nil")
		return
	}

	// Clone is a simplified version that copies basic info
	if cloned.StringCount != ac.StringCount {
		t.Errorf("Clone() StringCount = %d, want %d", cloned.StringCount, ac.StringCount)
	}

	if len(cloned.strings) != len(ac.strings) || cloned.GetStateCount() != ac.GetStateCount() {
		t.Errorf(
			"Clone() strings/states = %d/%d, want %d/%d",
			len(cloned.strings), cloned.GetStateCount(), len(ac.strings), ac.GetStateCount(),
		)
	}

	matches := slices.Collect(cloned.SearchIter([]byte("test")))
	if len(matches) != 1 || matches[0].StringID != "test" {
		t.Fatalf("Clone().SearchIter() matches = %+v, want one test match", matches)
	}

	cloned.strings[0].Data[0] = 'X'
	if string(ac.strings[0].Data) != "test" {
		t.Fatal("Clone() shares internal pattern data with the original")
	}
}

// TestACAutomatonEdgeCases tests edge cases in Aho-Corasick automaton
func TestACAutomatonEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		strings []string
		wantErr bool
	}{
		{
			name:    "empty_automaton",
			strings: []string{},
			wantErr: false,
		},
		{
			name:    "single_string",
			strings: []string{"test"},
			wantErr: false,
		},
		{
			name:    "duplicate_strings",
			strings: []string{"test", "test"},
			wantErr: false,
		},
		{
			name:    "overlapping_strings",
			strings: []string{"test", "est", "st"},
			wantErr: false,
		},
		{
			name:    "prefix_strings",
			strings: []string{"a", "ab", "abc", "abcd"},
			wantErr: false,
		},
		{
			name:    "suffix_strings",
			strings: []string{"d", "cd", "bcd", "abcd"},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ac := newacAutomaton()
			for _, s := range tt.strings {
				if err := ac.AddString(s, []byte(s), false, false); err != nil {
					t.Fatalf("Failed to add string %s: %v", s, err)
				}
			}
			err := ac.Compile()
			if (err != nil) != tt.wantErr {
				t.Errorf("Compile() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSearch16RootRunParity(t *testing.T) {
	ac := newacAutomaton()
	for _, pattern := range []string{"a", "ab", "aba", "bc"} {
		if err := ac.AddString(pattern, []byte(pattern), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := ac.Compile(); err != nil {
		t.Fatal(err)
	}
	// Compare the ordinary 16-bit loop against the unchanged 32-bit loop.
	ac.teddy, ac.rootLanes = nil, nil
	if len(ac.flatClass16) > 0 {
		ac.classRoot32 = new([256]int32)
		for b, next := range ac.classRoot16 {
			ac.classRoot32[b] = int32(next)
		}
		ac.flatClass32 = make([]int32, len(ac.flatClass16))
		for i, next := range ac.flatClass16 {
			ac.flatClass32[i] = int32(next)
		}
	} else {
		ac.transitions32 = make([][256]int32, len(ac.transitions16))
		for state, row := range ac.transitions16 {
			for b, next := range row {
				ac.transitions32[state][b] = int32(next)
			}
		}
	}
	for padding := 0; padding <= 257; padding++ {
		for _, tail := range []string{"", "a", "ab", "abx bc", "ababa", "b ", "bc   "} {
			data := []byte(strings.Repeat(" ", padding) + tail)
			for _, limit := range []int{1, 100} {
				var got, want []acMatch
				if len(ac.flatClass16) > 0 {
					searchClassTable(ac, ac.classRoot16, ac.flatClass16, data, func(m acMatch) bool {
						got = append(got, m)
						return len(got) < limit
					})
					searchClassTable(ac, ac.classRoot32, ac.flatClass32, data, func(m acMatch) bool {
						want = append(want, m)
						return len(want) < limit
					})
				} else {
					searchTable(ac, ac.transitions16, data, func(m acMatch) bool {
						got = append(got, m)
						return len(got) < limit
					})
					searchTable(ac, ac.transitions32, data, func(m acMatch) bool {
						want = append(want, m)
						return len(want) < limit
					})
				}
				if !slices.Equal(got, want) {
					t.Fatalf("padding=%d tail=%q limit=%d: matches=%v, want %v", padding, tail, limit, got, want)
				}
			}
		}
	}
}

func TestRootLaneSearchBoundaryParity(t *testing.T) {
	ac := newacAutomaton()
	for _, pattern := range []string{"ab", "aba", "ba"} {
		if err := ac.AddString(pattern, []byte(pattern), false, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := ac.Compile(); err != nil {
		t.Fatal(err)
	}
	if len(ac.transitions16) == 0 || len(ac.rootLanes) != 2 {
		t.Fatal("expected a two-lane flat automaton")
	}
	ac.teddy = nil
	for _, hits := range []int{4, 5} {
		for _, offset := range []int{63, 64, 65, 127, 128, 129, 255, 256, 257} {
			data := bytes.Repeat([]byte("."), 512)
			copy(data, strings.Repeat("a", hits))
			copy(data[offset:], "ababa")
			copy(data[len(data)-3:], "aba")
			for _, limit := range []int{1, 3, 100} {
				var got, want []acMatch
				searchTable(ac, ac.transitions16, data, func(m acMatch) bool { got = append(got, m); return len(got) < limit })
				var state uint16
				for i, b := range data {
					state = ac.transitions16[state][b]
					if ac.hasOutput[state] && !ac.yieldMatches(int32(state), i, func(m acMatch) bool { want = append(want, m); return len(want) < limit }) {
						break
					}
				}
				if !slices.Equal(got, want) {
					t.Fatalf("hits=%d offset=%d limit=%d: got %v, want %v", hits, offset, limit, got, want)
				}
			}
		}
	}
}

func TestRootChildClonePrediction(t *testing.T) {
	for _, tc := range []struct {
		root  string
		flags regex.Flags
		want  bool
	}{
		{"a", 0, true},
		{"a", regex.FlagsNoCase, false},
		{"x", 0, false},
	} {
		ac := newacAutomaton()
		if err := ac.AddStringWithFlags("$pair", []byte("xa"), false, false, regex.FlagsNoCase); err != nil {
			t.Fatal(err)
		}
		if err := ac.AddStringWithFlags("$root", []byte(tc.root), false, false, tc.flags); err != nil {
			t.Fatal(err)
		}
		original := len(ac.trieStates)
		predicted := ac.needsRootChildClone()
		if err := ac.Compile(); err != nil {
			t.Fatal(err)
		}
		if predicted != tc.want || (ac.stateCount > original) != tc.want {
			t.Fatalf("root %q flags %v: predicted clone %t, states %d -> %d, want clone %t", tc.root, tc.flags, predicted, original, ac.stateCount, tc.want)
		}
	}
}
