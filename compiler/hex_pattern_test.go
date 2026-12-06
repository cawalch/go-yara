package compiler

import (
	"reflect"
	"testing"
)

func TestFindHexMatchesLimit(t *testing.T) {
	pattern, err := newStringCompiler().parseHexPattern("{ [0-2] AA }")
	if err != nil {
		t.Fatalf("parseHexPattern() error = %v", err)
	}
	data := []byte{0xAA, 0xAA, 0xAA}
	all := FindHexMatches(pattern, data)
	if len(all) != 6 {
		t.Fatalf("FindHexMatches() returned %d matches, want 6", len(all))
	}

	for _, tt := range []struct {
		name      string
		data      []byte
		limit     int
		want      []Match
		truncated bool
	}{
		{"below match count", data, 2, all[:2], true},
		{"exact match count", data, len(all), all, false},
		{"above match count", data, len(all) + 1, all, false},
		{"zero limit", data, 0, nil, true},
		{"negative limit", data, -1, nil, true},
		{"no matches at zero limit", []byte{0xBB}, 0, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, truncated := FindHexMatchesLimit(pattern, tt.data, tt.limit)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("matches = %+v, want %+v", got, tt.want)
			}
			if truncated != tt.truncated {
				t.Errorf("truncated = %t, want %t", truncated, tt.truncated)
			}
		})
	}
}

func TestFindHexMatchesCancelableXorWithoutAnchor(t *testing.T) {
	compiler := newStringCompiler()
	pattern, err := compiler.parseHexPattern("{ ?? ?? }")
	if err != nil {
		t.Fatalf("parseHexPattern() error = %v", err)
	}
	pattern.XorKeys = []byte{0x42}
	ctx := t.Context()

	matches := findHexMatches(pattern, []byte{1, 2, 3, 4}, ctx.Done())
	if len(matches) != 3 {
		t.Fatalf("findHexMatches() returned %d matches, want 3", len(matches))
	}
	for index, match := range matches {
		if match.Offset != int64(index) || match.Length != 2 {
			t.Fatalf("match[%d] = %+v, want offset %d length 2", index, match, index)
		}
	}
}

func TestHexPatternMatching(t *testing.T) {
	sc := newStringCompiler()
	tests := []struct {
		name    string
		pattern string
		data    []byte
		expect  int
	}{
		{
			name:    "wildcard",
			pattern: "{ 41 ?? 43 }",
			data:    []byte{0x41, 0x99, 0x43},
			expect:  1,
		},
		{
			name:    "masked",
			pattern: "{ A? }",
			data:    []byte{0xAF},
			expect:  1,
		},
		{
			name:    "jump",
			pattern: "{ 41 [1-2] 43 }",
			data:    []byte{0x41, 0x99, 0x43},
			expect:  1,
		},
		{
			name:    "alternative",
			pattern: "{ 41 ( 42 | 43 ) }",
			data:    []byte{0x41, 0x43},
			expect:  1,
		},
		{
			name:    "xor_single_key",
			pattern: "{ 41 42 }",
			data:    []byte{0x40, 0x43},
			expect:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hexPattern, err := sc.parseHexPattern(tt.pattern)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if tt.name == "xor_single_key" {
				hexPattern.XorKeys = []byte{0x01}
			}
			matches := FindHexMatches(hexPattern, tt.data)
			if len(matches) != tt.expect {
				t.Fatalf("matches %d, want %d", len(matches), tt.expect)
			}
		})
	}
}

// generateData creates a byte slice of the given size with deterministic content.
func generateData(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i % 251) // prime for variety
	}
	return data
}

// BenchmarkFindHexMatches_Simple benchmarks a simple 4-byte literal pattern.
func BenchmarkFindHexMatches_Simple(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ DE AD BE EF }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_Jump benchmarks a pattern with a jump (variable gap).
func BenchmarkFindHexMatches_Jump(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ 0A 0B [2-4] 0C 0D }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_Alt benchmarks a pattern with alternatives.
func BenchmarkFindHexMatches_Alt(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ 0A ( 1A | 2A | 3A ) 0B }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_Wildcard benchmarks a pattern with wildcards.
func BenchmarkFindHexMatches_Wildcard(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ 0A ?? ?? 0B }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_Xor benchmarks XOR matching with a single key.
func BenchmarkFindHexMatches_Xor(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ DE AD BE EF }")
	pat.XorKeys = []byte{0x42}
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_XorWide benchmarks XOR matching with 256 keys.
func BenchmarkFindHexMatches_XorWide(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ DE AD BE EF }")
	keys := make([]byte, 256)
	for i := range keys {
		keys[i] = byte(i)
	}
	pat.XorKeys = keys
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_NoAnchor benchmarks a pattern with no anchor byte
// (wildcard-only prefix), forcing brute-force fallback.
func BenchmarkFindHexMatches_NoAnchor(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ ?? ?? DE AD }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// BenchmarkFindHexMatches_Complex benchmarks a realistic complex hex pattern.
func BenchmarkFindHexMatches_Complex(b *testing.B) {
	sc := newStringCompiler()
	pat, _ := sc.parseHexPattern("{ 50 45 00 00 [0-2] 4C 01 }")
	data := generateData(100_000)

	b.ResetTimer()
	for b.Loop() {
		FindHexMatches(pat, data)
	}
}

// TestFindHexMatchesAdditional tests edge cases for the optimized matcher.
func TestFindHexMatchesAdditional(t *testing.T) {
	sc := newStringCompiler()

	tests := []struct {
		name    string
		pattern string
		xorKeys []byte
		data    []byte
		expect  int
	}{
		{
			name:    "no_match_in_data",
			pattern: "{ DE AD BE EF }",
			data:    []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05},
			expect:  0,
		},
		{
			name:    "match_at_start",
			pattern: "{ 41 42 43 }",
			data:    []byte{0x41, 0x42, 0x43, 0x00, 0x00},
			expect:  1,
		},
		{
			name:    "match_at_end",
			pattern: "{ 41 42 43 }",
			data:    []byte{0x00, 0x00, 0x41, 0x42, 0x43},
			expect:  1,
		},
		{
			name:    "multiple_matches",
			pattern: "{ 41 42 }",
			data:    []byte{0x41, 0x42, 0x00, 0x41, 0x42},
			expect:  2,
		},
		{
			name:    "wildcard_prefix_no_anchor",
			pattern: "{ ?? 41 42 }",
			data:    []byte{0xFF, 0x41, 0x42, 0x00},
			expect:  1,
		},
		{
			name:    "xor_match",
			pattern: "{ 41 42 }",
			xorKeys: []byte{0x01},
			data:    []byte{0x40, 0x43},
			expect:  1,
		},
		{
			name:    "xor_multi_key_match",
			pattern: "{ 41 42 43 }",
			xorKeys: []byte{0x10, 0x20, 0x30},
			data:    []byte{0x00, 0x41 ^ 0x20, 0x42 ^ 0x20, 0x43 ^ 0x20, 0x00},
			expect:  1,
		},
		{
			name:    "xor_multi_key_with_wildcard",
			pattern: "{ 41 42 ?? 44 45 }",
			xorKeys: []byte{0x01, 0x02, 0x03},
			data:    []byte{0x41 ^ 0x02, 0x42 ^ 0x02, 0x99, 0x44 ^ 0x02, 0x45 ^ 0x02},
			expect:  1,
		},
		{
			name:    "xor_multi_key_with_jump",
			pattern: "{ 41 42 [1-2] 44 45 }",
			xorKeys: []byte{0x05, 0x0A},
			data:    []byte{0x41 ^ 0x0A, 0x42 ^ 0x0A, 0x00, 0x44 ^ 0x0A, 0x45 ^ 0x0A},
			expect:  1,
		},
		{
			name:    "xor_diff_coincidence_key_rejected",
			pattern: "{ 41 42 43 }",
			xorKeys: []byte{0x10},                                  // only key 0x10 allowed
			data:    []byte{0x41 ^ 0x20, 0x42 ^ 0x20, 0x43 ^ 0x20}, // diff matches, but key is 0x20
			expect:  0,
		},
		{
			name:    "xor_all_keys_256",
			pattern: "{ DE AD BE EF }",
			xorKeys: func() []byte {
				keys := make([]byte, 256)
				for i := range keys {
					keys[i] = byte(i)
				}
				return keys
			}(),
			data:   []byte{0x00, 0xDE ^ 0x7A, 0xAD ^ 0x7A, 0xBE ^ 0x7A, 0xEF ^ 0x7A, 0x00},
			expect: 1,
		},
		{
			name:    "xor_no_match",
			pattern: "{ DE AD }",
			xorKeys: []byte{0x42},
			data:    []byte{0x00, 0x01, 0x02},
			expect:  0,
		},
		{
			name:    "nested_alt",
			pattern: "{ 41 ( 42 | 43 ) ( 44 | 45 ) }",
			data:    []byte{0x41, 0x43, 0x45},
			expect:  1,
		},
		{
			name:    "jump_zero",
			pattern: "{ 41 [0-1] 42 }",
			data:    []byte{0x41, 0x42},
			expect:  1, // only [0] works: 41 42 matches at start=0
		},
		{
			name:    "empty_data",
			pattern: "{ 41 42 }",
			data:    []byte{},
			expect:  0,
		},
		{
			name:    "single_byte_data",
			pattern: "{ 41 }",
			data:    []byte{0x41},
			expect:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hexPattern, err := sc.parseHexPattern(tt.pattern)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if tt.xorKeys != nil {
				hexPattern.XorKeys = tt.xorKeys
			}
			matches := FindHexMatches(hexPattern, tt.data)
			if len(matches) != tt.expect {
				t.Fatalf("matches %d, want %d (matches: %v)", len(matches), tt.expect, matches)
			}
		})
	}
}

// TestFindAnchorByte tests the anchor byte extraction logic.
func TestFindAnchorByte(t *testing.T) {
	sc := newStringCompiler()

	tests := []struct {
		name     string
		pattern  string
		wantOK   bool
		wantByte byte
	}{
		{
			name:     "first_byte_literal",
			pattern:  "{ DE AD BE EF }",
			wantOK:   true,
			wantByte: 0xDE,
		},
		{
			name:     "wildcard_prefix",
			pattern:  "{ ?? DE AD }",
			wantOK:   true,
			wantByte: 0xDE, // finds anchor after wildcard
		},
		{
			name:     "after_jump",
			pattern:  "{ [2-4] DE AD }",
			wantOK:   true,
			wantByte: 0xDE,
		},
		{
			name:    "only_wildcards",
			pattern: "{ ?? ?? ?? }",
			wantOK:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hexPattern, err := sc.parseHexPattern(tt.pattern)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			anchor := findAnchorByte(hexPattern.Tokens)
			if anchor.ok != tt.wantOK {
				t.Fatalf("ok=%v, want %v", anchor.ok, tt.wantOK)
			}
			if tt.wantOK && anchor.byteVal != tt.wantByte {
				t.Fatalf("byte=0x%02X, want 0x%02X", anchor.byteVal, tt.wantByte)
			}
		})
	}
}

// TestParseHexPatternRejectsEmptyAlternatives is a regression test for empty
// alternative branches in hex groups. Upstream YARA's hex grammar requires
// every alternative to contain at least one token ('alternatives : tokens |
// alternatives '|' tokens'), so (), (|), (DE|), (|DE), and whitespace-only
// groups are invalid. Previously these compiled silently into a degenerate
// HexTokenAlt with empty alternatives; one such input ({()()() (00 00 (|) )})
// also triggered a slice-out-of-bounds panic (fixed in #141) before the
// panic guard landed. They must now produce a clean compile error.
func TestParseHexPatternRejectsEmptyAlternatives(t *testing.T) {
	sc := &stringCompiler{}

	for _, tt := range []struct {
		name    string
		pattern string
	}{
		{"empty group", "{ () }"},
		{"empty alt both", "{ (|) }"},
		{"empty alt left", "{ (|DE AD) }"},
		{"empty alt right", "{ (DE AD|) }"},
		{"whitespace only group", "{ (   ) }"},
		{"nested empty alt", "{ ()()() (00 00 (|) ) }"}, // PR #141 crash input
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := sc.parseHexPattern(tt.pattern)
			if err == nil {
				t.Fatalf("parseHexPattern(%q) succeeded; expected an error for an empty alternative", tt.pattern)
			}
		})
	}
}

// TestParseHexPatternAcceptsValidAlternatives guards against over-rejecting:
// single-branch groups and nested alternatives must still compile.
func TestParseHexPatternAcceptsValidAlternatives(t *testing.T) {
	sc := &stringCompiler{}

	for _, tt := range []struct {
		name         string
		pattern      string
		wantAltCount int // number of top-level alternative branches expected
	}{
		{"single branch group", "{ (DE AD) }", 1},
		{"two alternatives", "{ (DE|AD) }", 2},
		{"three alternatives", "{ (DE|AD|BE) }", 3},
		{"nested alternatives", "{ (AA (BB|CC)) }", 1}, // outer group has 1 branch (the nested alt is a sub-token)
	} {
		t.Run(tt.name, func(t *testing.T) {
			pat, err := sc.parseHexPattern(tt.pattern)
			if err != nil {
				t.Fatalf("parseHexPattern(%q) error = %v", tt.pattern, err)
			}
			// Find the HexTokenAlt token and check its branch count.
			for _, tok := range pat.Tokens {
				if tok.Kind == HexTokenAlt {
					if len(tok.Alternatives) != tt.wantAltCount {
						t.Errorf("alternatives: got %d branches, want %d", len(tok.Alternatives), tt.wantAltCount)
					}
					return
				}
			}
			t.Fatalf("no HexTokenAlt found in parsed pattern")
		})
	}
}

func TestFindHexMatchesEachEarlyTermination(t *testing.T) {
	sc := newStringCompiler()
	pat, err := sc.parseHexPattern("{ AA BB }")
	if err != nil {
		t.Fatalf("parseHexPattern() error = %v", err)
	}

	data := []byte{0xAA, 0xBB, 0x00, 0xAA, 0xBB, 0x00, 0xAA, 0xBB}
	var seen []Match
	findHexMatchesEach(pat, data, nil, nil, func(m Match) bool {
		seen = append(seen, m)
		return false // Abort after first match
	})

	if len(seen) != 1 {
		t.Fatalf("expected exactly 1 match on early abort, got %d", len(seen))
	}
	if seen[0].Offset != 0 || seen[0].Length != 2 {
		t.Fatalf("unexpected match: %+v", seen[0])
	}
}

func TestFindHexMatchesEachNonLinearEarlyTermination(t *testing.T) {
	sc := newStringCompiler()
	pat, err := sc.parseHexPattern("{ AA [1-3] ( BB | CC ) }")
	if err != nil {
		t.Fatalf("parseHexPattern() error = %v", err)
	}

	data := []byte{0xAA, 0x01, 0xBB, 0xAA, 0x02, 0xCC}
	var seen []Match
	var scratch hexMatchScratch
	findHexMatchesEach(pat, data, nil, &scratch, func(m Match) bool {
		seen = append(seen, m)
		return false // Abort after first match
	})

	if len(seen) != 1 {
		t.Fatalf("expected exactly 1 match on early abort, got %d", len(seen))
	}
	if seen[0].Offset != 0 || seen[0].Length != 3 {
		t.Fatalf("unexpected match: %+v", seen[0])
	}
}
