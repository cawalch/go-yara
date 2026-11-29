package compiler

import (
	"fmt"
	"slices"
	"testing"
)

// The memo must reproduce the ungated verification path, including the fullword
// flag, which byte-identical entries can disagree on.
func TestTextVerifyMemoMatchesVerificationPath(t *testing.T) {
	program, err := NewCompiler().CompileSource(`
rule plain_ab { strings: $a = "abc" condition: $a }
rule word_ab { strings: $a = "abc" fullword condition: $a }
rule word_ab2 { strings: $a = "abc" fullword condition: $a }
rule wide_word_ab { strings: $a = "abc" wide fullword condition: $a }
`)
	if err != nil {
		t.Fatalf("CompileSource() error = %v", err)
	}
	runMemoCases(t, program, []memoCase{
		// Offsets 2 and 8 verify; the fullword entries share bytes with plain_ab.
		{data: []byte("  abc   \x61\x00\x62\x00\x63\x00 "), want: []string{
			"plain_ab:$a:2", "wide_word_ab:$a:8", "word_ab2:$a:2", "word_ab:$a:2"}},
		// Same offsets and keys, every fullword entry now rejects.
		{data: []byte("xxabcxx\x00\x61\x00\x62\x00\x63\x00 "), want: []string{"plain_ab:$a:2"}},
	})
}

// A reused Scanner must not carry a verdict into the next data buffer, so both
// candidates here share one key whose verdict flips between scans.
func TestTextVerifyMemoResetsBetweenDataBuffers(t *testing.T) {
	program, err := NewCompiler().CompileSource(`
rule word_ab { strings: $a = "abc" fullword condition: $a }
rule word_ab2 { strings: $a = "abc" fullword condition: $a }
`)
	if err != nil {
		t.Fatalf("CompileSource() error = %v", err)
	}
	runMemoCases(t, program, []memoCase{
		{data: []byte("  abc  "), want: []string{"word_ab2:$a:2", "word_ab:$a:2"}},
		{data: []byte("xxabcxx"), want: nil},
	})
}

type memoCase struct {
	data []byte
	want []string
}

// runMemoCases scans every case through one reused Scanner and through a Scanner
// whose OnPatternProfile hook bypasses the memo, which acts as the oracle.
func runMemoCases(t *testing.T, program *CompiledProgram, cases []memoCase) {
	t.Helper()
	memo := NewScanner(program)
	defer memo.Close()
	bypass := NewScanner(program, WithHooks(ScanHooks{OnPatternProfile: func(PatternProfile) {}}))
	defer bypass.Close()

	for index, tc := range cases {
		got := scanSnapshot(t, memo, tc.data)
		if !slices.Equal(got, tc.want) {
			t.Errorf("case %d memoised matches = %v, want %v", index, got, tc.want)
		}
		if ref := scanSnapshot(t, bypass, tc.data); !slices.Equal(ref, got) {
			t.Errorf("case %d bypass matches = %v, memoised matches = %v", index, ref, got)
		}
	}
}

func scanSnapshot(t *testing.T, scanner *Scanner, data []byte) []string {
	t.Helper()
	result, err := scanner.Scan(data)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	var lines []string
	for rule, ids := range result.Matches {
		for id, matches := range ids {
			for _, m := range matches {
				lines = append(lines, fmt.Sprintf("%s:%s:%d", rule, id, m.Offset))
			}
		}
	}
	slices.Sort(lines)
	return lines
}
