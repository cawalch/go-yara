package compiler

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// sharedExactTextRules mixes rules whose patterns are byte-identical, a nocase
// and case-sensitive collision that makes the automaton emit rejecting
// candidates, and two rules sharing wide bytes where only one is fullword.
const sharedExactTextRules = `
rule shared_one { strings:$t="Token-9" nocase condition:$t }
rule shared_two { strings:$t="Token-9" nocase condition:#t > 1 }
rule exact_upper { strings:$e="TOKEN-9" condition:$e }
rule exact_lower { strings:$p="token-9" condition:$p }
rule wide_plain { strings:$v="wide" wide condition:$v }
rule wide_fullword { strings:$w="wide" wide fullword condition:$w }
`

func mustCompileMemoProgram(t testing.TB, source string) *CompiledProgram {
	t.Helper()
	program, err := NewCompiler().CompileSource(source)
	require.NoError(t, err)
	return program
}

// scanWithPatternProfile runs a scan with the pattern-profile hook, which skips
// the shared-automaton verification gate and verifies while collecting matches.
func scanWithPatternProfile(t *testing.T, program *CompiledProgram, data []byte) *ScanResult {
	t.Helper()
	scanner := NewScanner(program, WithHooks(ScanHooks{OnPatternProfile: func(PatternProfile) {}}))
	defer scanner.Close()
	result, err := scanner.Scan(data)
	require.NoError(t, err)
	return result
}

func requireSameScanResults(t *testing.T, want, got *ScanResult) {
	t.Helper()
	require.Equal(t, want.RuleResults, got.RuleResults, "rule results differ")
	require.Equal(t, want.Matches, got.Matches, "matches differ")
}

func TestTextVerifyMemoMatchesPatternProfileBypass(t *testing.T) {
	program := mustCompileMemoProgram(t, sharedExactTextRules)
	wide := "w\x00i\x00d\x00e\x00"
	tests := []struct {
		name string
		data string
	}{
		{name: "upper_case_candidates", data: "TOKEN-9 TOKEN-9 " + wide + "x " + wide + " "},
		{name: "lower_case_candidates", data: "token-9 token-9 " + wide + " " + wide + "x "},
		{name: "mixed_case_candidates", data: "tOkEn-9 TOKEN-9 token-9 ToKeN-9 " + wide},
		{name: "no_candidates", data: "nothing to see here"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := []byte(tt.data)
			verified := scanWithPatternProfile(t, program, data)
			memoized := NewScanner(program)
			defer memoized.Close()
			result, err := memoized.Scan(data)
			require.NoError(t, err)
			requireSameScanResults(t, verified, result)
		})
	}
}

// TestTextVerifyMemoResetsBetweenScans rescans one reused Scanner and one reused
// buffer whose case variants sit at identical offsets. Each rewrite flips the
// verdict of a verified pattern, so any memo surviving a pass or keyed on the
// buffer rather than its contents reports stale matches.
func TestTextVerifyMemoResetsBetweenScans(t *testing.T) {
	program := mustCompileMemoProgram(t, sharedExactTextRules)
	wide := "w\x00i\x00d\x00e\x00"
	variants := []string{
		wide + "x\x00 TOKEN-9 ",
		wide + "x\x00 token-9 ",
		wide + " \x00 TOKEN-9 ",
		wide + " \x00 token-9 ",
		wide + "x\x00 TOKEN-9 ",
	}

	scanner := NewScanner(program)
	defer scanner.Close()
	data := make([]byte, len(variants[0]))
	var results []*ScanResult
	for _, variant := range variants {
		require.Len(t, variant, len(data))
		copy(data, variant)
		result, err := scanner.Scan(data)
		require.NoError(t, err)
		requireSameScanResults(t, scanWithPatternProfile(t, program, data), result)
		results = append(results, result)
	}

	require.NotEmpty(t, results[0].Matches["exact_upper"], "uppercase pattern did not match")
	require.Empty(t, results[0].Matches["exact_lower"], "lowercase pattern matched uppercase data")
	require.NotEmpty(t, results[1].Matches["exact_lower"], "lowercase pattern did not match")
	require.Empty(t, results[1].Matches["exact_upper"], "uppercase pattern matched lowercase data")
	require.NotEmpty(t, results[2].Matches["shared_one"], "nocase pattern did not match")
	require.NotEmpty(t, results[0].Matches["wide_plain"], "wide pattern never matched")
	require.Empty(t, results[0].Matches["wide_fullword"], "fullword accepted a wide pattern glued to a word")
	require.NotEmpty(t, results[2].Matches["wide_fullword"], "fullword rejected a standalone wide pattern")
	require.Equal(t, results[0].Matches, results[4].Matches, "rescanning identical data changed the matches")
}
