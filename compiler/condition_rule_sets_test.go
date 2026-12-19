package compiler

import (
	"bytes"
	"slices"
	"testing"
)

func TestExplicitRuleSets(t *testing.T) {
	const prefix = `private rule a {strings: $a = "abc" condition: $a}
private rule b {condition: false}
rule q {condition: `
	for _, tc := range []struct {
		condition string
		want      bool
	}{
		{"any of (a, b)", true}, {"any of (b)", false},
		{"all of (a, b)", false}, {"all of (a)", true},
		{"none of (b)", true}, {"none of (a, b)", false},
		{"2 of (a, a)", true}, {"2 of (a, b)", false},
		{"33% of (a, b, b)", true}, {"34% of (a, b, b)", false},
		{"0 of (a)", false}, {"0 of (b)", true},
		{"uint8(0) of (a, b)", false}, {"uint8(0) of (b)", true},
		{"uint8(1) of (a, b)", true}, {"uint8(1) of (b)", false},
		{"uint8(99) of (a, b)", false}, {"uint8(99) of (a)", true},
		{"not defined (uint8(99)% of (a, b))", true},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			program := mustCompileStreamingProgram(t, prefix+tc.condition+" }")
			data := []byte("\x00\x01abc")
			got, err := program.Matches(data)
			if err != nil || got != tc.want {
				t.Fatalf("Matches = %v, %v, want %v", got, err, tc.want)
			}
			blob, err := program.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := UnmarshalCompiledProgram(blob)
			if err != nil {
				t.Fatal(err)
			}
			s := loaded.NewScanner(WithFastScan(), WithStreamChunkSize(2))
			defer s.Close()
			got, err = s.MatchesReader(bytes.NewReader(data))
			if err != nil || got != tc.want {
				t.Fatalf("MatchesReader = %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestRuleSetDependencies(t *testing.T) {
	program := mustCompileStreamingProgram(t, `private rule a {condition: true} private rule b {condition: false}
rule q { strings: $x = "absent" condition: $x or any of (a, b, a) }`)
	if deps := program.RuleDependencies("q"); !slices.Equal(deps, []string{"a", "b"}) {
		t.Fatalf("dependencies = %v", deps)
	}
	if got, err := program.Matches([]byte("xyz")); err != nil || !got {
		t.Fatalf("Matches = %v, %v", got, err)
	}
}

func TestInvalidRuleSets(t *testing.T) {
	for _, condition := range []string{
		"any of (q)", "all of (a, missing)", "any of (a, $x)", "any of ($x, a)",
		"true or any of (a, $x)", "none of (a) at 0", "2 of (a, a) in (0..1)", "all of (a, true)",
	} {
		t.Run(condition, func(t *testing.T) {
			_, err := NewCompiler().CompileSource(`private rule a {condition: true}
				rule q {strings: $x = "abc" condition: $x or ` + condition + " }")
			if err == nil {
				t.Fatal("expected compilation error")
			}
		})
	}
}
