package compiler

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"
)

func TestStreamCountOnlyEligibility(t *testing.T) {
	p := mustCompileStreamingProgram(t, `
rule counts { strings: $a = "aa" $b = "zzz" nocase condition: #a == 4 and #b == 1 }
rule zero { strings: $a = "xy" condition: #a == 0 }
rule indexed { strings: $a = "aa" condition: #a == 4 and @a[3] == 2 and !a[3] == 2 }
rule range_count { strings: $a = "aa" condition: #a in (1..2) == 2 }
rule positional { strings: $a = "aa" condition: $a at 1 }
rule mixed_width { strings: $a = "aa" wide ascii condition: #a == 4 }
rule variable { strings: $a = /a{1,2}/ condition: #a > 1 }
rule hex_var { strings: $a = { 61 [0-2] 61 } condition: #a > 1 }
rule capture_text { strings: $a = "aa" capture(token=0) condition: #a == 4 }
`)
	artifact, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := UnmarshalCompiledProgram(artifact)
	if err != nil {
		t.Fatal(err)
	}
	for _, program := range []*CompiledProgram{p, loaded} {
		for _, rule := range program.Rules {
			want := rule.Name == "counts" || rule.Name == "zero"
			if rule.streamCountOnly != want {
				t.Fatalf("%s count-only=%v, want %v", rule.Name, rule.streamCountOnly, want)
			}
		}
		for _, size := range []int{1, 2, 3, 8, 32} {
			var chunks, reference []int
			hook := func(dst *[]int) ScannerOption {
				return WithChunkHook(func(_ int64, _, found int) { *dst = append(*dst, found) })
			}
			s := program.NewScanner(WithoutMatches(), WithStreamChunkSize(size), hook(&chunks))
			full := program.NewScanner(WithStreamChunkSize(size), hook(&reference))
			for _, data := range []string{"aaaaaZzz", "xy", "", "aaaaaZZZ"} {
				got, err := s.ScanReader(bytes.NewBufferString(data))
				if err != nil {
					t.Fatal(err)
				}
				want, err := full.ScanReader(bytes.NewBufferString(data))
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(got.RuleResults, want.RuleResults) || !slices.Equal(chunks, reference) || got.Matches != nil {
					t.Fatalf("chunk %d input %q: got %v chunks %v, want %v chunks %v", size, data, got.RuleResults, chunks, want.RuleResults, reference)
				}
			}
			s.Close()
			full.Close()
		}
	}
}

func TestStreamCountOnlyModes(t *testing.T) {
	p := mustCompileStreamingProgram(t, `rule r { strings: $a = "aa" condition: #a >= 3 }`)
	data := []byte("aaaaa")
	s := p.NewScanner(WithStreamChunkSize(2))
	defer s.Close()
	for _, n := range []int{4, 3, 5} {
		got, err := s.MatchesReader(bytes.NewReader(data[:n]))
		if err != nil || got != (n >= 4) {
			t.Fatalf("MatchesReader(%d) = %v, %v", n, got, err)
		}
	}
	result, err := s.ScanReader(bytes.NewReader(data))
	if err != nil || len(result.Matches["r"]["$a"]) != 4 {
		t.Fatalf("detailed scan after boolean scans: %+v, %v", result, err)
	}
	limited := p.NewScanner(WithoutMatches(), WithStreamChunkSize(1), WithMaxMatches(2, nil))
	defer limited.Close()
	if _, err := limited.ScanReader(bytes.NewReader(data)); !errors.Is(err, ErrMatchLimitExceeded) {
		t.Fatalf("expected match limit error, got %v", err)
	}
	var verified int
	profiled := p.NewScanner(WithoutMatches(), WithStreamChunkSize(2), WithRuleProfiling(func(profile RuleProfile) {
		verified = profile.VerifiedMatches
	}))
	defer profiled.Close()
	if _, err := profiled.ScanReader(bytes.NewReader(data)); err != nil || verified != 4 {
		t.Fatalf("profiled scan verified %d, err %v", verified, err)
	}
}

func TestStreamCountOnlyDenseWindows(t *testing.T) {
	const chunk = 512
	p := mustCompileStreamingProgram(t, `rule dense { strings: $a = "aa" condition: #a == 65535 }`)
	s := p.NewScanner(WithoutMatches(), WithStreamChunkSize(chunk), WithStreamOverlapSize(4))
	defer s.Close()
	data := bytes.Repeat([]byte("a"), 65536)
	result, err := s.ScanReader(bytes.NewReader(data))
	if err != nil || !result.RuleResults["dense"] {
		t.Fatalf("dense scan result=%v, err=%v", result, err)
	}
	// A span replay at final evaluation would grow the scanner's reusable
	// slot to the entire input. Allow for slice growth around a single window.
	if retained := cap(s.matchCtx.spansByIndex[0]); retained > 4*chunk {
		t.Fatalf("retained capacity for %d spans with %d-byte windows", retained, chunk)
	}
}
