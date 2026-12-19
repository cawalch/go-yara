package compiler

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestCompactScanResultParity(t *testing.T) {
	const dependencies = `
global rule guard { strings: $g = "guard" condition: $g }
private rule helper { strings: $h = "alpha" condition: $h }
rule dependent : selected { strings: $d = "foxtrot" condition: helper and $d }
`
	const capture = `
rule captured {
    strings:
        $pub = /token=([a-z]{10})/ capture(secret = 1)
        $priv = "internal" private
    evidence:
        cred = (secret) within 0 of secret
    condition:
        $pub and $priv
}`
	const header = `
rule elf_payload {
    strings: $payload = "payload"
    condition: uint32(0) == 0x464c457f and $payload
}`
	reported := WithReportedMatchesOnly()
	mixed := highEPSRuleSource("mixed", 64)
	// Discover candidates in reverse rule order, then reuse the same scanner.
	hits := "count_00063 SIG\x00\x02xDENY sig_00001=AB123456 sig_00000=deny_00000 count_00063"
	reuse := []string{hits, "clean", "count_00063", "sig_00001=AB123456", hits}
	for _, tc := range []struct {
		name, source string
		inputs       []string
		opts         []ScannerOption
	}{
		{"sparse", mixed, reuse, []ScannerOption{reported, WithFastScan()}},
		{"all spans", mixed, reuse, nil},
		{"no spans", mixed, reuse, []ScannerOption{WithoutMatches()}},
		{"fanout", compactPrefilterRules, []string{"event", "event rare_two rare_one value=1234", "event"}, []ScannerOption{reported}},
		{"globals", dependencies + mixed,
			[]string{"foxtrot alpha guard", "foxtrot alpha", "foxtrot guard", "guard alpha foxtrot"},
			[]ScannerOption{reported, WithTagsFilter([]string{"selected"})}},
		{"headers", header + mixed, []string{hits, "payload", "\x7fELF payload", ""}, []ScannerOption{reported}},
		{"evidence", capture + mixed, []string{"internal token=abcdefghij", "token=abcdefghij", hits},
			[]ScannerOption{reported, WithEvidence(64), WithMatchData(4), WithMatchContext(2, 3)}},
		{"hook", mixed, []string{hits, "clean"},
			[]ScannerOption{reported, WithMatchHook(func(*CompiledRule, RuleMatch) MatchAction { return MatchActionStopScan })}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			program, err := NewCompiler().CompileSource(tc.source)
			if err != nil {
				t.Fatal(err)
			}
			full := program.NewScanner(tc.opts...)
			defer full.Close()
			compact := program.NewScanner(append(tc.opts, WithoutRuleResults())...)
			defer compact.Close()
			for _, input := range tc.inputs {
				want, err := full.Scan([]byte(input))
				if err != nil {
					t.Fatal(err)
				}
				want.RuleResults = nil
				got, err := compact.Scan([]byte(input))
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("Scan(%q) = %#v, %v; want %#v", input, got, err, want)
				}
			}
		})
	}
}

func TestCompactScanVisitsNoncandidateHooks(t *testing.T) {
	p, err := NewCompiler().CompileSource(highEPSRuleSource("literal", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, gate := range []bool{false, true} {
		trace := func(opts ...ScannerOption) []string {
			var calls []string
			opt := WithPollHook(func(_ context.Context, progress PollProgress) (PollAction, time.Duration) {
				if progress.Phase == PhaseRuleCondition {
					calls = append(calls, progress.CurrentRule)
				}
				return PollContinue, 0
			}, 0)
			if gate {
				opt = WithRuleGate(func(r *CompiledRule) bool { calls = append(calls, r.Name); return true })
			}
			s := p.NewScanner(append(opts, WithReportedMatchesOnly(), opt)...)
			defer s.Close()
			if _, err := s.Scan([]byte("sig_00000=deny_00000")); err != nil {
				t.Fatal(err)
			}
			return calls
		}
		want, got := trace(), trace(WithoutRuleResults())
		if len(want) < len(p.Rules) || !reflect.DeepEqual(got, want) {
			t.Fatalf("gate=%t: hook sequence differs, got %v, want %v", gate, got, want)
		}
	}
}
