package compiler

import (
	"bytes"
	"maps"
	"slices"
	"testing"
)

func TestAccumulatedRuleEvaluation(t *testing.T) {
	program := mustCompileStreamingProgram(t, `
private rule helper { strings: $a = "item" condition: #a == 2 and @a[2] == 9 }
rule accepted { condition: helper and filesize == 13 }
rule absent { strings: $a = "missing" condition: $a }
rule rejected { strings: $a = "item" condition: uint32(0) == 0x464c457f and $a }
`)
	data := []byte("NOT!item item")
	for _, source := range []string{"reader", "blocks"} {
		t.Run(source, func(t *testing.T) {
			var profiles []RuleProfile
			opt := WithRuleProfiling(func(p RuleProfile) { profiles = append(profiles, p) })
			var result *ScanResult
			var err error
			if source == "reader" {
				s := program.NewScanner(opt, WithStreamChunkSize(6))
				defer s.Close()
				result, err = s.ScanReader(bytes.NewReader(data))
			} else {
				s := program.NewBlockScanner(opt)
				defer s.Close()
				// Out-of-order blocks both contain the first occurrence.
				if err := s.Scan(4, data[4:]); err != nil {
					t.Fatal(err)
				}
				if err := s.Scan(0, data[:8]); err != nil {
					t.Fatal(err)
				}
				result, err = s.Finish()
			}
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]bool{"helper": true, "accepted": true, "absent": false, "rejected": false}
			if !maps.Equal(result.RuleResults, want) || !slices.Equal(result.PrunedRules, []string{"rejected"}) {
				t.Fatalf("results = %v, pruned = %v", result.RuleResults, result.PrunedRules)
			}
			if len(result.MatchedRules) != 1 || result.MatchedRules[0].Rule != "accepted" || result.Matches["rejected"] != nil {
				t.Fatalf("unexpected public results: %+v", result)
			}
			for _, p := range profiles {
				matched, ok := want[p.RuleName]
				if !ok || p.Matched != matched || p.Pruned != (p.RuleName == "rejected") ||
					(p.RuleName == "helper" && p.VerifiedMatches != 2) {
					t.Fatalf("unexpected profile: %+v", p)
				}
				delete(want, p.RuleName)
			}
			if len(want) != 0 {
				t.Fatalf("missing profiles for %v", want)
			}
		})
	}
}
