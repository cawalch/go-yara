package compiler

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestAppendMatchingRuleNames(t *testing.T) {
	p, err := NewCompiler().CompileSource(`
 global private rule gate { strings: $a = "allow" condition: $a }
 private rule helper { strings: $a = "abc" condition: $a }
 rule first : selected { meta: n = 1 condition: helper }
 rule second : selected { strings: $a = "xyz" condition: $a }
 rule other { condition: true }`)
	if err != nil {
		t.Fatal(err)
	}
	var stats ScanTelemetry
	s := p.NewScanner(WithTagsFilter([]string{"selected"}), WithTelemetry(&stats))
	defer s.Close()
	dst := make([]string, 1, 3)
	dst[0] = "prefix"
	data := []byte("xyz abc allow")
	got, err := s.AppendMatchingRuleNames(dst, data)
	if err != nil || !slices.Equal(got, []string{"prefix", "first", "second"}) || &got[0] != &dst[0] {
		t.Fatalf("append = %v, %v", got, err)
	}
	blocked, err := s.AppendMatchingRuleNames(got, []byte("xyz abc"))
	if err != nil || !slices.Equal(blocked, []string{"prefix", "first", "second"}) || stats.TotalMatches != 2 || stats.TotalScans != 2 {
		t.Fatalf("global gate = %v, %v, stats %+v", blocked, err, stats)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	canceled, err := s.AppendMatchingRuleNamesWithContext(ctx, dst, data)
	if !errors.Is(err, context.Canceled) || !slices.Equal(canceled, dst) {
		t.Fatalf("cancel = %v, %v", canceled, err)
	}
	hooked := p.NewScanner(WithMatchHook(func(_ *CompiledRule, m RuleMatch) MatchAction {
		if m.Rule == "first" {
			return MatchActionSkipRule
		}
		if len(m.Matches["$a"]) != 1 {
			t.Fatal("missing match details")
		}
		return MatchActionStopScan
	}))
	defer hooked.Close()
	names, err := hooked.AppendMatchingRuleNames(nil, data)
	if err != nil || !slices.Equal(names, []string{"second"}) {
		t.Fatalf("hook = %v, %v", names, err)
	}
}

func TestAppendMatchingRuleNamesReuse(t *testing.T) {
	p, err := NewCompiler().CompileSource(highEPSRuleSource("mixed", 100))
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner(WithFastScan())
	defer s.Close()
	data := []byte("sig_00001=AB123456 sig_00000=deny_00000")
	dst := make([]string, 0, 2)
	allocs := testing.AllocsPerRun(100, func() {
		names, err := s.AppendMatchingRuleNames(dst, data)
		if err != nil || len(names) != 2 {
			t.Fatalf("names = %v, %v", names, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("warm scan allocated %g times", allocs)
	}
}

func BenchmarkAppendMatchingRuleNames(b *testing.B) {
	p, err := NewCompiler().CompileSource(highEPSRuleSource("mixed", 10_000))
	if err != nil {
		b.Fatal(err)
	}
	s := p.NewScanner(WithFastScan())
	defer s.Close()
	events := highEPSPortfolioEvents("mixed", 10_000, 1024, 1024, "dense")
	var dst []string
	for _, event := range events {
		dst, err = s.AppendMatchingRuleNames(dst[:0], event)
		if err != nil || len(dst) != 1 {
			b.Fatalf("names = %v, %v", dst, err)
		}
	}
	b.ReportAllocs()
	b.SetBytes(1024)
	i := 0
	for b.Loop() {
		dst, err = s.AppendMatchingRuleNames(dst[:0], events[i%len(events)])
		if err != nil {
			b.Fatal(err)
		}
		i++
	}
}
