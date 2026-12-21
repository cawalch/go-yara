package compiler

import (
	"strings"
	"testing"
)

func BenchmarkEvidenceMatchPath(b *testing.B) {
	for _, tc := range []struct{ name, source, input string }{
		{"FixedCapture", `rule token {strings: $a=/tok_([A-Za-z0-9]{128})/ capture(value=1) condition:$a}`, "tok_" + strings.Repeat("A", 128)},
		{"Capture", `
rule secret_kv_capture {
    strings:
        $lit = "secret"
        $cap = /(secret|token)\s*[:=]\s*['"]?([A-Za-z0-9!@#$%^&*_-]{8,})['"]?/ nocase capture(val = 2)
    condition:
        $lit and $cap
}
`, `{"timestamp":"2026-03-09T14:49:03Z","level":"DEBUG","service":"auth-svc","msg":"login secret=Sup3rSecret1 ok"}`},
		{"Token", `
rule token_prefix_match {
    strings:
        $p1 = "tok1_"
        $p2 = "tok2_"
        $p3 = "tok3_"
        $p4 = "tok4_"
        $p5 = "tok5_"
        $r1 = /\btok1_[A-Za-z0-9]{36}/
        $r2 = /\btok2_[A-Za-z0-9]{36}/
        $r3 = /\btok3_[A-Za-z0-9]{36}/
        $r4 = /\btok4_[A-Za-z0-9]{36}/
        $r5 = /\btok5_[A-Za-z0-9]{36,76}/
    condition:
        any of ($p1, $p2, $p3, $p4, $p5) and
        any of ($r1, $r2, $r3, $r4, $r5)
}
`, `{"timestamp":"2026-03-09T14:49:03Z","level":"ERROR","service":"auth-proxy","msg":"Authorization failed for token tok1_123456789012345678901234567890123456 on upstream"}`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			p, err := NewCompiler().CompileSource(tc.source)
			if err != nil {
				b.Fatal(err)
			}
			s := p.NewScanner(WithMatchData(4096), WithEvidence(4096))
			defer s.Close()
			data := []byte(tc.input)
			b.ReportAllocs()
			for b.Loop() {
				if ok, err := s.Matches(data); err != nil || !ok {
					b.Fatalf("Matches = %v, %v", ok, err)
				}
				if r, err := s.Scan(data); err != nil || len(r.Matches) != 1 {
					b.Fatalf("Scan = %v, %v", r, err)
				}
			}
		})
	}
}
