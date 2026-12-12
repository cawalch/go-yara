package compiler

import (
	"bytes"
	"testing"
)

func TestScanReaderMatchedDataRequiresOption(t *testing.T) {
	program := mustCompileStreamingProgram(t, `rule r { strings: $a = "needle" condition: $a }`)
	data := []byte("xx needle yy")

	scanner := program.NewScanner()
	defer scanner.Close()
	result, err := scanner.ScanReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	matches := result.Matches["r"]["$a"]
	if len(matches) != 1 {
		t.Fatalf("matches = %+v, want one", matches)
	}
	if matches[0].MatchedData != nil || matches[0].MatchedDataTruncated {
		t.Fatalf("default reader scan materialized MatchedData = %q (truncated=%v)", matches[0].MatchedData, matches[0].MatchedDataTruncated)
	}

	scanner2 := program.NewScanner(WithMatchData(2))
	defer scanner2.Close()
	result, err = scanner2.ScanReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	matches = result.Matches["r"]["$a"]
	if len(matches) != 1 || string(matches[0].MatchedData) != "ne" || !matches[0].MatchedDataTruncated {
		t.Fatalf("WithMatchData(2) matches = %+v", matches)
	}
}

func BenchmarkScanReaderDenseRejected(b *testing.B) {
	program, err := NewCompiler().CompileSourceWithContext(b.Context(), `rule dense {
		strings: $a = "abcd"
		condition: #a > 1000000
	}`)
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("abcd"), 65536)
	for _, tc := range []struct {
		name string
		opts []ScannerOption
	}{
		{"default", nil},
		{"reported", []ScannerOption{WithReportedMatchesOnly()}},
		{"without", []ScannerOption{WithoutMatches()}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := program.NewScanner(tc.opts...)
			defer s.Close()
			scan := func() {
				result, err := s.ScanReader(bytes.NewReader(data))
				if err != nil {
					b.Fatal(err)
				}
				if len(result.MatchedRules) != 0 {
					b.Fatal("unexpected match")
				}
			}
			scan()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				scan()
			}
		})
	}
}

func TestScanReaderDeferredMatchData(t *testing.T) {
	program := mustCompileStreamingProgram(t, `
rule accepted {
	strings:
		$a = "abcd" nocase
		$b = "xy"
	condition:
		#a == 3 and $b
}
rule rejected {
	strings:
		$a = "abcd" nocase
	condition:
		#a > 3
}`)
	for _, reported := range []bool{false, true} {
		opts := []ScannerOption{WithStreamChunkSize(5), WithMatchData(2)}
		if reported {
			opts = append(opts, WithReportedMatchesOnly())
		}
		s := program.NewScanner(opts...)
		result, err := s.ScanReader(bytes.NewBufferString("abcd xy Abcd aBcd"))
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(result.MatchedRules) != 1 || result.MatchedRules[0].Rule != "accepted" {
			t.Fatalf("reported=%v: unexpected rules %+v", reported, result.MatchedRules)
		}
		if _, ok := result.Matches["rejected"]; ok == reported {
			t.Fatalf("reported=%v: rejected rule present=%v", reported, ok)
		}
		check := func(matches []Match) {
			t.Helper()
			if len(matches) != 3 {
				t.Fatalf("expected three matches, got %+v", matches)
			}
			for i, want := range []string{"ab", "Ab", "aB"} {
				m := matches[i]
				if string(m.MatchedData) != want || !m.MatchedDataTruncated || m.Length != 4 || m.Offset != []int64{0, 8, 13}[i] {
					t.Fatalf("reported=%v: match %d = %+v, want prefix %q", reported, i, m, want)
				}
			}
		}
		check(result.Matches["accepted"]["$a"])
		check(result.MatchedRules[0].Matches["$a"])
		if !reported {
			check(result.Matches["rejected"]["$a"])
		}
		b := result.Matches["accepted"]["$b"]
		if len(b) != 1 || string(b[0].MatchedData) != "xy" || b[0].MatchedDataTruncated {
			t.Fatalf("expected untruncated xy, got %+v", b)
		}
	}
}
