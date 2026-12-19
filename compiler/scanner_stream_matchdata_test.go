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

func BenchmarkScanDenseMatchData(b *testing.B) {
	program, err := NewCompiler().CompileSourceWithContext(b.Context(), `rule dense {
		strings: $a = "abcd"
		condition: $a
	}`)
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("abcd"), 16384)
	for _, mode := range []string{"buffer", "context", "reader"} {
		b.Run(mode, func(b *testing.B) {
			opts := []ScannerOption{WithMatchData(3)}
			if mode == "context" {
				opts = append(opts, WithMatchContext(8, 8))
			}
			s := program.NewScanner(opts...)
			defer s.Close()
			b.ReportAllocs()
			for b.Loop() {
				var result *ScanResult
				var scanErr error
				if mode == "reader" {
					result, scanErr = s.ScanReader(bytes.NewReader(data))
				} else {
					result, scanErr = s.Scan(data)
				}
				if scanErr != nil || len(result.Matches["dense"]["$a"]) != 16384 {
					b.Fatalf("unexpected results, err=%v", scanErr)
				}
			}
		})
	}
}

func TestDenseEvidenceOwnership(t *testing.T) {
	program := mustCompileStreamingProgram(t, `rule dense {
		strings: $a = { ( 61 62 | 63 64 65 66 ) }
		condition: $a
	}`)
	for _, reader := range []bool{false, true} {
		data := bytes.Repeat([]byte("abcdef"), 8000)
		opts := []ScannerOption{WithMatchData(3)}
		if reader {
			opts = append(opts, WithStreamChunkSize(42001))
		} else {
			opts = append(opts, WithMatchContext(2, 2))
		}
		scanner := program.NewScanner(opts...)
		var result *ScanResult
		var err error
		if reader {
			result, err = scanner.ScanReader(bytes.NewReader(data))
		} else {
			result, err = scanner.Scan(data)
		}
		clear(data)
		scanner.Close()
		if err != nil {
			t.Fatal(err)
		}
		matches := result.Matches["dense"]["$a"]
		if len(matches) != 16000 {
			t.Fatalf("reader=%v got %d matches", reader, len(matches))
		}
		for i, m := range matches {
			want := []string{"ab", "cde"}[i%2]
			if string(m.MatchedData) != want || m.MatchedDataTruncated != (i%2 == 1) {
				t.Fatalf("reader=%v match %d got %+v", reader, i, m)
			}
			for _, field := range [][]byte{m.MatchedData, m.ContextBefore, m.ContextAfter} {
				if cap(field) != len(field) {
					t.Fatalf("unbounded field on match %d", i)
				}
			}
			if !reader && i%2 == 0 && string(m.ContextAfter) != "cd" {
				t.Fatalf("context on match %d: %q", i, m.ContextAfter)
			}
			clear(m.MatchedData)
			clear(m.ContextAfter)
		}
	}
}
