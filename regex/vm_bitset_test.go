package regex

import (
	"bytes"
	"strings"
	"testing"
)

func TestBitSearchParity(t *testing.T) {
	batch := new(VMBatch)
	defer batch.Release()
	for _, pat := range []string{
		"a+b", "(ab|a)+z", "(a?)*b", "a+?b", "a*", "[^a]+z", "[A-Z]+z",
		"a.*z", `\w+\s\d`, strings.Repeat("a", 31) + ".",
	} {
		code := mustCompile(t, pat)
		for _, flags := range []Flags{FlagsScan, FlagsScan | FlagsNoCase, FlagsScan | FlagsDotAll, FlagsScan | FlagsExhaustive | FlagsGreedy} {
			for _, suffix := range []string{"", "Az", "a\nz", "b", "a 9", strings.Repeat("a", 32)} {
				input := append(bytes.Repeat([]byte("aAa"), 100), suffix...)
				want, _ := runMatch(code, input, flags, 0, nil, true)
				got, ok := searchBits(code, input, flags, nil)
				if !ok || got != want {
					t.Fatalf("pattern %q suffix %q flags %x: got %v handled %v want %v", pat, suffix, flags, got, ok, want)
				}
				if got, err := ExecBatchWithCancel(batch, code, input, flags, nil); err != nil || got != want {
					t.Fatalf("batch pattern %q suffix %q flags %x: got %v, %v want %v", pat, suffix, flags, got, err, want)
				}
			}
		}
	}
}

func TestBitSearchFallback(t *testing.T) {
	input := bytes.Repeat([]byte("aaa"), 100)
	for _, pat := range []string{`a\b`, "a$", "a|^b", strings.Repeat("a", 32), "a+"} {
		for _, flags := range []Flags{FlagsScan, FlagsScan | FlagsFullwordEnd, FlagsScan | FlagsWide} {
			assertBooleanSearchParity(t, mustCompile(t, pat), input, flags)
		}
	}
	for _, code := range [][]byte{{OpJump}, {OpJump, 0xff, 0xff}, {OpSplitA, 10, 0}, {OpLiteral}, {OpClass, 0}, {OpWordBoundary, OpMatch}} {
		if _, ok := searchBits(code, input, FlagsScan, nil); ok {
			t.Fatalf("unexpected bit search for %x", code)
		}
	}
}

func BenchmarkBooleanSearchFrontier(b *testing.B) {
	input := bytes.Repeat([]byte("aaaa"), 2048)
	for _, pat := range []string{"(a|aa|aaa)+b", "a+b", "[a-z]+Z", "needle", "a+"} {
		code := mustCompile(b, pat)
		b.Run(pat+"/ordered", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				runMatch(code, input, FlagsScan, 0, nil, true)
			}
		})
		b.Run(pat+"/dispatch", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Exec(code, input, FlagsScan)
			}
		})
	}
}
