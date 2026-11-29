package compiler

import (
	"fmt"
	"strings"
	"testing"
)

// BenchmarkTextVerifyMemoSharedPatterns scans rules that redeclare identical
// patterns, so every candidate after the first reuses the cached verdict.
func BenchmarkTextVerifyMemoSharedPatterns(b *testing.B) {
	var source strings.Builder
	for rule := range 8 {
		fmt.Fprintf(&source, "rule shared_%d {\n\tstrings:\n", rule)
		for slot := range 4 {
			fmt.Fprintf(&source, "\t\t$t%d = \"msg=payload-%03d\" nocase\n", slot, rule%4)
		}
		source.WriteString("\tcondition: any of them\n}\n")
	}
	program := mustCompileMemoProgram(b, source.String())
	data := []byte(strings.Repeat("abcdefghij0123456789 msg=payload-001 msg=PayLoad-002 xyz ", 2000))
	scanner := NewScanner(program)
	defer scanner.Close()
	if _, err := scanner.Matches(data); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for b.Loop() {
		if _, err := scanner.Matches(data); err != nil {
			b.Fatal(err)
		}
	}
}
