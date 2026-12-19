package compiler

import (
	"bytes"
	"testing"
)

func TestSharedTextStorage(t *testing.T) {
	p, err := NewCompiler().CompileSourceWithContext(t.Context(), `rule text {
 strings: $a = "Needle" ascii wide nocase
 condition: $a
 }`)
	if err != nil {
		t.Fatal(err)
	}
	data, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := UnmarshalCompiledProgram(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, program := range []*CompiledProgram{p, loaded} {
		local := program.Rules[0].automaton
		shared := program.sharedAutomaton
		if shared == nil || len(shared.strings) != 2 {
			t.Fatal("expected both text variants")
		}
		for i, info := range shared.strings {
			if &info.Data[0] != &local.strings[i].Data[0] {
				t.Fatal("redundant copy of immutable pattern")
			}
		}
		exposed := shared.GetStrings()
		exposed[0].Data[0] ^= 0xff
		if bytes.Equal(exposed[0].Data, local.strings[0].Data) {
			t.Fatal("GetStrings exposed owned storage")
		}
		if ok, err := program.Matches([]byte("needle")); err != nil || !ok {
			t.Fatalf("match = %v, %v", ok, err)
		}
	}
}

func BenchmarkSharedTextTrie(b *testing.B) {
	for _, duplicate := range []bool{false, true} {
		name := "distinct"
		if duplicate {
			name = "duplicate"
		}
		b.Run(name, func(b *testing.B) {
			ac := newDeferredAutomaton(4096)
			pattern := bytes.Repeat([]byte{'a'}, 64)
			for i := range 4096 {
				if !duplicate {
					pattern[0], pattern[1] = byte(i), byte(i>>8)
				}
				if err := ac.AddString("$a", pattern, false, false); err != nil {
					b.Fatal(err)
				}
			}
			rules := []*CompiledRule{{Name: "text", automaton: ac, StringKinds: map[string]StringKind{"$a": StringKindText}}}
			b.ReportAllocs()
			for b.Loop() {
				builder := newSharedPatternAutomatonBuilder(rules)
				if err := builder.addTextPatterns(0, rules[0]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
