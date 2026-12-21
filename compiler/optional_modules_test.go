package compiler

import (
	"strings"
	"testing"
)

func TestOptionalModuleBackends(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		schema      *ModuleSchema
	}{{"pe", "is_pe", peSchema}, {"pcap", "capture_truncated", pcapSchema}} {
		t.Run(tc.name, func(t *testing.T) {
			source := `import "` + tc.name + `" rule example { condition: defined(` + tc.name + "." + tc.field + ") }"
			_, err := NewCompiler().CompileSource(source)
			if tc.schema != nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			want := "unsupported module: " + tc.name
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("missing backend: got %v, want %q", err, want)
			}
			// A host can explicitly supply a replacement even when the backend is absent.
			host := Module{Name: tc.name, Schema: &ModuleSchema{Fields: map[string]ModuleField{tc.field: {Kind: ModuleInteger}}}}
			program, err := NewCompiler(WithModule(host)).CompileSource(source)
			if err != nil {
				t.Fatal(err)
			}
			data := mustMarshal(t, program)
			if _, err := UnmarshalCompiledProgram(data); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("missing backend at load: got %v, want %q", err, want)
			}
			if _, err := UnmarshalCompiledProgram(data, host); err != nil {
				t.Fatal(err)
			}
		})
	}
}
