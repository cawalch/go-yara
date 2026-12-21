package compiler

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOptionalModuleBackends(t *testing.T) {
	for name, field := range map[string]string{"pe": "is_pe", "pcap": "capture_truncated"} {
		t.Run(name, func(t *testing.T) {
			source := fmt.Sprintf(`import %q rule example { condition: defined(%s.%s) }`, name, name, field)
			_, err := NewCompiler().CompileSource(source)
			if _, enabled := builtinModules[name]; enabled {
				require.NoError(t, err)
				return
			}
			want := "unsupported module: " + name
			require.ErrorContains(t, err, want)

			// Cached rules also require an explicit replacement for a disabled backend.
			host := Module{Name: name, Schema: &ModuleSchema{Fields: map[string]ModuleField{field: {Kind: ModuleInteger}}}}
			program, err := NewCompiler(WithModule(host)).CompileSource(source)
			require.NoError(t, err)
			data := mustMarshal(t, program)
			_, err = UnmarshalCompiledProgram(data)
			require.ErrorContains(t, err, want)
			_, err = UnmarshalCompiledProgram(data, host)
			require.NoError(t, err)
		})
	}
}
