package main

import (
	"slices"
	"strings"
	"testing"
)

const testRules = `import "elf"
rule supported {
    condition: filename == "x"
}
rule requires_elf {
    condition: elf.type == 2
}
`

func TestMeasureCoverage(t *testing.T) {
	metrics, err := measure([]byte(testRules), 2, false)
	if err != nil {
		t.Fatal(err)
	}
	if metrics.CompiledRules != 1 || len(metrics.IgnoredRules) != 1 {
		t.Fatalf("coverage = %d compiled, %d ignored, want one of each", metrics.CompiledRules, len(metrics.IgnoredRules))
	}
	ignored := metrics.IgnoredRules[0]
	if ignored.Rule != "requires_elf" || ignored.Line != 6 {
		t.Errorf("ignored rule = %+v, want requires_elf on source line 6", ignored)
	}
	if !slices.Equal(metrics.RemovedImports, []string{`import "elf"`}) {
		t.Errorf("removed imports = %v, want elf", metrics.RemovedImports)
	}
	if metrics.Cache != nil || metrics.Scan != nil {
		t.Error("compile-only measurement included cache or scan metrics")
	}
	if _, err := measure([]byte(testRules), 3, false); err == nil || !strings.Contains(err.Error(), "expected 3") {
		t.Errorf("expected a coverage error, got %v", err)
	}
}

func TestMeasureDetailed(t *testing.T) {
	metrics, err := measure([]byte(testRules), 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if metrics.Cache == nil || metrics.Cache.Bytes <= 0 || metrics.Cache.Reload.Seconds <= 0 {
		t.Fatalf("missing or empty cache metrics: %+v", metrics.Cache)
	}
	if metrics.Scan == nil || metrics.Scan.InputBytes != scanInputBytes || len(metrics.Scan.InputSHA256) != 64 {
		t.Fatalf("missing or invalid scan fixture metrics: %+v", metrics.Scan)
	}
	for _, mode := range []scanModeMetrics{metrics.Scan.Buffer, metrics.Scan.Reader} {
		if mode.MedianMiBPerSec <= 0 {
			t.Errorf("nonpositive scan throughput: %+v", mode)
		}
		for _, sample := range mode.Samples {
			if sample.MatchedRulesID != metrics.CompiledRulesID || sample.MatchedRules != 1 {
				t.Errorf("sample = %+v, want a match for the sole compiled rule", sample)
			}
		}
	}
}
