// Command forge-perf measures the pinned YARA Forge corpus for the nightly workflow.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/cawalch/go-yara/compiler"
)

const scanInputBytes = 32 << 20

var externalNames = []string{"filename", "filepath", "extension", "filetype", "owner", "tag", "module_names"}

type compileMetrics struct {
	GoVersion       string                 `json:"go_version"`
	GOMAXPROCS      int                    `json:"gomaxprocs"`
	SourceSHA256    string                 `json:"source_sha256"`
	RemovedImports  []string               `json:"removed_imports"`
	Compile         operationMetrics       `json:"compile"`
	CompiledRules   int                    `json:"compiled_rules"`
	CompiledRulesID string                 `json:"compiled_rules_sha256"`
	IgnoredRules    []compiler.IgnoredRule `json:"ignored_rules"`
	Cache           *cacheMetrics          `json:"cache,omitempty"`
	Scan            *scanMetrics           `json:"scan,omitempty"`
}

type operationMetrics struct {
	Seconds    float64 `json:"seconds"`
	AllocBytes uint64  `json:"alloc_bytes"`
	Allocs     uint64  `json:"allocs"`
}

type cacheMetrics struct {
	Bytes  int              `json:"bytes"`
	Reload operationMetrics `json:"reload"`
}

type scanMetrics struct {
	InputBytes  int             `json:"input_bytes"`
	InputSHA256 string          `json:"input_sha256"`
	Buffer      scanModeMetrics `json:"buffer"`
	Reader      scanModeMetrics `json:"reader"`
}

type scanModeMetrics struct {
	Samples          [3]scanSample `json:"samples"`
	MedianMiBPerSec  float64       `json:"median_mib_per_second"`
	MedianAllocBytes uint64        `json:"median_alloc_bytes"`
	MedianAllocs     uint64        `json:"median_allocs"`
}

type scanSample struct {
	operationMetrics
	MiBPerSecond   float64 `json:"mib_per_second"`
	MatchedRules   int     `json:"matched_rules"`
	MatchedRulesID string  `json:"matched_rules_sha256"`
}

func main() {
	rulesPath := flag.String("rules", "", "path to the Forge full ruleset")
	expectedRules := flag.Int("expected-rules", 0, "verify that the compiler accounts for this many source rules")
	detailed := flag.Bool("scan", false, "measure the cache and scans after compiling")
	flag.Parse()
	if *rulesPath == "" || *expectedRules < 0 || flag.NArg() != 0 {
		log.Fatal("usage: forge-perf -rules PATH [-expected-rules N] [-scan]")
	}
	data, err := os.ReadFile(*rulesPath)
	if err != nil {
		log.Fatalf("reading Forge rules: %v", err)
	}
	metrics, err := measure(data, *expectedRules, *detailed)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(metrics); err != nil {
		log.Fatal(err)
	}
}

func prepareSource(data []byte) (string, []string) {
	var source strings.Builder
	source.Grow(len(data) + len(externalNames)*32)
	removed := []string{}
	for line := range bytes.Lines(data) {
		// Removing only the import preserves source line numbers. Resilient
		// compilation then reports every rule that needs an unsupported module.
		trimmed := bytes.TrimSpace(line)
		switch string(trimmed) {
		case `import "console"`, `import "dotnet"`, `import "elf"`:
			removed = append(removed, string(trimmed))
			source.WriteByte('\n')
		default:
			source.Write(line)
		}
	}
	for _, name := range externalNames {
		fmt.Fprintf(&source, "\nexternal %s : string\n", name)
	}
	return source.String(), removed
}

func measure(data []byte, expectedRules int, detailed bool) (compileMetrics, error) {
	source, removed := prepareSource(data)
	c := compiler.NewCompiler(compiler.WithIgnoreInvalidRules(true))
	program, compile, err := observe(func() (*compiler.CompiledProgram, error) {
		return c.CompileSourceWithContext(context.Background(), source)
	})
	if err != nil {
		return compileMetrics{}, fmt.Errorf("compiling Forge rules: %w", err)
	}
	if program.GetRuleCount() == 0 {
		return compileMetrics{}, errors.New("the Forge corpus compiled zero rules")
	}
	ignored := append([]compiler.IgnoredRule{}, c.GetIgnoredRules()...)
	compiled := program.GetRuleCount()
	if expectedRules != 0 && compiled+len(ignored) != expectedRules {
		return compileMetrics{}, fmt.Errorf("rule count differs from the pinned Forge corpus: compiled %d + ignored %d != expected %d", compiled, len(ignored), expectedRules)
	}
	metrics := compileMetrics{
		GoVersion:       runtime.Version(),
		GOMAXPROCS:      runtime.GOMAXPROCS(0),
		SourceSHA256:    hexDigest(sha256.Sum256([]byte(source))),
		RemovedImports:  removed,
		Compile:         compile,
		CompiledRules:   compiled,
		CompiledRulesID: compiledRulesID(program),
		IgnoredRules:    ignored,
	}
	if !detailed {
		return metrics, nil
	}
	metrics.Cache, err = measureCache(program, metrics.CompiledRulesID)
	if err != nil {
		return compileMetrics{}, err
	}

	externals := make(map[string]any, len(externalNames))
	for _, name := range externalNames {
		externals[name] = "x"
	}
	input := make([]byte, scanInputBytes)
	// A fixed, architecture-independent stream keeps the fixture comparable across runs.
	_, _ = rand.NewChaCha8([32]byte{1}).Read(input)
	metrics.Scan, err = measureScans(program, externals, input)
	return metrics, err
}

func measureCache(program *compiler.CompiledProgram, rulesID string) (*cacheMetrics, error) {
	cache, err := program.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("serializing Forge cache: %w", err)
	}
	// Exclude filesystem I/O from the reload measurement.
	loaded, reload, err := observe(func() (*compiler.CompiledProgram, error) {
		return compiler.UnmarshalCompiledProgram(cache)
	})
	if err != nil {
		return nil, fmt.Errorf("reloading Forge cache: %w", err)
	}
	if compiledRulesID(loaded) != rulesID {
		return nil, errors.New("reloading Forge cache changed the set of compiled rules")
	}
	return &cacheMetrics{Bytes: len(cache), Reload: reload}, nil
}

func measureScans(program *compiler.CompiledProgram, externals map[string]any, input []byte) (*scanMetrics, error) {
	metrics := &scanMetrics{InputBytes: len(input), InputSHA256: hexDigest(sha256.Sum256(input))}
	options := []compiler.ScannerOption{compiler.WithoutMatches(), compiler.WithoutRuleResults(), compiler.WithExternalVariables(externals)}

	bufferScanner := program.NewScanner(options...)
	defer bufferScanner.Close()
	buffer, err := measureScanMode(len(input), func() (*compiler.ScanResult, error) {
		return bufferScanner.Scan(input)
	})
	if err != nil {
		return nil, fmt.Errorf("scanning the Forge fixture as a byte slice: %w", err)
	}
	metrics.Buffer = buffer

	readerScanner := program.NewScanner(options...)
	defer readerScanner.Close()
	reader := bytes.NewReader(input)
	readerMetrics, err := measureScanMode(len(input), func() (*compiler.ScanResult, error) {
		reader.Reset(input)
		return readerScanner.ScanReader(reader)
	})
	if err != nil {
		return nil, fmt.Errorf("scanning the Forge fixture as a reader: %w", err)
	}
	metrics.Reader = readerMetrics
	return metrics, nil
}

func measureScanMode(inputBytes int, scan func() (*compiler.ScanResult, error)) (scanModeMetrics, error) {
	var metrics scanModeMetrics
	// Warm scanner state and deferred automata before measuring repeated scans.
	warmup, err := scan()
	if err != nil {
		return metrics, err
	}
	want := matchedRulesID(warmup)
	var rates [len(metrics.Samples)]float64
	var allocBytes, allocs [len(metrics.Samples)]uint64
	for i := range metrics.Samples {
		result, sample, err := observe(scan)
		if err != nil {
			return metrics, err
		}
		matches := matchedRulesID(result)
		if matches != want {
			return metrics, errors.New("matched rules changed between scans")
		}
		rate := float64(inputBytes) / (1 << 20) / sample.Seconds
		metrics.Samples[i] = scanSample{operationMetrics: sample, MiBPerSecond: rate, MatchedRules: len(result.MatchedRules), MatchedRulesID: matches}
		rates[i], allocBytes[i], allocs[i] = rate, sample.AllocBytes, sample.Allocs
	}
	slices.Sort(rates[:])
	slices.Sort(allocBytes[:])
	slices.Sort(allocs[:])
	mid := len(metrics.Samples) / 2
	metrics.MedianMiBPerSec = rates[mid]
	metrics.MedianAllocBytes = allocBytes[mid]
	metrics.MedianAllocs = allocs[mid]
	return metrics, nil
}

// observe measures wall time and process-wide Go heap allocations for one operation.
func observe[T any](operation func() (T, error)) (T, operationMetrics, error) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	result, err := operation()
	elapsed := time.Since(started)
	runtime.ReadMemStats(&after)
	return result, operationMetrics{
		Seconds:    elapsed.Seconds(),
		AllocBytes: after.TotalAlloc - before.TotalAlloc,
		Allocs:     after.Mallocs - before.Mallocs,
	}, err
}

func compiledRulesID(program *compiler.CompiledProgram) string {
	names := make([]string, len(program.Rules))
	for i, rule := range program.Rules {
		names[i] = rule.Name
	}
	return ruleNamesID(names)
}

func matchedRulesID(result *compiler.ScanResult) string {
	names := make([]string, len(result.MatchedRules))
	for i, rule := range result.MatchedRules {
		names[i] = rule.Rule
	}
	return ruleNamesID(names)
}

func ruleNamesID(names []string) string {
	slices.Sort(names)
	return hexDigest(sha256.Sum256([]byte(strings.Join(names, "\n"))))
}

func hexDigest(sum [sha256.Size]byte) string {
	return hex.EncodeToString(sum[:])
}
