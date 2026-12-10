// Package cli provides a command-line tool for inspecting, compiling, and
// executing YARA rules.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/cawalch/go-yara/compiler"
	"github.com/cawalch/go-yara/utils/fs"
)

const (
	modeCompile = "compile"
	modeLex     = "lex"
	modeParse   = "parse"
	modeExecute = "execute"
)

var version = "dev"

type commandArgs struct {
	filename          string
	target            string
	mode              string
	dataFile          string
	enableStreaming   bool
	chunkSize         int
	earlyTermination  bool
	matchDataBytes    int
	matchContextBytes int
	maxMatchSpan      int
	timeout           time.Duration

	explicitExecute bool

	// Standard YARA parity options
	recursive     bool
	threads       int
	printStrings  bool
	printMeta     bool
	printTags     bool
	countOnly     bool
	tagFilter     string
	identFilter   string
	negate        bool
	fastScan      bool
	jsonOutput    bool
	noWarnings    bool
	strictLibyara bool
}

func (args *commandArgs) isStandardScan() bool {
	if args.mode == modeLex || args.mode == modeParse || args.mode == modeCompile {
		return false
	}
	if args.enableStreaming {
		return false
	}
	if args.explicitExecute && !args.hasStandardFlags() {
		return false
	}
	return args.target != ""
}

func (args *commandArgs) hasStandardFlags() bool {
	return args.recursive || args.threads > 0 || args.printStrings ||
		args.printMeta || args.printTags || args.countOnly ||
		args.tagFilter != "" || args.identFilter != "" ||
		args.negate || args.fastScan || args.jsonOutput
}

// Main runs the command. Release builds may supply their version at link time.
func Main(releaseVersion string) {
	if releaseVersion != "" {
		version = releaseVersion
	} else if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = info.Main.Version
	}
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run(rawArgs []string) error {
	args, err := parseArgs(rawArgs)
	if err != nil {
		return err
	}

	content, err := readFileContent(args.filename)
	if err != nil {
		return err
	}
	return runMode(args.mode, content, args)
}

func parseArgs(rawArgs []string) (*commandArgs, error) {
	flagSet := flag.NewFlagSet("go-yara", flag.ContinueOnError)

	mode := flagSet.String("mode", "", "processing mode: lex, parse, compile, execute (default: compile or execute if target given)")
	dataFile := flagSet.String("data", "", "data file to match against (for --mode=execute)")
	streaming := flagSet.Bool("literal-occurrences", false, "report literal text occurrences without evaluating rule conditions, regex, or hex patterns")
	flagSet.BoolVar(streaming, "streaming", false, "deprecated alias for --literal-occurrences")
	chunkSize := flagSet.Int("chunk-size", 1024*1024, "chunk size in bytes (default: 1MB)")
	earlyTermination := flagSet.Bool("early-termination", false, "enable early termination when matches found")
	matchData := flagSet.Int("match-data", 0, "include up to n matched bytes in execute output")
	matchContext := flagSet.Int("match-context", 0, "include n bytes before and after each match in execute output")
	maxMatchSpan := flagSet.Int("max-match-span", 0, "bound maximum bytes evaluated for a single regex match (default: unlimited)")
	timeout := flagSet.Duration("timeout", 0, "optional timeout for streaming scans (0 = no timeout)")

	recursive := flagSet.Bool("recursive", false, "recursively search directories")
	flagSet.BoolVar(recursive, "r", false, "recursively search directories (shorthand)")

	threads := flagSet.Int("threads", 0, "number of worker threads for parallel scanning (default: NumCPU)")
	flagSet.IntVar(threads, "p", 0, "number of worker threads for parallel scanning (shorthand)")

	printStrings := flagSet.Bool("print-strings", false, "print matching strings")
	flagSet.BoolVar(printStrings, "s", false, "print matching strings (shorthand)")

	printMeta := flagSet.Bool("print-meta", false, "print metadata")
	flagSet.BoolVar(printMeta, "m", false, "print metadata (shorthand)")

	printTags := flagSet.Bool("print-tags", false, "print tags")
	flagSet.BoolVar(printTags, "g", false, "print tags (shorthand)")

	countOnly := flagSet.Bool("count", false, "print only number of matches")
	flagSet.BoolVar(countOnly, "c", false, "print only number of matches (shorthand)")

	tagFilter := flagSet.String("tag", "", "print only rules tagged as <tag>")
	flagSet.StringVar(tagFilter, "t", "", "print only rules tagged as <tag> (shorthand)")

	identFilter := flagSet.String("identifier", "", "print only rules with name <ident>")
	flagSet.StringVar(identFilter, "i", "", "print only rules with name <ident> (shorthand)")

	negate := flagSet.Bool("negate", false, "print only not satisfied rules")
	flagSet.BoolVar(negate, "n", false, "print only not satisfied rules (shorthand)")

	fastScan := flagSet.Bool("fast-scan", false, "fast scan mode, skips match offset extraction")
	noMatches := flagSet.Bool("no-matches", false, "alias for --fast-scan")

	jsonOutput := flagSet.Bool("json", false, "emit structured JSON output")
	noWarnings := flagSet.Bool("no-warnings", false, "disable compilation warnings")
	flagSet.BoolVar(noWarnings, "w", false, "disable compilation warnings (shorthand)")
	strictLibyara := flagSet.Bool("strict-libyara", false, "enforce strict libyara compile-time compatibility rejections")

	flagSet.Usage = func() {
		_, _ = fmt.Fprintf(flagSet.Output(), "Usage: go-yara <yara-file> [options] [target]\n\n")
		_, _ = fmt.Fprintf(flagSet.Output(), "Options:\n")
		flagSet.PrintDefaults()
		_, _ = fmt.Fprintf(flagSet.Output(), "\nModes: lex, parse, compile (default), execute\n")
	}

	if len(rawArgs) == 0 {
		flagSet.Usage()
		return nil, errors.New("missing YARA file")
	}
	if rawArgs[0] == "-h" || rawArgs[0] == "--help" {
		return nil, flagSet.Parse(rawArgs)
	}
	if rawArgs[0] == "-v" || rawArgs[0] == "--version" || rawArgs[0] == "-version" {
		_, _ = fmt.Fprintf(flagSet.Output(), "go-yara version %s\n", version)
		return nil, flag.ErrHelp
	}

	// Extract the positional filename (first non-flag argument)
	filename := rawArgs[0]
	if filename == "" {
		return nil, errors.New("missing YARA file")
	}
	flagArgs := rawArgs[1:]
	// If the first arg looks like a flag, there's no positional filename
	if rawArgs[0][0] == '-' {
		flagSet.Usage()
		return nil, errors.New("YARA file must be the first argument")
	}

	if err := flagSet.Parse(flagArgs); err != nil {
		return nil, err
	}

	var target string
	if flagSet.NArg() == 1 {
		target = flagSet.Arg(0)
	} else if flagSet.NArg() > 1 {
		return nil, fmt.Errorf("unexpected argument %q", flagSet.Arg(1))
	}

	if target == "" && *dataFile != "" {
		target = *dataFile
	}
	if *dataFile == "" && target != "" {
		*dataFile = target
	}

	explicitExecute := false
	finalMode := *mode
	switch finalMode {
	case "":
		if target != "" || *streaming {
			finalMode = modeExecute
		} else {
			finalMode = modeCompile
		}
	case modeExecute:
		explicitExecute = true
	}

	// Validate mode
	switch finalMode {
	case modeLex, modeParse, modeCompile, modeExecute:
		// ok
	default:
		return nil, fmt.Errorf("unknown mode %q", finalMode)
	}

	// Validate --data is provided for execute mode
	if finalMode == modeExecute && target == "" {
		return nil, errors.New("--mode=execute requires --data <data-file>")
	}
	if *chunkSize <= 0 {
		return nil, errors.New("--chunk-size must be positive")
	}
	if *matchData < 0 {
		return nil, errors.New("--match-data must be non-negative")
	}
	if *matchContext < 0 {
		return nil, errors.New("--match-context must be non-negative")
	}
	if *maxMatchSpan < 0 {
		return nil, errors.New("--max-match-span must be non-negative")
	}
	if *timeout < 0 {
		return nil, errors.New("--timeout must be non-negative")
	}
	if *threads < 0 {
		return nil, errors.New("--threads must be non-negative")
	}

	return &commandArgs{
		filename:          filename,
		target:            target,
		mode:              finalMode,
		dataFile:          *dataFile,
		enableStreaming:   *streaming,
		chunkSize:         *chunkSize,
		earlyTermination:  *earlyTermination,
		matchDataBytes:    *matchData,
		matchContextBytes: *matchContext,
		maxMatchSpan:      *maxMatchSpan,
		timeout:           *timeout,
		explicitExecute:   explicitExecute,
		recursive:         *recursive,
		threads:           *threads,
		printStrings:      *printStrings,
		printMeta:         *printMeta,
		printTags:         *printTags,
		countOnly:         *countOnly,
		tagFilter:         *tagFilter,
		identFilter:       *identFilter,
		negate:            *negate,
		fastScan:          *fastScan || *noMatches,
		jsonOutput:        *jsonOutput,
		noWarnings:        *noWarnings,
		strictLibyara:     *strictLibyara,
	}, nil
}

func readFileContent(filename string) ([]byte, error) {
	const maxRuleFileBytes = 100 << 20 // keep CLI reads under the compiler's default input limit
	file, err := os.Open(filename)     // #nosec G304 - file reading is intentional
	if err != nil {
		return nil, fmt.Errorf("reading YARA file: %w", err)
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxRuleFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading YARA file: %w", err)
	}
	if len(content) > maxRuleFileBytes {
		return nil, fmt.Errorf("reading YARA file: input exceeds %d bytes", maxRuleFileBytes)
	}
	return content, nil
}

func runMode(mode string, content []byte, args *commandArgs) error {
	if args.isStandardScan() {
		return runStandardScan(string(content), args)
	}

	switch mode {
	case modeLex:
		return runLexerMode(string(content))
	case modeParse:
		return runParserMode(string(content), args.filename)
	case modeCompile:
		return runCompileMode(string(content), args.filename, args)
	case modeExecute:
		return runExecuteMode(string(content), args.dataFile, args.filename, args)
	default:
		return fmt.Errorf("unsupported mode: %s", mode)
	}
}

func compileRulesQuiet(content string, args *commandArgs) (*compiler.CompiledProgram, error) {
	comp := compiler.NewCompiler(
		compiler.WithWarnings(args == nil || !args.noWarnings),
		compiler.WithStrictLibyaraCompatibility(args != nil && args.strictLibyara),
	)
	if args != nil {
		comp.SetBaseDir(filepath.Dir(args.filename))
	}
	compiledProgram, err := comp.CompileSourceWithContext(context.Background(), content)
	if err != nil {
		for _, cerr := range comp.GetErrors() {
			fmt.Fprintf(os.Stderr, "  [%s] %s\n", cerr.Phase, cerr.Message)
		}
		return nil, fmt.Errorf("compiling rules: %w", err)
	}
	printCompilationWarnings(comp)
	return compiledProgram, nil
}

func printCompilationWarnings(comp *compiler.Compiler) {
	for _, w := range comp.GetWarnings() {
		switch {
		case w.Rule != "" && w.Line > 0:
			fmt.Fprintf(os.Stderr, "warning: rule %q (%d:%d): %s\n", w.Rule, w.Line, w.Column, w.Message)
		case w.Rule != "":
			fmt.Fprintf(os.Stderr, "warning: rule %q: %s\n", w.Rule, w.Message)
		default:
			fmt.Fprintf(os.Stderr, "warning: %s\n", w.Message)
		}
	}
}

func collectTargets(target string, recursive bool) ([]string, error) {
	cleanTarget := filepath.Clean(target)
	info, err := os.Stat(cleanTarget) // #nosec G703 - caller intentionally inspects scan target
	if err != nil {
		return nil, fmt.Errorf("stat target %s: %w", target, err)
	}
	if !info.IsDir() {
		return []string{cleanTarget}, nil
	}
	if !recursive {
		return nil, fmt.Errorf("target %s is a directory (use -r / --recursive to scan directories)", target)
	}
	var files []string
	err = filepath.WalkDir(cleanTarget, func(path string, d os.DirEntry, err error) error { // #nosec G703 - caller intentionally inspects scan target
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scanning directory %s: %w", target, err)
	}
	sort.Strings(files)
	return files, nil
}

func buildScannerOptions(args *commandArgs) []compiler.ScannerOption {
	var opts []compiler.ScannerOption
	if args.tagFilter != "" {
		opts = append(opts, compiler.WithTagsFilter([]string{args.tagFilter}))
	}
	if args.fastScan {
		opts = append(opts, compiler.WithFastScan())
	}
	if args.maxMatchSpan > 0 {
		opts = append(opts, compiler.WithMaxMatchSpan(args.maxMatchSpan))
	}
	if !args.negate {
		opts = append(opts, compiler.WithoutRuleResults())
	}
	if (args.printStrings || args.jsonOutput) && !args.fastScan && !args.countOnly && !args.negate {
		opts = append(opts, compiler.WithMatchData(1024))
	} else {
		opts = append(opts, compiler.WithoutMatches())
	}
	return opts
}

func runStandardScan(content string, args *commandArgs) error {
	compiledProgram, err := compileRulesQuiet(content, args)
	if err != nil {
		return err
	}

	targets, err := collectTargets(args.target, args.recursive)
	if err != nil {
		return err
	}

	return scanTargets(compiledProgram, targets, args)
}

func scanTargets(compiledProgram *compiler.CompiledProgram, targets []string, args *commandArgs) error {
	if len(targets) == 0 {
		return nil
	}
	numWorkers := args.threads
	if numWorkers <= 0 {
		numWorkers = runtime.NumCPU()
	}
	numWorkers = min(numWorkers, len(targets))

	scannerOptions := buildScannerOptions(args)
	// Reuse each result slot only after its previous target has been emitted.
	// This bounds retention even when the first target takes the longest.
	window := numWorkers + min(numWorkers, len(targets)-numWorkers)
	results := make([]chan fileScanResult, window)
	jobs := make(chan fileJob, window)
	var wg sync.WaitGroup
	defer func() {
		close(jobs)
		wg.Wait()
	}()
	for range numWorkers {
		wg.Go(func() {
			scanner := compiler.NewScanner(compiledProgram, scannerOptions...)
			defer scanner.Close()

			for job := range jobs {
				job.result <- scanTarget(scanner, job.path)
			}
		})
	}
	for i := range results {
		results[i] = make(chan fileScanResult, 1)
		jobs <- fileJob{path: targets[i], result: results[i]}
	}

	isMulti := len(targets) > 1
	for i := range targets {
		slot := results[i%window]
		result := <-slot
		if result.err != nil {
			return result.err
		}
		if err := outputFileResult(compiledProgram, result, args, isMulti); err != nil {
			return err
		}
		if i+window < len(targets) {
			jobs <- fileJob{path: targets[i+window], result: slot}
		}
	}
	return nil
}

func scanTarget(scanner *compiler.Scanner, path string) fileScanResult {
	res, err := scanner.ScanFile(path)
	if err != nil {
		if _, ok := errors.AsType[*os.PathError](err); ok {
			return fileScanResult{err: fmt.Errorf("reading target %s: %w", path, err)}
		}
		return fileScanResult{err: fmt.Errorf("scanning target %s: %w", path, err)}
	}
	return fileScanResult{target: path, res: res}
}

func readOrMapDataFile(dataFile string) ([]byte, func(), error) {
	info, statErr := os.Stat(dataFile)
	if statErr == nil && info.Mode().IsRegular() && info.Size() >= fs.MinMmapFileSize {
		data, cleanup, err := fs.MapFile(dataFile)
		if err == nil {
			return data, cleanup, nil
		}
	}
	data, err := fs.ReadFile("", dataFile) // #nosec G304 - intentional file reading
	if err != nil {
		return nil, nil, fmt.Errorf("reading data file %s: %w", dataFile, err)
	}
	return data, func() {}, nil
}

//nolint:revive // argument-limit: CLI entry point
func runExecuteMode(content, dataFile, filename string, args *commandArgs) error {
	if args.enableStreaming {
		if err := printStreamingDataSummary(dataFile); err != nil {
			return err
		}
		compiledProgram, err := compileRules(content, args)
		if err != nil {
			return err
		}
		return executeRulesStreaming(compiledProgram, dataFile, args)
	}

	data, cleanup, err := readOrMapDataFile(dataFile)
	if err != nil {
		return err
	}
	defer cleanup()

	printDataSummary(dataFile, data)

	compiledProgram, err := compileRules(content, args)
	if err != nil {
		return err
	}

	return executeRules(compiledProgram, data, args)
}

func printCompilationErrors(comp *compiler.Compiler) bool {
	compilationErrors := comp.GetErrors()
	if len(compilationErrors) == 0 {
		return false
	}
	fmt.Printf("\nCompilation errors (%d):\n", len(compilationErrors))
	for _, cerr := range compilationErrors {
		fmt.Printf("  [%s] %s\n", cerr.Phase, cerr.Message)
	}
	return true
}

func compileRules(content string, args *commandArgs) (*compiler.CompiledProgram, error) {
	comp := compiler.NewCompiler(
		compiler.WithWarnings(args == nil || !args.noWarnings),
		compiler.WithStrictLibyaraCompatibility(args != nil && args.strictLibyara),
	)
	if args != nil {
		comp.SetBaseDir(filepath.Dir(args.filename))
	}
	compiledProgram, err := comp.CompileSourceWithContext(context.Background(), content)
	if err != nil {
		printCompilationErrors(comp)
		return nil, fmt.Errorf("compiling rules: %w", err)
	}
	printCompilationWarnings(comp)

	fmt.Printf("Compilation: Successfully compiled %d rules\n\n", len(compiledProgram.Rules))
	return compiledProgram, nil
}

func executeRules(compiledProgram *compiler.CompiledProgram, data []byte, args *commandArgs) error {
	scannerOptions := make([]compiler.ScannerOption, 0, 3)
	if args.matchDataBytes > 0 {
		scannerOptions = append(scannerOptions, compiler.WithMatchData(args.matchDataBytes))
	}
	if args.matchContextBytes > 0 {
		scannerOptions = append(scannerOptions, compiler.WithMatchContext(args.matchContextBytes, args.matchContextBytes))
	}
	if args.maxMatchSpan > 0 {
		scannerOptions = append(scannerOptions, compiler.WithMaxMatchSpan(args.maxMatchSpan))
	}
	scanner := compiler.NewScanner(compiledProgram, scannerOptions...)
	defer scanner.Close()

	result, err := scanner.Scan(data)
	if err != nil {
		return fmt.Errorf("executing rules: %w", err)
	}

	totalMatches := 0
	for _, rule := range compiledProgram.Rules {
		fmt.Printf("Executing rule: %s\n", rule.GetName())

		printEntries := matchEntriesFromMatches(rule, result.Matches[rule.GetName()])
		totalMatches += printPatternMatches(printEntries)

		fmt.Printf("  Execution: Success\n")
		if result.RuleResults[rule.GetName()] {
			fmt.Printf("  Result: MATCH (value: 1)\n")
		} else {
			fmt.Printf("  Result: NO MATCH\n")
		}

		fmt.Println()
	}

	fmt.Printf("Total matches found: %d\n", totalMatches)
	return nil
}

// executeRulesStreaming reports chunked pattern matches. It does not evaluate rule conditions.
func executeRulesStreaming(compiledProgram *compiler.CompiledProgram, dataFile string, args *commandArgs) error {
	fmt.Printf("Streaming pattern scan enabled (chunk size: %d bytes)\n", args.chunkSize)
	fmt.Printf("Note: streaming mode reports literal text-pattern matches only; regex, hex, and rule conditions are not evaluated.\n")

	occurrences := compiler.NewLiteralOccurrenceScanner(compiledProgram)
	occurrences.SetChunkSize(args.chunkSize)
	occurrences.EnableEarlyTermination(args.earlyTermination)

	ctx := context.Background()
	var cancel context.CancelFunc
	if args.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, args.timeout)
		defer cancel()
	}

	// Process with streaming
	start := time.Now()
	matches, err := occurrences.ProcessFile(ctx, dataFile)
	if err != nil {
		return fmt.Errorf("streaming execution: %w", err)
	}
	elapsed := time.Since(start)

	// Print results
	fmt.Printf("\nStreaming Pattern Results:\n")
	fmt.Printf("  Processing time: %v\n", elapsed)
	fmt.Printf("  Total pattern matches: %d\n", len(matches))

	if len(matches) > 0 {
		fmt.Printf("  Pattern matches found:\n")
		for _, match := range matches {
			fmt.Printf("    Rule: %s, Pattern: %s, Offset: %d, Length: %d\n",
				match.Rule, match.Pattern, match.Offset, match.Length)
		}
	}

	// Show final progress
	processed, total, percent, _ := occurrences.GetProgress()
	fmt.Printf("  Progress: %d/%d bytes (%.1f%%)\n", processed, total, percent)

	if elapsed > 0 && processed > 0 {
		throughput := float64(processed) / elapsed.Seconds() / 1024 / 1024
		fmt.Printf("  Throughput: %.2f MB/s\n", throughput)
	}
	return nil
}
