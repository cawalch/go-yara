# go-yara

Compile YARA rules once and scan files, byte slices, streams, or memory blocks from Go.
Both the library and the CLI work with `CGO_ENABLED=0` and have no libyara dependency.

[Documentation](https://cawalch.github.io/go-yara/) · [Playground](https://cawalch.github.io/go-yara/quickstart/) · [Go API](https://pkg.go.dev/github.com/cawalch/go-yara/compiler) · [CLI reference](https://cawalch.github.io/go-yara/cli/) · [Changelog](CHANGELOG.md)

## Scan bytes in Go

Use **Go 1.27.0 or later**. In an empty directory, create a module and install the compiler.
Skip `go mod init` if you already have a module.

```sh
go mod init example.com/greeting
go get github.com/cawalch/go-yara/compiler@v0.13.1
```

Save this example as `main.go`. The rule matches `hello` regardless of case.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/cawalch/go-yara/compiler"
)

func main() {
	program, err := compiler.NewCompiler().CompileSourceWithContext(context.Background(), `
rule greeting {
    strings:
        $text = "hello" nocase
    condition:
        $text
}`)
	if err != nil {
		log.Fatal(err)
	}
	result, err := program.Scan([]byte("Hello from Go"))
	if err != nil {
		log.Fatal(err)
	}
	for _, match := range result.MatchedRules {
		fmt.Println(match.Rule)
	}
}
```

Run `go run .`. The program prints `greeting`. Reuse the compiled program for subsequent scans.

## Scan a file from the command line

[Download a prebuilt binary](https://github.com/cawalch/go-yara/releases/latest) or install the CLI with Go.

```sh
go install github.com/cawalch/go-yara/cmd/go-yara@v0.13.1
```

With `go-yara` on your `PATH`, save the same rule and scan a sample file.

```sh
cat > greeting.yar <<'YARA'
rule greeting {
    strings:
        $text = "hello" nocase
    condition:
        $text
}
YARA
printf 'Hello from Go\n' > sample.txt
go-yara greeting.yar sample.txt
```

The command prints `greeting sample.txt`. To validate the rule, inspect matching strings, or
count matching rules, put the flags after the rules file.

```sh
go-yara greeting.yar --mode=compile
go-yara greeting.yar --json -s sample.txt
go-yara greeting.yar --json -c sample.txt
```

A successful scan exits with status `0` even when no rules match. By default, `--json` writes one
record per matching rule and target. Use `--json -c` for a count per target, including zero.

## Combine rules by name

Use a list of rule names to count how many conditions are true. Private rules
contribute to the count without appearing in the public results.

```yara
private rule has_header { condition: uint16(0) == 0x5a4d }
private rule has_marker { strings: $a = "example" condition: $a }
private rule small_file { condition: filesize < 4096 }
rule two_signals {
    condition:
        2 of (has_header, has_marker, small_file)
}
```

The threshold can also be `any`, `all`, `none`, an integer expression, or a
percentage such as `50%`. Use explicit names. Rule-name wildcards, mixed lists
of rules and strings, and positional constraints on rule sets are unsupported.

## Choose a scan method

| Input or result | Call |
| --- | --- |
| Check whether any rule matches | `program.Matches(data)` |
| Get the matching rules | `program.MatchingRules(data)` |
| Reuse a slice for public rule names | `scanner.AppendMatchingRuleNames(names[:0], data)` |
| Inspect rule outcomes and string occurrences | `program.Scan(data)` |
| Scan a file by path | `program.ScanFile(path)` |
| Scan an `io.Reader` | `program.ScanReader(r)` or `program.MatchesReader(r)` |
| Scan sparse memory | `program.NewBlockScanner()`, then `Scan(base, data)` for each block and `Finish()` |

**A string can occur without its rule matching.** If a rule requires two occurrences and the
input contains only one, `result.Matches` can still contain that occurrence while
`result.MatchedRules` omits the rule. Use `compiler.WithReportedMatchesOnly()` to keep occurrences
only for reported rules, or `compiler.WithoutMatches()` to omit occurrence details.

For detailed hits without a per-rule verdict map, combine `compiler.WithReportedMatchesOnly()`
and `compiler.WithoutRuleResults()`. The first option alone still builds the verdict map.

Share a compiled program across goroutines. For custom options, create one scanner per worker
with `program.NewScanner(options...)`, reuse it sequentially, and call `Close()` when the worker
finishes. See [scanner reuse and cancellation](https://cawalch.github.io/go-yara/scanning/#reuse-a-scanner).

### Streams and memory

Reader scans use a bounded input window. Total memory can still grow with the number of
occurrences and the amount of evidence you request. `MatchesReader` can stop early once a
match is certain. Reader scans limit integer reads to the first 64 KiB. For regular files,
use `ScanFile` when rules need access to arbitrary offsets.

When scanning sparse memory, supply overlapping blocks if a pattern can cross a boundary.

For raw literal occurrences, use `compiler.NewLiteralOccurrenceScanner` or the CLI flag
`--literal-occurrences`. Both skip rule conditions, hex patterns, and regular expressions.

## Rules and compatibility

Rules can combine text, hex patterns, and regular expressions with counts, offsets, ranges,
and quantifiers. The built-in modules are `hash`, `math`, `string`, `time`, [`pe`](docs/pe-module.md),
and [`pcap`](docs/pcap-module.md). Applications can also [supply module data and Go functions](https://cawalch.github.io/go-yara/modules/#bind-structured-data).

When moving a ruleset from libyara, check the [compatibility matrix](docs/libyara-compatibility.md).
Use `compiler.WithStrictLibyaraCompatibility(true)` or `--strict-libyara` to enable stricter
compile-time checks. The `elf`, `dotnet`, and `cuckoo` modules are not bundled.

### Optional module backends

Both backends are enabled by default. For a text or log scanner, build your
application with `go build -tags=goyara_minimal .` to exclude both. Use
`goyara_no_pe` or `goyara_no_pcap` to exclude just one.

* Without PE, automatic `entrypoint` detection is unavailable.
* Without PCAP, the HTTP scan helpers, PCAP examples and capture comparison tool
  are excluded.

Use the same tags for builds and tests. Rules that import a disabled module
and caches that require its schema need an explicit replacement module.
To check the packages linked by your application, run
`go list -deps -tags=goyara_minimal .`. Go considers all build tags during
`go mod tidy`, so `go-pe` and `go-pcap` may still appear in `go.mod` and `go.sum`.

### Compiled rule caches

Save a program with `MarshalBinary` and reload it with `compiler.UnmarshalCompiledProgram`.
Load only trusted artifacts and rebind external values and custom module handlers at runtime.

Version 0.13.1 writes format 22 and reads formats 4–22. Recompile older rules from source
to get integer counts for `#a in (min..max)`. Keep a format-20 cache if you may roll back
to v0.11.1. See [cache compatibility and upgrades](https://cawalch.github.io/go-yara/releases/#compiled-rule-caches).

## Development

Run `make test` for Go tests and `make help` for all build and validation targets.
See the [contributor guide](CONTRIBUTING.md) for tool versions, focused checks,
and benchmark comparisons.

[Runnable examples](site/examples/) · [Performance guide](https://cawalch.github.io/go-yara/performance/) · [YARA Forge benchmarks](scripts/forge-perf/) · [Security policy](SECURITY.md) · [MIT license](LICENSE)
