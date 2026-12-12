# YARA Forge measurements

The [nightly workflow](../../.github/workflows/yara-forge-nightly.yml) downloads a pinned YARA Forge full ruleset and checks the ZIP digest. It measures compile-only process peak RSS with GNU time, then runs a separate process for cache and scan measurements.

To repeat the detailed run locally, start at the repository root with the verified ZIP for release `20261122`.

```sh
unzip -p forge.zip packages/full/yara-rules-full.yar > forge.yar
GOMAXPROCS=2 GOEXPERIMENT="" go run ./scripts/forge-perf \
  -rules forge.yar -expected-rules 11853 -scan > metrics.json
```

The tool removes imports of unsupported modules and records compiler diagnostics for ignored rules. The expected count includes both compiled and ignored rules. Update the release, digest and expected rule count together when changing the pin.

The tool scans a reproducible 32 MiB pseudorandom input. It warms each scanner once and reports three samples with match details and per-rule verdict maps disabled. Allocation counters cover process-wide Go heap activity during each measured operation. The cache reload measurement excludes disk I/O.

The workflow compares against the latest compatible artifact among 20 earlier successful runs on the same branch. It checks the toolchain, runner, corpus, compiled rules, input and matched rule sets before reporting deltas. A new configuration starts a fresh baseline. These trends are informational. The PR performance gate separately tests dense inputs, including `BenchmarkScanReaderDenseRejected`.
