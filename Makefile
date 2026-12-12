.PHONY: build build-simd clean check test test-all test-race test-simd test-bugproof coverage \
	vet analyze lint lint-fix vulncheck fmt fmt-check tidy tidy-check fix fuzz \
	bench bench-save benchstat bench-scan bench-simd bench-prefilter-scale \
	bench-single-rule-size perf-gate profile-scan trace-scan help

PKG ?= ./compiler
BENCH ?= .
BENCHTIME ?= 1s
COUNT ?= 1
FUZZTIME ?= 30s
BIN_DIR ?= ./bin

build: ## Build bin/go-yara
	@mkdir -p $(BIN_DIR)
	go build -trimpath -o $(BIN_DIR)/go-yara ./cmd/go-yara

build-simd: ## Build the CLI with experimental SIMD
	@mkdir -p $(BIN_DIR)
	GOEXPERIMENT=simd go build -trimpath -o $(BIN_DIR)/go-yara ./cmd/go-yara

clean: ## Remove build, profile, coverage, and benchmark outputs
	rm -rf $(BIN_DIR) profiles/*.out benchmarks/*.txt coverage.out coverage.html *.test go-yara-diff-findings.jsonl

check: fmt-check tidy-check vet analyze lint vulncheck test ## Run fmt-check, tidy-check, vet, analyze, lint, vulncheck, and test

test: ## Run Go tests
	go test ./...

test-all: test test-bugproof ## Run test and test-bugproof

test-race: ## Run Go tests with the race detector
	go test -race ./...

test-simd: ## Run SIMD byte search tests
	GOEXPERIMENT=simd go test ./compiler -run TestByteSearch -count=1

test-bugproof: ## Run differential tests with the pinned YARA CLI
	go test -tags bugproof -race ./tests/integration/ -run TestBug

coverage: ## Generate coverage.html
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

vet: ## Run go vet
	go vet ./...

analyze: ## Run project analyzers
	go run ./cmd/go-yara-analyzers ./...

lint: ## Run golangci-lint
	golangci-lint run --config=.golangci.yml

lint-fix: ## Apply automatic lint fixes
	golangci-lint run --config=.golangci.yml --fix

fmt: ## Format Go files and organize imports
	@gofmt -s -w .
	@if command -v goimports >/dev/null 2>&1; then \
		goimports -w -local github.com/cawalch/go-yara .; \
	else \
		echo "goimports not found; install with: go install golang.org/x/tools/cmd/goimports@v0.52.0"; \
	fi

tidy: ## Update go.mod and go.sum
	go mod tidy

fix: fmt tidy lint-fix ## Run fmt, tidy, and lint-fix

vulncheck: ## Run govulncheck
	go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

fmt-check: ## Check Go formatting and imports
	@files="$$(gofmt -s -l .)" || exit 1; \
	if [ -n "$$files" ]; then echo "Run make fmt to format these files"; echo "$$files"; exit 1; fi
	@files="$$(goimports -l .)" || exit 1; \
	if [ -n "$$files" ]; then echo "Run make fmt to update imports in these files"; echo "$$files"; exit 1; fi

tidy-check: ## Show pending module changes without writing them
	go mod tidy -diff

fuzz: ## Run fuzz targets with FUZZTIME=30s each
	./scripts/fuzz_all.sh --time "$(FUZZTIME)"

bench: ## Run benchmarks with PKG=./compiler BENCH=. by default
	go test "$(PKG)" -run '^$$' -bench '$(BENCH)' -benchmem \
		-benchtime="$(BENCHTIME)" -count="$(COUNT)"

bench-save: ## Save benchmark results under benchmarks/
	@mkdir -p benchmarks
	@out="benchmarks/bench_$$(date +%Y%m%d_%H%M%S).txt"; \
	echo "Writing $$out"; \
	go test "$(PKG)" -run '^$$' -bench '$(BENCH)' -benchmem \
		-benchtime="$(BENCHTIME)" -count="$(COUNT)" > "$$out"

benchstat: ## Compare BASE=old.txt NEW=new.txt
	@if ! command -v benchstat >/dev/null 2>&1; then \
		echo "benchstat not found; install golang.org/x/perf/cmd/benchstat"; \
		exit 1; \
	fi
	@test -n "$(BASE)" -a -n "$(NEW)" || \
		(echo "usage: make benchstat BASE=old.txt NEW=new.txt"; exit 2)
	benchstat "$(BASE)" "$(NEW)"

bench-scan: ## Benchmark core scanner paths
	go test ./compiler -run '^$$' \
		-bench '^Benchmark(ProductionScanner|ProductionScannerUniquePatterns|MultiRuleScanner)$$' \
		-benchmem -count=5

bench-simd: ## Benchmark experimental SIMD
	GOEXPERIMENT=simd go test ./compiler -run '^$$' \
		-bench '^BenchmarkSIMD' \
		-benchmem -count=3

bench-prefilter-scale: ## Benchmark shared prefilter scaling
	go test ./compiler -run '^$$' -bench '^BenchmarkSharedNonTextPrefilterScale$$' \
		-benchmem -count=5

bench-single-rule-size: ## Benchmark scan time by input size
	go test ./compiler -run '^$$' -bench '^BenchmarkSingleRuleScanSize$$' \
		-benchmem -count=5

perf-gate: ## Compare performance against a baseline (BASE=origin/main)
	./scripts/perf_gate.sh $(if $(BASE),--base $(BASE),)

profile-scan: ## Write scanner CPU and memory profiles
	@mkdir -p profiles
	go test ./compiler -run '^$$' -bench '^BenchmarkProductionScanner$$' \
		-benchtime=5s -cpuprofile profiles/scanner_cpu.out \
		-memprofile profiles/scanner_mem.out

trace-scan: ## Write a scanner execution trace
	@mkdir -p profiles
	go test ./compiler -run '^$$' -bench '^BenchmarkProductionScanner$$' \
		-benchtime=2s -trace profiles/scanner_trace.out

help:
	@awk -F ':[^#]*## ' '/^[a-z-]+:.*## / { printf "  %-23s %s\n", $$1, $$2 }' $(firstword $(MAKEFILE_LIST))
