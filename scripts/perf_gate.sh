#!/usr/bin/env bash
set -euo pipefail

BASE_REF="${PERF_BASE_REF:-}"
BENCHTIME="${PERF_BENCHTIME:-100ms}"
COUNT="${PERF_COUNT:-6}"
RUN_SIMD="${PERF_SIMD:-1}"
RESULTS_DIR="${PERF_RESULTS_DIR:-}"
MAX_SEC_REGRESSION_PCT="${MAX_SEC_REGRESSION_PCT:-25}"
MAX_ALLOC_PCT="${MAX_ALLOC_PCT:-15}"

SCALAR_PATTERNS=(
    '^BenchmarkHexJumpLargeRange$'
    '^BenchmarkRegexMaxMatchSpan$'
    '^BenchmarkRegexCappedDenseTerminators$'
    '^BenchmarkRegexAtomlessRecords$/^printable$/^(Matches|Scan)$/^bytes=65536$'
    '^BenchmarkHighEPSSelectivity$/^(literal|regex|mixed)$/^((clean|sparse|dense|near_miss))$'
    '^BenchmarkHighEPSMatchingRulesSelectivity$/^mixed$/^(sparse|dense)$'
    '^BenchmarkHighEPSParallel10K$/^mixed$/^(sparse|dense)$'
    '^BenchmarkHighEPSGateThenScan$/^mixed$/^(sparse|dense)$'
    '^BenchmarkPrefilterRejectScale$/^rules=64$/^strings=12$'
    '^BenchmarkEvidenceScanPaths$/^(normal|match_heavy_evidence_enabled|match_heavy_borrowed_evidence_enabled)$'
    '^BenchmarkCorpusPrefixAtoms$/^rules=512$/^(clean|shared_atom|match)$'
    '^BenchmarkSharedNonTextFastScan$/^(regex|hex)$/^(full|fast)$'
    '^BenchmarkScanReaderDenseRejected$'
    '^(BenchmarkStreamingScan_1MB|BenchmarkMatchesReaderEarlyTermination_10MB)$'
)
SIMD_PATTERNS=(
    '^BenchmarkHighEPSSelectivity$/^(literal|regex|mixed)$/^clean$'
    '^BenchmarkHighEPSParallel10K$/^mixed$/^(sparse|dense)$'
)

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --base) BASE_REF="$2"; shift ;;
        --benchtime) BENCHTIME="$2"; shift ;;
        --count) COUNT="$2"; shift ;;
        --no-simd) RUN_SIMD=0 ;;
        --results-dir) RESULTS_DIR="$2"; shift ;;
        *) echo "usage: $0 [--base <git-ref>] [--benchtime <dur>] [--count <n>] [--no-simd] [--results-dir <path>]" >&2; exit 2 ;;
    esac
    shift
done

REPO_ROOT=$(git rev-parse --show-toplevel)
TMP_DIR=$(mktemp -d)

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

RESULTS_DIR="${RESULTS_DIR:-$TMP_DIR/results}"
mkdir -p "$RESULTS_DIR"
RESULTS_DIR=$(cd "$RESULTS_DIR" && pwd)

if [[ ! "$COUNT" =~ ^[1-9][0-9]*$ ]]; then
    echo "Benchmark count must be a positive integer" >&2
    exit 2
fi

ensure_benchstat() {
    if command -v benchstat >/dev/null 2>&1; then
        return 0
    fi
    echo "Installing benchstat..."
    go install golang.org/x/perf/cmd/benchstat@v0.0.0-20261117185222-4febdb082b2c
    local go_path
    go_path=$(go env GOPATH)
    export PATH="$go_path/bin:$PATH"
}

build_benchmarks() {
    local revision="$1"
    local source="$2"
    (
        cd "$source"
        go test -c -o "$TMP_DIR/${revision}_scalar.test" ./compiler
        local cli_dir=./internal/cli
        if [[ ! -d "$cli_dir" ]]; then
            cli_dir=./cmd
        fi
        go test -c -o "$TMP_DIR/${revision}_cli.test" "$cli_dir"
        if [[ "$RUN_SIMD" = "1" ]]; then
            GOEXPERIMENT=simd go test -c -o "$TMP_DIR/${revision}_simd.test" ./compiler
        fi
    )
}

measure() {
    local revision="$1" package="$2" pattern="$3" benchtime="$4" count="$5" output="$6"
    local source="$REPO_ROOT"
    if [[ "$revision" == "base" ]]; then
        source="$BASE_SRC"
    fi
    (
        cd "$source"
        "$TMP_DIR/${revision}_${package}.test" -test.run '^$' -test.bench "$pattern" \
            -test.benchmem -test.benchtime="$benchtime" -test.count="$count"
    ) >> "$output"
}

measure_pattern() {
    local directory="$1" mode="$2" package="$3" pattern="$4" benchtime="$5" start_head="$6"
    local head="$directory/head_$mode.txt"
    local base="$directory/base_$mode.txt"
    if [[ -z "$BASE_SRC" ]]; then
        measure head "$package" "$pattern" "$benchtime" "$COUNT" "$head"
        return
    fi

    # Reuse fixture setup for two samples per process and reverse the order
    # in each successive pair so neither revision always runs first.
    local offset round batch
    for ((offset=0, round=start_head; offset<COUNT; offset+=2, round++)); do
        batch=$((COUNT - offset))
        if ((batch > 2)); then
            batch=2
        fi
        if ((round % 2 == 0)); then
            measure base "$package" "$pattern" "$benchtime" "$batch" "$base"
            measure head "$package" "$pattern" "$benchtime" "$batch" "$head"
        else
            measure head "$package" "$pattern" "$benchtime" "$batch" "$head"
            measure base "$package" "$pattern" "$benchtime" "$batch" "$base"
        fi
    done
}

collect_mode() {
    local phase="$1" mode="$2" benchtime="$3" start_head="$4"
    local directory="$RESULTS_DIR/$phase"
    local patterns pat
    mkdir -p "$directory"
    : > "$directory/head_$mode.txt"
    if [[ -n "$BASE_SRC" ]]; then
        : > "$directory/base_$mode.txt"
    fi

    echo "Measuring $mode ($phase, $COUNT samples at $benchtime)..."
    if [[ "$mode" == "scalar" ]]; then
        patterns=("${SCALAR_PATTERNS[@]}")
    else
        patterns=("${SIMD_PATTERNS[@]}")
    fi
    for pat in "${patterns[@]}"; do
        measure_pattern "$directory" "$mode" "$mode" "$pat" "$benchtime" "$start_head"
    done
    if [[ "$mode" == "scalar" ]]; then
        measure_pattern "$directory" "$mode" cli '^BenchmarkCLIScanUnusedText$' "$benchtime" "$start_head"
    fi
}

compare_benchstat() {
    local phase="$1" mode="$2"
    local directory="$RESULTS_DIR/$phase"
    local base_file="$directory/base_$mode.txt" head_file="$directory/head_$mode.txt"
    local txt_file="$directory/$mode.txt" csv_file="$directory/$mode.csv"

    if [[ "$mode" == "scalar" && ! -d "$BASE_SRC/internal/cli" ]]; then
        # Older baselines used package main. Normalize the comparison only.
        mkdir -p "$TMP_DIR/$phase"
        head_file="$TMP_DIR/$phase/head_$mode.txt"
        sed 's|^pkg: github.com/cawalch/go-yara/internal/cli$|pkg: github.com/cawalch/go-yara/cmd|' \
            "$directory/head_$mode.txt" > "$head_file"
    fi
    benchstat -alpha 0.05 "$base_file" "$head_file" > "$txt_file"
    benchstat -alpha 0.05 -format csv "$base_file" "$head_file" > "$csv_file"

    echo
    echo "=== Performance Gate ($mode, $phase) ==="
    cat "$txt_file"

    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        {
            echo "### Performance Gate ($mode, $phase)"
            echo '```text'
            cat "$txt_file"
            echo '```'
        } >> "$GITHUB_STEP_SUMMARY"
    fi
}

check_mode() {
    local mode="$1"
    local args=()
    if [[ -n "$BASE_SRC" ]]; then
        compare_benchstat initial "$mode"
        args+=(--compare)
    fi

    local status
    if python3 "$REPO_ROOT/scripts/perf_gate_checks.py" "$mode" "$RESULTS_DIR/initial" "$COUNT" \
        "$MAX_SEC_REGRESSION_PCT" "$MAX_ALLOC_PCT" "${args[@]+"${args[@]}"}"; then
        return
    else
        status=$?
    fi
    if [[ "$status" != "3" ]]; then
        return "$status"
    fi

    # Go durations add successive components, e.g. 100ms100ms100ms.
    local duration="${BENCHTIME#+}"
    local longer_time="$duration$duration$duration"
    if [[ "$BENCHTIME" == *x ]]; then
        longer_time="$(python3 -c 'import sys; print(3 * int(sys.argv[1]))' "${BENCHTIME%x}")x"
    fi
    echo "Confirming $mode timing regressions with a fresh, longer sample..."
    collect_mode confirmation "$mode" "$longer_time" 1
    if [[ -n "$BASE_SRC" ]]; then
        compare_benchstat confirmation "$mode"
    fi
    python3 "$REPO_ROOT/scripts/perf_gate_checks.py" "$mode" "$RESULTS_DIR/confirmation" "$COUNT" \
        "$MAX_SEC_REGRESSION_PCT" "$MAX_ALLOC_PCT" "${args[@]+"${args[@]}"}" \
        --confirm-from "$RESULTS_DIR/initial/${mode}_timing.json"
}

echo "Running deterministic zero-allocation contract tests..."
go test ./compiler -run '^TestHighEPSZeroAllocationContracts$' -count=1

ensure_benchstat

HEAD_SHA=$(git -C "$REPO_ROOT" rev-parse HEAD)
RESOLVED_BASE=""
if [[ -n "$BASE_REF" ]]; then
    RESOLVED_BASE=$(git -C "$REPO_ROOT" rev-parse --verify "$BASE_REF" 2>/dev/null || true)
fi

BASE_SRC=""
if [[ -z "$RESOLVED_BASE" ]] || { [[ "$RESOLVED_BASE" = "$HEAD_SHA" ]] && [[ -z "$(git -C "$REPO_ROOT" status --porcelain)" ]]; }; then
    echo "No distinct base commit provided; running standalone benchmark snapshot."
else
    echo "Comparing HEAD against base $RESOLVED_BASE..."
    BASE_SRC="$TMP_DIR/base_src"
    mkdir "$BASE_SRC"
    git -C "$REPO_ROOT" archive "$RESOLVED_BASE" | tar -x -C "$BASE_SRC"

    # Install the same synthetic inputs on both revisions, including baselines
    # that predate these benchmark harnesses.
    cp "$REPO_ROOT/compiler/hex_jump_bench_test.go" "$BASE_SRC/compiler/hex_jump_bench_test.go"
    cp "$REPO_ROOT/compiler/regex_span_bench_test.go" "$BASE_SRC/compiler/regex_span_bench_test.go"
    cp "$REPO_ROOT/compiler/nontext_cache_bench_test.go" "$BASE_SRC/compiler/nontext_cache_bench_test.go"
    if [[ -d "$BASE_SRC/internal/cli" ]]; then
        cp "$REPO_ROOT/internal/cli/scan_bench_test.go" "$BASE_SRC/internal/cli/"
    else
        sed 's/^package cli$/package main/' "$REPO_ROOT/internal/cli/scan_bench_test.go" > "$BASE_SRC/cmd/scan_bench_test.go"
    fi
    build_benchmarks base "$BASE_SRC"
fi

{
    printf 'head: %s\nbase: %s\ninitial benchtime: %s\nsamples per row: %s\n' \
        "$HEAD_SHA" "${BASE_SRC:+$RESOLVED_BASE}" "$BENCHTIME" "$COUNT"
    go version
} > "$RESULTS_DIR/run.txt"

build_benchmarks head "$REPO_ROOT"
collect_mode initial scalar "$BENCHTIME" 0
if [[ "$RUN_SIMD" = "1" ]]; then
    collect_mode initial simd "$BENCHTIME" 0
fi

check_mode scalar
if [[ "$RUN_SIMD" = "1" ]]; then
    check_mode simd
fi
if [[ -z "$BASE_SRC" ]]; then
    cat "$RESULTS_DIR/initial/head_scalar.txt"
    if [[ "$RUN_SIMD" = "1" ]]; then
        cat "$RESULTS_DIR/initial/head_simd.txt"
    fi
fi
