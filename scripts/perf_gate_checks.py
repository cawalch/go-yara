"""Evaluate the allocation and timing checks used by perf_gate.sh."""

import argparse
import collections
import csv
import json
from pathlib import Path
import re
import statistics
import sys


TIMING_SUSPECT = 3
TIME_METRIC = " [sec/op]"

HEX_JUMPS = {
    "max_int32_no_match",
    "wildcard_then_missing_no_match",
    "repeated_prefix_then_missing_no_match",
    "unbounded_no_match",
    "max_int32_match_at_end",
}

TIMING_RATIOS = (
    ("RegexMaxMatchSpan/span=4096", "RegexMaxMatchSpan/span=0", 2),
    ("CLIScanUnusedText/unused", "CLIScanUnusedText/referenced", 4),
    ("CLIScanUnusedText/regex_range_with_unused", "CLIScanUnusedText/regex_range", 4),
    ("SharedNonTextFastScan/regex/fast", "SharedNonTextFastScan/regex/full", 4),
    ("SharedNonTextFastScan/hex/fast", "SharedNonTextFastScan/hex/full", 4),
)


def without_cpu_suffix(name):
    return re.sub(r"-\d+$", "", name)


def read_timings(path):
    samples = collections.defaultdict(list)
    with path.open() as source:
        for line in source:
            match = re.match(r"^Benchmark(\S+?)\s+\d+\s+([\d.]+)\s+ns/op\b", line)
            if match:
                name = without_cpu_suffix(match[1])
                samples[name].append(float(match[2]))
    return samples


def check_hex_jumps(path, samples, count):
    jumps = {
        name.removeprefix("HexJumpLargeRange/"): len(values)
        for name, values in samples.items()
        if name.startswith("HexJumpLargeRange/")
    }
    if set(jumps) != HEX_JUMPS or any(n != count for n in jumps.values()):
        raise ValueError(f"Incomplete hex-jump benchmark samples in {path}: {jumps}")


def check_ratios(samples, count, timing, observed):
    spans = {
        name.removeprefix("RegexMaxMatchSpan/span=")
        for name in samples
        if name.startswith("RegexMaxMatchSpan/span=")
    }
    if spans != {"0", "256", "4096", "65536"} or any(
        len(samples["RegexMaxMatchSpan/span=" + span]) != count for span in spans
    ):
        raise ValueError("Incomplete regex span benchmark samples")

    for candidate, control, limit in TIMING_RATIOS:
        times = [samples[name] for name in (candidate, control)]
        if any(len(group) != count for group in times):
            raise ValueError(f"Incomplete scanner benchmark samples for {candidate} and {control}")
        ratio = statistics.median(times[0]) / statistics.median(times[1])
        key = f"{candidate} / {control}"
        observed.add(key)
        print(f"{key} time ratio: {ratio:.2f}")
        if ratio > limit:
            timing[key] = f"{key}: {ratio:.2f}× exceeds the {limit}× limit"


def parse_pct(value):
    match = re.fullmatch(r"([+-]?\d+(?:\.\d+)?)%", value.strip())
    return float(match[1]) if match else None


def parse_p(value):
    match = re.search(r"p=(\d+(?:\.\d+)?)", value)
    return float(match[1]) if match else 1.0


def parse_num(value):
    tokens = value.split()
    if not tokens:
        return None
    token = tokens[0]
    multipliers = (
        ("Gi", 1024**3), ("Mi", 1024**2), ("Ki", 1024),
        ("ns", 1e-9), ("us", 1e-6), ("µs", 1e-6), ("ms", 1e-3),
        ("G", 1e9), ("M", 1e6), ("k", 1e3),
        ("n", 1e-9), ("µ", 1e-6), ("u", 1e-6), ("m", 1e-3), ("s", 1.0),
    )
    try:
        for suffix, multiplier in multipliers:
            if token.endswith(suffix):
                return float(token[:-len(suffix)]) * multiplier
        return float(token)
    except ValueError:
        return None


def check_comparison(path, max_sec_pct, max_alloc_pct, timing, observed):
    allocation = []
    paired_timings = 0
    section = ""
    with path.open(newline="") as source:
        for row in csv.reader(source):
            if not row:
                continue
            if len(row) >= 2 and not row[0] and row[1] in ("sec/op", "B/op", "allocs/op", "B/s"):
                section = row[1]
                continue
            if row[0].startswith(("goos:", "goarch:", "pkg:", "cpu:", "geomean", "¹", "²", "³", "⁴")):
                continue
            if section not in ("sec/op", "B/op", "allocs/op") or len(row) < 6:
                continue
            name = row[0]
            base = parse_num(row[1])
            head = parse_num(row[3])
            if base is None or head is None:
                continue
            pct = parse_pct(row[5])
            p = parse_p(row[6]) if len(row) > 6 else 1.0

            if section == "sec/op":
                paired_timings += 1
                key = name + TIME_METRIC
                observed.add(key)
                if pct is not None and p < 0.05 and pct > max_sec_pct:
                    timing[key] = f"{key}: +{pct:.2f}% (p={p:.3f}) exceeds +{max_sec_pct:.1f}% limit ({base} -> {head})"
            elif section == "allocs/op":
                if base == 0 and head >= 1:
                    allocation.append(f"{name} [allocs/op]: broke zero-allocation invariant ({base:.0f} -> {head:.0f})")
                elif pct is not None and p < 0.05 and pct > max_alloc_pct and head - base >= 1:
                    allocation.append(f"{name} [allocs/op]: +{pct:.2f}% (p={p:.3f}) ({base:.1f} -> {head:.1f})")
            else:
                if base <= 64 and head - base > 16 and (p < 0.05 or head >= 64):
                    allocation.append(f"{name} [B/op]: {base:.0f} -> {head:.0f} (+{head - base:.0f} B)")
                elif base > 64 and pct is not None and p < 0.05 and pct > max_alloc_pct:
                    allocation.append(f"{name} [B/op]: +{pct:.2f}% (p={p:.3f}) ({base:.0f} -> {head:.0f})")
    if paired_timings == 0:
        raise ValueError(f"No paired timing rows in benchstat comparison {path}")
    return allocation


def check_confirmation(initial, observed, base_samples, head_samples, count):
    missing = initial.keys() - observed
    if missing:
        raise ValueError(f"Missing confirmation timing rows: {', '.join(sorted(missing))}")
    for key in initial:
        if key.endswith(TIME_METRIC):
            name = without_cpu_suffix(key.removesuffix(TIME_METRIC))
            baseline = len(base_samples.get(name, ()))
            candidate = len(head_samples.get(name, ()))
            if baseline != count or candidate != count:
                raise ValueError(
                    f"Incomplete confirmation samples for {key}: "
                    f"expected {count} per revision, got {baseline} baseline and {candidate} candidate"
                )


def report(heading, findings):
    if findings:
        print(heading, file=sys.stderr)
        for finding in findings:
            print(f"  - {finding}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scalar", "simd"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("count", type=int)
    parser.add_argument("max_sec_pct", type=float)
    parser.add_argument("max_alloc_pct", type=float)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--confirm-from", type=Path)
    args = parser.parse_args()
    directory = args.directory
    timing = {}
    observed = set()
    allocation = []
    head = directory / f"head_{args.mode}.txt"
    base = directory / f"base_{args.mode}.txt"
    head_samples = read_timings(head)
    base_samples = read_timings(base) if args.compare else {}

    if args.mode == "scalar":
        check_hex_jumps(head, head_samples, args.count)
        check_ratios(head_samples, args.count, timing, observed)
        if args.compare:
            check_hex_jumps(base, base_samples, args.count)
    if args.compare:
        allocation = check_comparison(
            directory / f"{args.mode}.csv", args.max_sec_pct, args.max_alloc_pct, timing, observed
        )

    (directory / f"{args.mode}_timing.json").write_text(json.dumps(timing, indent=2) + "\n")
    if allocation:
        report("ALLOCATION REGRESSION DETECTED:", allocation)
        return 1
    if args.confirm_from:
        initial = json.loads(args.confirm_from.read_text())
        check_confirmation(initial, observed, base_samples, head_samples, args.count)
        confirmed = [detail for key, detail in timing.items() if key in initial]
        if confirmed:
            report("CONFIRMED TIMING REGRESSION:", confirmed)
            return 1
        print("The longer sample did not reproduce any initial timing regression.")
    elif timing:
        report("POSSIBLE TIMING REGRESSION:", timing.values())
        return TIMING_SUSPECT
    else:
        print("No performance or allocation regressions detected.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as error:
        sys.exit(str(error))
