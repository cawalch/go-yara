def comparison_key:
  [
    .schema_version,
    .release,
    .corpus_sha256,
    .source_sha256,
    .go_version,
    .goexperiment,
    .gomaxprocs,
    .runner,
    .runner_cpu,
    .runner_image,
    .compiled_rules,
    .compiled_rules_sha256,
    (.ignored_rules | length),
    .scan.input_sha256,
    .scan.input_bytes,
    .scan.buffer.samples[0].matched_rules_sha256,
    .scan.reader.samples[0].matched_rules_sha256
  ];

def metric_rows:
  [
    ["Compile time (s)", .compile.seconds],
    ["Compile peak RSS (MiB)", (.compile_peak_rss_kib / 1024)],
    ["Compile heap bytes allocated", .compile.alloc_bytes],
    ["Compile heap allocations", .compile.allocs],
    ["Serialized cache (bytes)", .cache.bytes],
    ["Cache reload time (s)", .cache.reload.seconds],
    ["Cache reload heap bytes allocated", .cache.reload.alloc_bytes],
    ["Cache reload heap allocations", .cache.reload.allocs],
    ["Byte slice throughput (MiB/s)", .scan.buffer.median_mib_per_second],
    ["Byte slice heap bytes allocated", .scan.buffer.median_alloc_bytes],
    ["Byte slice heap allocations", .scan.buffer.median_allocs],
    ["Reader throughput (MiB/s)", .scan.reader.median_mib_per_second],
    ["Reader heap bytes allocated", .scan.reader.median_alloc_bytes],
    ["Reader heap allocations", .scan.reader.median_allocs]
  ];

def comparable($previous):
  ($previous | type == "object") and
  (comparison_key == ($previous | comparison_key)) and
  ($previous | metric_rows | all(.[][1]; type == "number"));

def rounded: (. * 100 | round) / 100;

def change($before; $after):
  if $before == 0 then "—"
  else ((($after / $before - 1) * 100 | rounded) | tostring) + "%"
  end;

def report($previous; $url):
  . as $current |
  "### YARA Forge full \(.release)", "",
  "Compiled **\(.compiled_rules)** of **\(.compiled_rules + (.ignored_rules | length))** rules. The artifact lists all **\(.ignored_rules | length)** ignored rules with diagnostics.",
  (if (.removed_imports | length) > 0 then "Removed unsupported imports: \(.removed_imports | map(split("\"")[1]) | join(", "))." else empty end),
  "", "Go \(.go_version | ltrimstr("go")), \(.runner_image) \(.runner), \(.runner_cpu), GOMAXPROCS=\(.gomaxprocs).",
  "",
  "Throughput and scan allocations are medians of three warmed scans of a deterministic \(.scan.input_bytes / 1048576) MiB input.",
  "Matched rules: \(.scan.buffer.samples[0].matched_rules) for the byte slice and \(.scan.reader.samples[0].matched_rules) for the reader.",
  (if .scan.buffer.samples[0].matched_rules_sha256 != .scan.reader.samples[0].matched_rules_sha256 then
    "The byte slice and reader scans matched different rule sets."
  else empty end),
  "Cache reload measures in-memory decoding. Allocation metrics count process-wide Go heap bytes and objects.",
  "",
  (if $previous == null then
    "No comparable artifact was available among the latest 20 successful runs on this branch.",
    "",
    "| Metric | Current |",
    "| --- | ---: |",
    (metric_rows[] | "| \(.[0]) | \(.[1] | rounded) |")
  else
    "Compared with [the most recent comparable run](\($url)) (\($previous.commit[0:12])). Changes are relative to that run.",
    "",
    "| Metric | Current | Previous | Change |",
    "| --- | ---: | ---: | ---: |",
    ($current | metric_rows) as $rows |
    ($previous | metric_rows) as $old_rows |
    range($rows | length) as $i |
    $rows[$i] as [$label, $after] |
    $old_rows[$i][1] as $before |
    "| \($label) | \($after | rounded) | \($before | rounded) | \(change($before; $after)) |"
  end);
