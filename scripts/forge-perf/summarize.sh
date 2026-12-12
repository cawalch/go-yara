#!/usr/bin/env bash
set -euo pipefail

metrics=$1
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
scratch=$(mktemp -d "$RUNNER_TEMP/forge-history.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

baseline=/dev/null
baseline_url=
if history=$(timeout 30s gh run list --repo "$GITHUB_REPOSITORY" --workflow yara-forge-nightly.yml \
    --branch "$GITHUB_REF_NAME" --status success --limit 20 --json attempt,databaseId,number,url); then
  while IFS=$'\t' read -r run_id attempt run_url; do
    candidate="$scratch/$run_id"
    if timeout 20s gh run download "$run_id" --repo "$GITHUB_REPOSITORY" \
        --name "yara-forge-$FORGE_RELEASE-metrics-$attempt" --dir "$candidate" >/dev/null 2>&1; then
      candidate_metrics="$candidate/yara-forge-metrics.json"
      if jq -e -L "$script_dir" --slurpfile previous "$candidate_metrics" \
          'include "report"; comparable($previous[0])' "$metrics" >/dev/null; then
        baseline=$candidate_metrics
        baseline_url=$run_url
        break
      fi
    fi
  done < <(jq -r --argjson current "$GITHUB_RUN_NUMBER" '
    sort_by(.number) | reverse | .[] |
    select(.number < $current) | [.databaseId, .attempt, .url] | @tsv
  ' <<< "$history")
else
  echo "::warning::Could not list earlier successful YARA Forge runs" >&2
fi

jq -r -L "$script_dir" --slurpfile previous "$baseline" --arg url "$baseline_url" \
  'include "report"; report($previous[0]; $url)' "$metrics"
