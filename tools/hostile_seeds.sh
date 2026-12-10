#!/usr/bin/env bash
# Runs each hostile check from a first seed (decision 187, docs/design/steps/step-114.md).
#
# `zig build test` runs seeds 0 to 255 of each hostile check, the same on each run. This script
# runs 4,096 more seeds of each one, in ReleaseSafe, from a first seed: the clock in seconds when
# none is given. So each night's run reads seeds that no run read before. A seed that halts or
# fails is the last line the simulator prints, and the script names the command that runs it
# again.
#
#   tools/hostile_seeds.sh [first seed, in hexadecimal]
#
# The nightly job of .github/workflows/ci.yml runs it, and tools/ci.sh runs it with CI_TLA=all.
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT

cd "${repository_root}"
first="${1:-$(printf '%x' "$(date +%s)")}"
first="${first#0x}"
echo "hostile_seeds.sh: first seed 0x${first}"
if ! zig build sim -Drelease -- --hostile-from "0x${first}" >"${scratch}/run.log" 2>&1; then
  # The last seed the simulator named is the one that halted or failed.
  grep -E "^hostile-from: " "${scratch}/run.log" | tail -n 2 >&2 || true
  tail -n 40 "${scratch}/run.log" >&2
  echo "hostile_seeds.sh: a seed from 0x${first} failed" >&2
  exit 1
fi
grep -E "^hostile-from: [0-9]+ checks" "${scratch}/run.log" | sed 's/^hostile-from: /hostile_seeds.sh: /'
