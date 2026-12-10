#!/usr/bin/env bash
# Replay of spec/tla/h11_server_calls against colibri's h11 server connection (design §8 step
# 112). TLC walks the model at random from a seed and writes each step: the event, the result
# class the model gives the call, and the model's state. The simulator's replay run then makes
# the same calls on one `h11.Connection` and compares each result and each state. A step that
# differs prints its walk, and a call that halts leaves the walk's step as the last line.
#
# It needs Java, as `zig build tla` does, and it is not part of `zig build test`, which replays
# the committed walks of src/sim/h11_calls_walks.txt with no Java.
#
#   tools/h11_calls_replay.sh [seed [walks [depth]]]
#   tools/h11_calls_replay.sh --write      writes src/sim/h11_calls_walks.txt again
#   tools/h11_calls_replay.sh --nightly    26,000 walks of a seed from the clock, as the nightly
#                                          job of .github/workflows/ci.yml and tools/ci.sh with
#                                          CI_TLA=all run it
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly committed="${repository_root}/src/sim/h11_calls_walks.txt"
readonly committed_seed=1
readonly committed_walks=64
readonly default_walks=2000
# About 1 walk in 26,000 ends a response while a chunk-size line is half read under a bound of 1
# byte (docs/design/steps/step-112.md).
readonly nightly_walks=26000
readonly default_depth=81
readonly scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT

cd "${repository_root}"
if ! command -v java >/dev/null 2>&1; then
  echo "h11_calls_replay.sh: java is not installed" >&2
  exit 1
fi

if [ "${1:-}" = "--write" ]; then
  zig build tla -- walks "${committed_seed}" "${committed_walks}" "${default_depth}" \
    >"${scratch}/walks.txt"
  zig build sim -- --h11-calls-replay "${scratch}/walks.txt"
  cp "${scratch}/walks.txt" "${committed}"
  echo "h11_calls_replay.sh: wrote ${committed}"
  exit 0
fi

if [ "${1:-}" = "--nightly" ]; then
  set -- "$(date +%s)" "${nightly_walks}"
fi
seed="${1:-$(date +%s)}"
walks="${2:-${default_walks}}"
depth="${3:-${default_depth}}"
echo "h11_calls_replay.sh: seed ${seed}, ${walks} walks of depth ${depth}"
zig build tla -- walks "${seed}" "${walks}" "${depth}" >"${scratch}/walks.txt"
if ! zig build sim -- --h11-calls-replay "${scratch}/walks.txt"; then
  mkdir -p zig-out
  cp "${scratch}/walks.txt" zig-out/h11_calls_walks_failed.txt
  echo "h11_calls_replay.sh: seed ${seed} failed: zig-out/h11_calls_walks_failed.txt" >&2
  exit 1
fi
echo "h11_calls_replay.sh: seed ${seed}: the code follows the model on ${walks} walks"
