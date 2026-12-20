#!/usr/bin/env bash
#
# The options that a profile and the WebSocket inputs of bench/run.sh run with (design §8 step
# 133), and the events that BENCH_EVENTS adds (step 137). A run reaches these checks with perf
# alone, so this file calls each one by itself: a case
# assigns the variables that run.sh assigns from its options, calls one check in a subshell, and
# requires its exit status. `sudo` is a function here, so the profile's check finds an event to
# sample with no perf on the machine.
#
#   bash bench/run_options_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The exit status of a check that takes its options, and of one that refuses them.
readonly taken=0
readonly refused=2
failures=0

# Calls <check> of bench/<file> with <assignments>, each `name=value`, over options that are all
# off, and counts the case as a failure unless the check exits with <status>.
expect() {  # expect <status> <file> <check> [assignments...]
  local want="$1" file="$2" check="$3" found=0
  shift 3
  (
    # shellcheck disable=SC2030,SC2034 # A case's options stay in its subshell, where the sourced checks read them.
    mode=judge base="" competitors="" websocket="" profile="" throughput="" latency="" h11="" h3="" rounds=5 BENCH_EVENTS=""
    # shellcheck disable=SC2329 # check_profile calls it, in the sourced file.
    sudo() { :; }
    for assignment in "$@"; do declare "$assignment"; done
    # shellcheck source=/dev/null # The file is an argument.
    source "$here/$file"
    "$check"
  ) >/dev/null 2>&1 || found=$?
  if [ "$found" -ne "$want" ]; then
    echo "run_options_test.sh: $check with [$*] exits $found, not $want" >&2
    failures=$((failures + 1))
  fi
}

# A profile samples colibri's server alone, and each alternative of the WebSocket inputs too.
expect "$taken" run_profile.sh check_profile
expect "$taken" run_profile.sh check_profile profile=yes
expect "$taken" run_profile.sh check_profile profile=yes websocket=yes
expect "$taken" run_profile.sh check_profile profile=yes websocket=yes competitors=yes
expect "$refused" run_profile.sh check_profile profile=yes competitors=yes
expect "$refused" run_profile.sh check_profile profile=yes base=tree
expect "$refused" run_profile.sh check_profile profile=yes websocket=yes base=tree
expect "$refused" run_profile.sh check_profile profile=yes mode=filter

# The WebSocket inputs take a profile of the counted loads, and one run by rate at most.
expect "$taken" run_websocket_rates.sh check_websocket_options websocket=yes
expect "$taken" run_websocket_rates.sh check_websocket_options websocket=yes profile=yes
expect "$taken" run_websocket_rates.sh check_websocket_options websocket=yes profile=yes competitors=yes
expect "$taken" run_websocket_rates.sh check_websocket_options websocket=yes throughput=yes
expect "$taken" run_websocket_rates.sh check_websocket_options websocket=yes latency=yes
expect "$refused" run_websocket_rates.sh check_websocket_options websocket=yes profile=yes throughput=yes
expect "$refused" run_websocket_rates.sh check_websocket_options websocket=yes profile=yes latency=yes
expect "$refused" run_websocket_rates.sh check_websocket_options websocket=yes throughput=yes latency=yes
expect "$refused" run_websocket_rates.sh check_websocket_options websocket=yes h11=yes
expect "$refused" run_websocket_rates.sh check_websocket_options websocket=yes h3=yes

# perf stat counts the events of BENCH_EVENTS beside the judge's: names with an optional modifier,
# joined by commas, in the judge's rounds alone.
expect "$taken" run_events.sh check_events
expect "$taken" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill
expect "$taken" run_events.sh check_events BENCH_EVENTS=l1d_cache_refill,l2d_cache_refill:u websocket=yes competitors=yes
expect "$refused" run_events.sh check_events "BENCH_EVENTS=l2d_cache_refill --output=/tmp/perf"
expect "$refused" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill,
expect "$refused" run_events.sh check_events BENCH_EVENTS=L2D_CACHE_REFILL
expect "$refused" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill mode=filter
expect "$refused" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill profile=yes
expect "$refused" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill websocket=yes throughput=yes
expect "$refused" run_events.sh check_events BENCH_EVENTS=l2d_cache_refill websocket=yes latency=yes

# The report names colibri's profile by its input, and an alternative's by its input and server.
expect_section() {  # expect_section <name> <variant> <input>
  local found
  # shellcheck source-path=SCRIPTDIR source=run_profile.sh
  found="$(source "$here/run_profile.sh" && profile_section "$2" "$3")"
  if [ "$found" != "$1" ]; then
    echo "run_options_test.sh: the profile of $3 under $2 is named $found, not $1" >&2
    failures=$((failures + 1))
  fi
}
expect_section websocket-large-many change websocket-large-many
expect_section websocket-large-many-uwebsockets uwebsockets websocket-large-many

if [ "$failures" -gt 0 ]; then
  echo "run_options_test.sh: $failures cases failed" >&2
  exit 1
fi
echo "run_options_test.sh: each check takes and refuses the options as the cases require"
