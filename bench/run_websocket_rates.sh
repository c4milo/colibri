# shellcheck shell=bash
#
# The two runs of the WebSocket inputs by rate (design §8 step 131, decision 193 as amended on
# 2026-12-20): bench/run.sh --websocket --throughput and bench/run.sh --websocket --latency. Each
# server echoes the messages of bench/websocket/load, as under --websocket alone.
#
# With --throughput, the load keeps each input's messages on their way for
# websocket_throughput_seconds, and bench/report_throughput.py gives the echoes a second and the
# share of its core that the server ran. With --latency, the load sends each input at each of its
# rates in turn, each message at its planned instant, and bench/report_websocket_latency.py gives
# each rate's latency.
#
# run_websocket.sh sources this file, which defines names alone, and run.sh reads what it assigns.
# Check the files with `shellcheck bench/run.sh`. `python3 bench/chart.py --test` sources it too,
# and checks what it refuses, the options of each load, and the lines that the charts read.

# --throughput: the seconds each load lasts, as each load of bench/run_throughput.sh.
readonly websocket_throughput_seconds=10
# --latency: the seconds of each rate, and the p99 that a sustained rate stays under, as in
# bench/run_latency.sh.
readonly websocket_latency_seconds=5
readonly websocket_latency_bound_ms=10
# The messages each connection keeps on their way at most. With the 8 connections that makes
# 512 for a load, the requests that paila keeps in flight in bench/run_latency.sh.
readonly websocket_latency_window=64
# The threads of the load, one for each load core.
readonly websocket_latency_workers=2
# The messages a second of each input's steps. Each ladder ends past the rate that one core
# echoes: a 16 KiB message, or one that the server inflates and compresses again, costs it
# more than 10 µs.
readonly websocket_small_rates=10000,20000,40000,80000,160000,320000,640000,1280000
readonly websocket_large_rates=2000,5000,10000,20000,40000,60000,80000
readonly websocket_deflate_rates=2000,5000,10000,20000,40000,60000

# Refuses the options that the WebSocket inputs do not run with: the inputs of another protocol,
# both runs by rate at once, and the profile with a run by rate. A profile samples the counted
# loads alone (design §8 step 135).
check_websocket_options() {
  if [ -n "$h11$h3" ] || { [ -n "$throughput" ] && [ -n "$latency" ]; } || { [ -n "$profile" ] && [ -n "$throughput$latency" ]; }; then
    echo "run.sh: --websocket runs with --filter, --base, --competitors, --rounds, and --profile, --throughput or --latency alone" >&2
    exit 2
  fi
}

# Writes the two loads by rate into the scratch folder, each a script of its own, as
# websocket_load.sh is.
write_websocket_rate_loads() {
  # The load of each input under --throughput: websocket_throughput_load.sh <input> <port>.
  cat >"$scratch/websocket_throughput_load.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\$1" in
  websocket-small-many) options=(-bytes ${websocket_small_len} -in-flight ${websocket_small_in_flight}) ;;
  websocket-large-many) options=(-bytes ${websocket_large_len} -in-flight ${websocket_large_in_flight}) ;;
  websocket-deflate-many) options=(-bytes ${websocket_deflate_len} -in-flight ${websocket_deflate_in_flight} -deflate) ;;
  *) echo "websocket_throughput_load.sh: no input \$1" >&2; exit 2 ;;
esac
exec ${scratch}/websocket-load -url "ws://127.0.0.1:\$2/echo" -connections ${websocket_connections} \\
  -seconds ${websocket_throughput_seconds}s "\${options[@]}"
EOF

  # The ladder of each input under --latency: websocket_ladder.sh <input> <port> <server's process>.
  cat >"$scratch/websocket_ladder.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\$1" in
  websocket-small-many) options=(-bytes ${websocket_small_len} -rates ${websocket_small_rates}) ;;
  websocket-large-many) options=(-bytes ${websocket_large_len} -rates ${websocket_large_rates}) ;;
  websocket-deflate-many) options=(-bytes ${websocket_deflate_len} -rates ${websocket_deflate_rates} -deflate) ;;
  *) echo "websocket_ladder.sh: no input \$1" >&2; exit 2 ;;
esac
exec ${scratch}/websocket-load -url "ws://127.0.0.1:\$2/echo" -connections ${websocket_connections} \\
  -in-flight ${websocket_latency_window} -workers ${websocket_latency_workers} \\
  -seconds ${websocket_latency_seconds}s -pid "\$3" "\${options[@]}"
EOF
}

# The lines machine.txt holds for the run: the load, and each input's messages.
websocket_rates_machine() {
  if [ -n "$throughput" ]; then
    echo "throughput=${websocket_throughput_seconds} s a load, ${websocket_connections} connections, each input's messages on their way"
    echo "websocket-small-many=messages of ${websocket_small_len} bytes, ${websocket_small_in_flight} in flight on each connection"
    echo "websocket-large-many=messages of ${websocket_large_len} bytes, ${websocket_large_in_flight} in flight on each connection"
    echo "websocket-deflate-many=messages of ${websocket_deflate_len} bytes, ${websocket_deflate_in_flight} in flight on each connection, permessage-deflate with no context takeover"
  else
    echo "load=websocket-load, each input's rates as one ladder on ${websocket_connections} connections, ${websocket_latency_window} messages on their way on each at most, ${websocket_latency_workers} threads on cores ${load_cores}"
    echo "ladder=${websocket_latency_seconds} seconds a rate, p99_bound_ms=${websocket_latency_bound_ms}"
    echo "websocket-small-many=messages of ${websocket_small_len} bytes, at ${websocket_small_rates} a second"
    echo "websocket-large-many=messages of ${websocket_large_len} bytes, at ${websocket_large_rates} a second"
    echo "websocket-deflate-many=messages of ${websocket_deflate_len} bytes, at ${websocket_deflate_rates} a second, permessage-deflate with no context takeover"
  fi
}

# Runs <input>'s ladder against <variant>'s server, and keeps each step's line. The load reads the
# server's CPU time itself, before each step and after it. A ladder that fails stops the run: an
# echo was wrong, or a message that the load sent had no echo.
measure_websocket_latency() {  # measure_websocket_latency <variant> <input> <round>
  local name="$1-$2-$3" pin=()
  start_server "$1" "$2" "$scratch/$name.server"
  if [ "$mode" = judge ]; then pin=(taskset -c "$load_cores"); fi
  "${pin[@]}" bash "$scratch/websocket_ladder.sh" "$2" "$(port_of "$1")" "$server_pid" >"$scratch/$name.ladder" ||
    fail "the ladder of $1 for $2 failed" "$scratch/$name.server"
  stop_server
  echo "$1,$2,$3,$scratch/$name.ladder" >>"$scratch/ladders.csv"
}
