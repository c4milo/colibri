# shellcheck shell=bash
#
# paila, the load generator of bench/run_latency.sh (design §8 step 13f.10, github.com/c4milo/paila).
# paila plans request i at the start plus i / rate, and times each request from its planned
# instant, so the latency holds the queue time that coordinated omission hides. Its JSON keeps
# oha's members (paila's decision 15), and bench/report_latency.py reads them, with paila's own
# verdict on which side was the limit (paila's design §9). run_latency.sh sources this file. Check
# the files with `shellcheck -x bench/run_latency.sh`.
#
# BENCH_PAILA names a paila that is built already, and otherwise the script builds paila at
# `paila_commit` with this tree's Zig, from github.com, which needs no token. paila's stderr goes
# to `<rate>.stderr` or `ladder.stderr` beside its JSON.
#
# Each server runs the rates of a protocol as one ladder (design §8 step 13f.11, paila's decision
# 34 as amended): each rate is a step of `seconds` on the connections that paila opened once, with
# no bound, so each step runs. Each step names its first instant on the system's clock, and a
# sampler reads the server's threads and the UDP counts each `sample_seconds` beside it.
# bench/report_latency_ladder.py cuts the samples by step. Each step holds its latency histogram
# too, which the report counts in bins for bench/chart.py (design §8 step 134).

# The version of github.com/c4milo/paila that the script builds, and the commit on its main that
# the script fetches. paila 0.4.0 writes each step's latency histogram (paila's decision 34 as
# amended on 2026-12-20), from which bench/report_latency.py writes the latency distributions
# (design §8 step 134). The commit is the fourth after the one that named 0.4.0, and paila calls
# itself 0.4.0 there too. It reads a response's end after the tick that returned the response, and
# not at that tick's start, which came before the response (paila's decision 36).
readonly paila_version=v0.4.0
readonly paila_commit=a532f00dd6a885fe634668018000ec85c2696396
# paila keeps 512 requests in flight over h2, h2-tls and h3 as 32 connections of 16 streams, as
# it has since design §8 step 13f.8. A run of 16 streams holds clients of 16 requests, which map
# less memory than clients of 100. paila imports colibri v0.26.3 since its v0.3.2, and v0.26.5 in
# its v0.4.0, whose client reads its slots up to the last one held
# (https://github.com/c4milo/colibri/issues/175), so the two take about the same CPU. Over h11 it
# keeps `h11_connections`, each with one request at a time.
readonly paila_connections=32
readonly paila_streams=16
# The exit status of a paila whose plan ran and wrote its report, while no request got a response
# (paila's decision 27). Its JSON says so, and the run goes on.
readonly paila_no_response=3

# The paila program: BENCH_PAILA, or one built at `paila_commit`.
paila_program() {
  if [ -n "${BENCH_PAILA:-}" ]; then
    echo "$BENCH_PAILA"
    return 0
  fi
  echo "run_latency.sh: building paila ${paila_version}" >&2
  git init -q "$scratch/paila-source"
  git -C "$scratch/paila-source" fetch -q --depth 1 https://github.com/c4milo/paila.git "$paila_commit"
  git -C "$scratch/paila-source" checkout -q FETCH_HEAD
  (cd "$scratch/paila-source" && zig build -Drelease --prefix "$scratch/paila" >&2)
  echo "$scratch/paila/bin/paila"
}

# Where the paila program came from, for the line above the report.
paila_source() {
  if [ -n "${BENCH_PAILA:-}" ]; then
    echo "BENCH_PAILA"
  else
    echo "${paila_version} ${paila_commit}"
  fi
}

# The SHA-256 of the test identity's key, which paila pins: the URLs name an address, and paila
# checks a chain against a DNS name alone (paila's decision 9).
paila_pin() {
  openssl x509 -in "$scratch/identity.chain.pem" -pubkey -noout |
    openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1
}

# The seconds between two samples of a ladder: a step's middle of 3 s holds about 30.
readonly sample_seconds=0.1

# paila's arguments for <protocol>, into the array `paila_arguments`: its connections, its streams,
# and over TLS the pin of the test identity's key.
paila_shape() {  # paila_shape <protocol>
  paila_arguments=(-c "$h11_connections")
  case "$1" in
    h2 | h2-tls) paila_arguments=(--http-version 2 -c "$paila_connections" -s "$paila_streams") ;;
    h3) paila_arguments=(--http-version 3 -c "$paila_connections" -s "$paila_streams") ;;
  esac
  if [ "$1" = h2-tls ] || [ "$1" = h3 ]; then paila_arguments+=(--pin-only --pin "$(paila_pin)"); fi
}

# What paila's exit <status> means for a load of <what>: a load in which no request got a response
# is named in the job's log, and the run goes on. Any other status other than 0 stops the run, as a
# plan that did not start measures nothing.
paila_status() {  # paila_status <status> <what> <stderr>
  if [ "$1" -eq "$paila_no_response" ]; then
    echo "run_latency.sh: no request got a response in $2" >&2
  elif [ "$1" -ne 0 ]; then
    echo "run_latency.sh: paila ended with status $1 in $2" >&2
    cat "$3" >&2
    return "$1"
  fi
}

# paila's load at <rate> for <protocol>, into <out.json>, as JSON, through timed_load. --waits runs
# it, whose records start inside one load.
load() {  # load <protocol> <rate> <out.json>
  local status=0
  paila_shape "$1"
  timed_load "$3" "$paila" --urls "$scratch/urls.txt" -d "${seconds}s" -r "$2" --cpus "$load_cores" \
    "${paila_arguments[@]}" --format json 2>"${3%.json}.stderr" || status=$?
  paila_status "$status" "the load of $2 req/s over $1" "${3%.json}.stderr"
}

# Each `sample_seconds` until it is stopped: the instant on the system's clock, each thread of
# <server pid> with the nanoseconds it has run, and the UDP datagrams of every socket, into <out>.
sample_load() {  # sample_load <server pid> <out>
  while true; do
    {
      echo "at $(date +%s%N)"
      thread_nanoseconds "$1" | sed "s/^/server /"
      echo "udp $(udp_counts)"
    } >>"$2"
    sleep "$sample_seconds"
  done
}

# paila's ladder of `rates` for <protocol>, into <folder>/ladder.json, with the samples of the
# server beside it in <folder>/ladder.samples. The sampler runs on `capture_core`, a core apart
# from the server's and paila's.
ladder_load() {  # ladder_load <protocol> <folder>
  local status=0 sampler
  paila_shape "$1"
  sample_load "$server_pid" "$2/ladder.samples" &
  sampler=$!
  taskset -cp "$capture_core" "$sampler" >/dev/null
  taskset -c "$load_cores" "$paila" --urls "$scratch/urls.txt" -d "${seconds}s" -r "$(IFS=,; echo "${rates[*]}")" \
    --cpus "$load_cores" "${paila_arguments[@]}" --format json >"$2/ladder.json" 2>"$2/ladder.stderr" || status=$?
  kill "$sampler"
  wait "$sampler" 2>/dev/null || true
  paila_status "$status" "the ladder over $1" "$2/ladder.stderr"
}
