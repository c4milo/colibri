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
# to `<rate>.stderr` beside its JSON.

# The version of github.com/c4milo/paila that the script builds, and the commit on its main that
# names the version.
readonly paila_version=v0.1.0
readonly paila_commit=97189c2c1e60e87f370196ec5b837239a6457427
# paila holds 16 requests on a connection, the count of colibri v0.25.0's client (paila's decision
# 2). So its 512 requests in flight over h2, h2-tls and h3 are 32 connections of 16 streams. Over
# h11 it keeps `h11_connections`, each with one request at a time.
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

# paila's load at <rate> for <protocol>, into <out.json>, as JSON, through timed_load. A load in
# which no request got a response is named in the job's log, and the run goes on. Any other status
# other than 0 stops the run, as a plan that did not start measures nothing.
load() {  # load <protocol> <rate> <out.json>
  local shape=(-c "$h11_connections") trust=() status=0
  case "$1" in
    h2 | h2-tls) shape=(--http-version 2 -c "$paila_connections" -s "$paila_streams") ;;
    h3) shape=(--http-version 3 -c "$paila_connections" -s "$paila_streams") ;;
  esac
  if [ "$1" = h2-tls ] || [ "$1" = h3 ]; then trust=(--pin-only --pin "$(paila_pin)"); fi
  timed_load "$3" "$paila" --urls "$scratch/urls.txt" -d "${seconds}s" -r "$2" --cpus "$load_cores" \
    "${shape[@]}" "${trust[@]}" --format json 2>"${3%.json}.stderr" || status=$?
  if [ "$status" -eq "$paila_no_response" ]; then
    echo "run_latency.sh: no request got a response at $2 req/s over $1" >&2
  elif [ "$status" -ne 0 ]; then
    echo "run_latency.sh: paila ended with status $status at $2 req/s over $1" >&2
    cat "${3%.json}.stderr" >&2
    return "$status"
  fi
}
