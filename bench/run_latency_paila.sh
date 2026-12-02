# shellcheck shell=bash
#
# paila beside oha in bench/run_latency.sh, for step 10 of paila's design §13 and its checks 3 to
# 5 (github.com/c4milo/paila, docs/design.md §14). At each rate oha loads a server, and then paila
# loads it at the same rate, over the same URLs, for the same seconds, on the same cores. paila's
# JSON goes to runs/<round>/<protocol>/<server>@paila/<rate>.json. It writes oha's members (paila's
# decision 15), so bench/report_latency.py reads each of its loads as a row of its own,
# `<server>@paila`, whose columns that name oha give paila's threads. run_latency.sh sources this
# file. Check the files with `shellcheck -x bench/run_latency.sh`.
#
# BENCH_PAILA names a paila that is built already, and otherwise the script builds paila at
# `paila_commit` with this tree's Zig. BENCH_PAILA_SERVERS names the servers that paila loads:
# colibri, chi and axum when it is unset, as paila's check 3 names them, and none when it is empty.

# The commit of github.com/c4milo/paila that the script builds.
readonly paila_commit=5d366f1300d5f921637d29c96a0e5f5fca6e9b12
# paila holds 16 requests on a connection, the count of colibri v0.25.0's client (paila's decision
# 2). So its 512 requests in flight over h2, h2-tls and h3 are 32 connections of 16 streams, where
# oha's are 8 connections of 64. Over h11 it keeps oha's 128 connections.
readonly paila_connections=32
readonly paila_streams=16
readonly paila_servers="${BENCH_PAILA_SERVERS-colibri chi axum}"

# Whether paila loads any server. The runs of --network and --waits measure the servers alone.
paila_wanted() {
  [ -n "$paila_servers" ] && [ "$every_server" = true ]
}

# The paila program: BENCH_PAILA, or one built at `paila_commit`, or nothing when paila loads no
# server.
paila_program() {
  if ! paila_wanted; then return 0; fi
  if [ -n "${BENCH_PAILA:-}" ]; then
    echo "$BENCH_PAILA"
    return 0
  fi
  echo "run_latency.sh: building paila ${paila_commit}" >&2
  git init -q "$scratch/paila-source"
  git -C "$scratch/paila-source" fetch -q --depth 1 https://github.com/c4milo/paila.git "$paila_commit"
  git -C "$scratch/paila-source" checkout -q FETCH_HEAD
  (cd "$scratch/paila-source" && zig build -Drelease --prefix "$scratch/paila" >&2)
  echo "$scratch/paila/bin/paila"
}

# paila's lines above the report. set -e does not stop the script inside the command substitution
# of paila_program, so a failed build stops it here.
paila_machine() {
  if ! paila_wanted; then return 0; fi
  if [ ! -x "$paila" ]; then
    echo "run_latency.sh: no paila at $paila" >&2
    exit 1
  fi
  local source="commit ${paila_commit}"
  if [ -n "${BENCH_PAILA:-}" ]; then source="BENCH_PAILA"; fi
  echo "paila=$("$paila" --version), ${source}, against ${paila_servers}"
  echo "paila load=h11 ${h11_connections} connections, h2, h2-tls and h3 ${paila_connections} connections of ${paila_streams} streams, a worker on each of cores ${load_cores}"
}

# The SHA-256 of the test identity's key, which paila pins: the URLs name an address, and paila
# checks a chain against a DNS name alone (paila's decision 9).
paila_pin() {
  openssl x509 -in "$scratch/identity.chain.pem" -pubkey -noout |
    openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1
}

# paila's load of <server> at <rate> for <protocol>, into <out.json>, when paila loads that server.
# A load that ends with a status other than 0 is named in the job's log, and the run goes on.
paila_load() {  # paila_load <server> <protocol> <rate> <out.json>
  if ! paila_wanted || [[ " $paila_servers " != *" $1 "* ]]; then return 0; fi
  mkdir -p "$(dirname "$4")"
  local shape=(-c "$h11_connections") trust=()
  case "$2" in
    h2 | h2-tls) shape=(--http-version 2 -c "$paila_connections" -s "$paila_streams") ;;
    h3) shape=(--http-version 3 -c "$paila_connections" -s "$paila_streams") ;;
  esac
  if [ "$2" = h2-tls ] || [ "$2" = h3 ]; then trust=(--pin-only --pin "$(paila_pin)"); fi
  timed_load "$4" "$paila" --urls "$scratch/urls.txt" -d "${seconds}s" -r "$3" --cpus "$load_cores" \
    "${shape[@]}" "${trust[@]}" --format json ||
    echo "run_latency.sh: paila ended with status $? at $3 req/s over $2 against $1" >&2
}
