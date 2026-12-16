#!/usr/bin/env bash
#
# The latency inputs of design §8 step 13f, which `bench/run.sh --latency` runs: the throughput
# and the latency of servers that route, at fixed request rates. colibri's test-only server routes
# the GitHub API's 203 routes of bench/router/competitors/github_routes.txt with `--routes github`,
# and Go's chi, axum, http.zig and Fastify route the same routes, from bench/competitors/. Every
# route answers 200 and "ok\n". paila, pinned by release and commit, sends GET requests over the
# 131 GET routes at each rate of `rates`. It plans each request at an instant and times it from
# that instant, so the latency holds the queue time that coordinated omission hides
# (bench/run_latency_paila.sh, design §8 step 13f.10). It sends h11, and h2 in cleartext with prior
# knowledge to every server but http.zig, which has no h2. Over TLS 1.3 it sends h2-tls, h2 with
# ALPN, to every server but http.zig, which has no TLS, so the h3 numbers have a TLS baseline over
# TCP. It also sends h3 to colibri's UDP server with `routes=github`, to chi on quic-go's
# http3.Server and to axum on quinn and the h3 crate, the three that speak it.
#
#   bench/run_latency.sh [--rounds <n>] [--network | --waits [--h3] | --bulk] [report.md]
#
# With --bulk it runs bench/run_bulk.sh instead: downloads at a bottleneck (design §8 step 13k).
#
# With --network it measures what h3 changes on a path with delay and loss (design §8 step 13i),
# in place of the inputs above. tc netem adds each profile of `profiles` to the loopback device,
# whose MTU becomes 1500 and whose TCP offloads turn off, so netem drops one packet at a time. Each
# h3 server sends each datagram in a send of its own, because netem drops a send of segments
# whole. colibri, chi and axum serve h2-tls and h3 with 512 requests in flight, and the script
# puts the device back as it was when it exits. It needs sudo -n, tc, ethtool and sch_netem.
#
# With --waits it records where a server spends the time between its requests (design §8 step
# 13j, https://github.com/c4milo/colibri/issues/113), in place of the inputs above. colibri and
# axum serve h2 and h2-tls at `waits_rates` for 11 s. 1 s into each load tcpdump captures the head
# of each packet of both directions for 0.7 s, so the report gives the server's segments for each
# response, its bytes in each segment, and how long the server and the client each took to answer
# the other. Then `perf sched record` records the server's core for
# 3 s, and `perf sched timehist` gives each time the server ran: how long it ran, how long it
# waited for the core once woken, and how long it slept before. Then `perf stat` counts the
# server's instructions, cycles and system calls for 2 s, which the report divides by the requests
# of those seconds. It needs sudo -n, perf and tcpdump.
#
# With --waits --h3 it records colibri's and axum's servers over h3 in place of h2 and h2-tls, at
# `waits_h3_rates`, the rates around colibri's limit over h3 on the judge
# (https://github.com/c4milo/colibri/issues/179). tcpdump captures the UDP datagrams of both
# directions. QUIC encrypts each datagram, so the report gives no turns over h3.
#
# It runs on Linux, with the server and paila pinned to cores of their own by taskset, as the judge
# runs bench/run.sh (decision 33 as amended). Round 0 is a warm-up that the report discards. A time
# is compared only inside one job (design §11.4). It needs Zig, Go, cargo, Node and npm, curl,
# openssl and python3, and BENCH_ZIG_HTTPZ naming the Zig 0.17.1 that builds http.zig. --network
# and --waits need no Node and no BENCH_ZIG_HTTPZ. BENCH_PAILA names a paila built already.
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rounds=5
network=false
waits=false
waits_h3=false
bulk=false
report="${repository_root}/bench-report.md"
while [ $# -gt 0 ]; do
  case "$1" in
    --rounds) rounds="$2"; shift 2 ;;
    --network) network=true; shift ;;
    --waits) waits=true; shift ;;
    --h3) waits_h3=true; shift ;;
    --bulk) bulk=true; shift ;;
    *) report="$1"; shift ;;
  esac
done
if [ "$bulk" = true ]; then exec "$repository_root/bench/run_bulk.sh" --rounds "$rounds" "$report"; fi

# The first port a server listens on. Each start takes the next one: a server that stopped a moment
# before leaves its connections on its port, and a server that binds without SO_REUSEADDR is
# refused it, as axum was on the judge.
readonly first_port=18490
port="$first_port"
# Decision 33 as amended: the server and the load generator each run on cores of their own. paila
# keeps 512 requests in flight over h2, h2-tls and h3, 32 connections of 16 streams, under the 100
# streams each server allows. Over h11 it keeps 128 connections, which each server's core fills
# before, and more connections cost a server more a request. So the load's window sets no rate before
# a server's core or paila does (design §8 step 13f.8). On its one core colibri's server runs one
# worker, which holds `connections_per_worker_max` connections, and the build names 160: the 128 of
# the h11 load, and 32 for those the load before left open. paila runs a worker on each of its 2
# cores.
readonly server_core=1
readonly load_cores=2,3
readonly h11_connections=128
readonly server_connections=160
# The rates paila sends at, in requests per second, the seconds of each measurement, and the p99 in
# milliseconds that a server holds at the rates the report counts as sustained. The first judge
# run found colibri and axum sustained at 80,000, so the rates go past it. 60,000 sits between
# 40,000 and 80,000, where colibri's h2 p99 was 8 to 11 ms from run to run, so a rate near the
# bound costs one step and not half the rate (design §8 step 13f.7).
rates=(2000 5000 10000 20000 40000 60000 80000 160000 320000)
seconds=5
readonly p99_bound_ms=10
# The requests the script sends, 0.1 s apart, before it gives up on a server that has not started.
readonly ready_tries=100
# The middle of each load, in which the script counts how long the server's threads ran: from this
# many seconds after the load starts to as many before it ends, so that neither the load's start
# nor its end falls inside it (design §8 step 13s).
readonly busy_delay_seconds=1
# shellcheck source-path=SCRIPTDIR source=run_latency_busy.sh
source "$repository_root/bench/run_latency_busy.sh"
# shellcheck source-path=SCRIPTDIR source=run_backend.sh
source "$repository_root/bench/run_backend.sh"
# shellcheck source-path=SCRIPTDIR source=run_version.sh
source "$repository_root/bench/run_version.sh"
# shellcheck source-path=SCRIPTDIR source=run_latency_machine.sh
source "$repository_root/bench/run_latency_machine.sh"
# shellcheck source-path=SCRIPTDIR source=run_latency_paila.sh
source "$repository_root/bench/run_latency_paila.sh"
readonly routes="${repository_root}/bench/router/competitors/github_routes.txt"
servers=(colibri chi axum httpz fastify)
protocols=(h11 h2 h2-tls h3)

# The network profiles of --network, as netem arguments, each applied to every packet on the
# loopback device. A packet passes the device once in each direction, so the round trip is twice
# the delay. `rate 10gbit` keeps the packets in order under jitter, as a real link does: without
# it, netem reordered about half of them. `limit` holds every packet in flight.
readonly profiles=(clean far lossy mobile)
profile_arguments() {  # profile_arguments <profile>
  case "$1" in
    clean) echo "" ;;
    far) echo "delay 25ms" ;;
    lossy) echo "delay 25ms loss 1%" ;;
    mobile) echo "delay 50ms 5ms loss 2%" ;;
  esac
}
readonly netem_limit=100000
readonly netem_rate=10gbit
readonly network_mtu=1500
readonly network_rates=(1000 2000 4000)
# At 1,000 req/s, 10 s gives p99.9 ten requests to stand on.
readonly network_seconds=10
if [ "$network" = true ]; then
  # colibri-bbr is colibri with its UDP server's connections under BBRv3 (design §8 step 29c). Its
  # h2-tls is colibri's, the kernel's TCP, so its ratio reads against the same baseline.
  servers=(colibri colibri-bbr chi axum)
  protocols=(h2-tls h3)
  rates=("${network_rates[@]}")
  seconds="$network_seconds"
fi

# --waits: the rate where colibri's p99 over h2-tls lost to axum's, the one past it where
# colibri's rounds spread (https://github.com/c4milo/colibri/issues/113), and one past paila's
# ceiling over h2 and h2-tls on the judge, 120,000 to 140,000 req/s, where paila sends late
# (paila's design §13 step 10). The record starts once
# the load has run a second. The counts follow the record, so the record's tracepoints add nothing
# to them, and they end three seconds before the load does.
readonly waits_rates=(40000 80000 160000)
readonly waits_delay_seconds=1
readonly waits_record_seconds=3
readonly waits_count_seconds=2
readonly waits_seconds=11
# The capture before the record: 0.7 s, of each packet's Ethernet, IP and TCP or UDP headers, on
# a core apart from the server's and paila's. The load runs 11 s, so the record and the counts end
# before the load does whatever perf takes to start and to write.
readonly capture_seconds=0.7
readonly capture_snap_len=96
readonly capture_core=0
readonly pcap_header_len=24
if [ "$waits" = true ]; then
  if [ "$network" = true ]; then
    echo "run_latency.sh: --network and --waits are two runs" >&2
    exit 1
  fi
  servers=(colibri axum)
  protocols=(h2 h2-tls)
  rates=("${waits_rates[@]}")
  seconds="$waits_seconds"
fi
# --waits --h3: the rate below colibri's limit over h3 on the judge, the limit, and the rate past
# it. At 60,000 req/s each round of colibri held with a p99 under 2 ms or fell behind by 184 ms or
# more, and the latency run's reports do not show why (https://github.com/c4milo/colibri/issues/179).
readonly waits_h3_rates=(40000 60000 80000)
# --h3 changes the protocol of --waits alone. The latency run and --network measure h3 already,
# and ignore it, as they did before bench/run.sh passed it on.
if [ "$waits" = true ] && [ "$waits_h3" = true ]; then
  protocols=(h3)
  rates=("${waits_h3_rates[@]}")
fi
# Whether the run builds and names http.zig and Fastify, which --network and --waits leave out.
every_server=true
if [ "$network" = true ] || [ "$waits" = true ]; then every_server=false; fi

scratch="$(mktemp -d)"
server_pid=""
lo_mtu=""
lo_offloads=()
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
  if [ -n "$lo_mtu" ]; then restore_lo; fi
  rm -rf "$scratch"
}
trap cleanup EXIT

build_servers() {
  echo "run_latency.sh: building the servers" >&2
  (cd "$repository_root" && zig build install -Drelease -Dserver-connections="$server_connections" --prefix "$scratch/colibri" >/dev/null)
  (cd "$repository_root/bench/competitors/chi" && go build -o "$scratch/chi" .)
  (cd "$repository_root/bench/competitors/axum" &&
    cargo build --release --locked --quiet --target-dir "$scratch/axum-target")
  # The identity h3's servers present, and the empty files directory colibri's UDP server takes.
  (cd "$repository_root" && go run tools/h2_interop/tls_identity.go "$scratch/identity")
  mkdir -p "$scratch/www"
  # --network and --waits measure fewer servers.
  if [ "$every_server" = false ]; then return 0; fi
  # From a copy, so the packages that Zig fetches beside build.zig.zon stay out of bench/.
  cp -R "$repository_root/bench/competitors/httpz" "$scratch/httpz-source"
  (cd "$scratch/httpz-source" &&
    "${BENCH_ZIG_HTTPZ:?BENCH_ZIG_HTTPZ names the Zig 0.17.1 that builds http.zig}" build \
      --prefix "$scratch/httpz" --cache-dir "$scratch/httpz-cache" >/dev/null)
  cp -R "$repository_root/bench/competitors/fastify" "$scratch/fastify"
  (cd "$scratch/fastify" && npm ci --silent --no-audit --no-fund >/dev/null)
}

# Whether <server> speaks <protocol>: http.zig has no h2 and no TLS, and h3 is colibri's, chi's
# and axum's.
serves() {  # serves <server> <protocol>
  case "$2" in
    h11) return 0 ;;
    h2 | h2-tls) [ "$1" != httpz ] ;;
    h3) [ "$1" = colibri ] || [ "$1" = colibri-bbr ] || [ "$1" = chi ] || [ "$1" = axum ] ;;
  esac
}

# The command that starts <server> for <protocol>, into the array `command`. GOMAXPROCS=1 and a
# one-thread runtime keep chi and axum on one thread, as taskset keeps every server on one core.
server_command() {  # server_command <server> <protocol>
  local tls=()
  case "$2" in
    h2-tls) tls=(--tls "$scratch/identity") ;;
    h3) tls=(--h3 --tls "$scratch/identity") ;;
  esac
  case "$1" in
    colibri | colibri-bbr)
      if [ "$2" = h3 ]; then
        command=("$scratch/colibri/bin/quic-udp" server 127.0.0.1 "$port" "$scratch/identity" "$scratch/www" h3 routes=github)
        if [ "$network" = true ]; then command+=(no-gso); fi
        if [ "$1" = colibri-bbr ]; then command+=(bbr); fi
      else
        command=("$scratch/colibri/bin/http-server" --port "$port" --routes github "${tls[@]}")
      fi
      ;;
    chi) command=(env GOMAXPROCS=1 QUIC_GO_DISABLE_GSO="$network" "$scratch/chi" --port "$port" --routes "$routes" "${tls[@]}") ;;
    axum)
      command=("$scratch/axum-target/release/colibri-bench-axum" --port "$port" --routes "$routes" "${tls[@]}")
      if [ "$network" = true ] && [ "$2" = h3 ]; then command+=(--no-gso); fi
      ;;
    httpz) command=("$scratch/httpz/bin/colibri-bench-httpz" --port "$port" --routes "$routes") ;;
    fastify)
      command=(node "$scratch/fastify/main.js" --port "$port" --routes "$routes")
      # A Fastify server speaks h11, or h2 alone.
      case "$2" in
        h2) command+=(--h2) ;;
        h2-tls) command+=(--h2 "${tls[@]}") ;;
      esac
      ;;
  esac
}

start_server() {  # start_server <server> <protocol>
  port=$((port + 1))
  local scheme=http
  if [ "$2" = h2-tls ] || [ "$2" = h3 ]; then scheme=https; fi
  sed -E "s#^#${scheme}://127.0.0.1:${port}#" "$scratch/paths.txt" >"$scratch/urls.txt"
  server_command "$1" "$2"
  taskset -c "$server_core" "${command[@]}" >"$scratch/server.log" 2>&1 &
  server_pid=$!
  # curl may speak no h3, so an h3 server is ready once it says it listens: each of the three
  # prints that line once its socket is bound.
  if [ "$2" = h3 ]; then
    for _ in $(seq "$ready_tries"); do
      if grep -q "listening on port" "$scratch/server.log"; then return 0; fi
      sleep 0.1
    done
    echo "run_latency.sh: $1 did not start for $2" >&2
    cat "$scratch/server.log" >&2
    exit 1
  fi
  local probe=(curl -s -o /dev/null --max-time 1)
  case "$2" in
    h2) probe+=(--http2-prior-knowledge) ;;
    # The servers present a test identity, which the probe does not verify.
    h2-tls) probe+=(--http2 --insecure) ;;
  esac
  for _ in $(seq "$ready_tries"); do
    if "${probe[@]}" "${scheme}://127.0.0.1:${port}/events"; then return 0; fi
    sleep 0.1
  done
  echo "run_latency.sh: $1 did not start for $2" >&2
  cat "$scratch/server.log" >&2
  exit 1
}

stop_server() {
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
}

# Runs the load tool's <command> on the load's cores, its output into <out.json>. <out>.busy holds
# the length of the middle of the load in nanoseconds, each thread of the server before and after
# it, and the UDP datagrams of every socket the kernel took in, sent and dropped during the whole
# load. bench/report_latency.py reads it. It returns the tool's exit status.
timed_load() {  # timed_load <out.json> <command>...
  local out="$1" busy="${1%.json}.busy" udp tool_pid wall status=0
  shift
  read -r -a udp <<<"$(udp_counts)"
  taskset -c "$load_cores" "$@" >"$out" &
  tool_pid=$!
  sleep "$busy_delay_seconds"
  wall="$(date +%s%N)"
  busy_counts before "$server_pid" >"$busy"
  sleep "$((seconds - 2 * busy_delay_seconds))"
  {
    busy_counts after "$server_pid"
    echo "window $(($(date +%s%N) - wall))"
  } >>"$busy"
  wait "$tool_pid" || status=$?
  local after
  read -r -a after <<<"$(udp_counts)"
  {
    echo "udp_in $((after[0] - udp[0]))"
    echo "udp_out $((after[1] - udp[1]))"
    echo "udp_drops $((after[2] - udp[2]))"
  } >>"$busy"
  return "$status"
}

# paila's load at <rate> for <protocol>, into <out>.json, with the server's runs on its core recorded
# into <out>.waits: the lines of `perf sched timehist` for the server's process. <out>.counts
# holds what `perf stat` counted of the server after the record, with the time it counted for.
# <out>.pcap holds the heads of the packets of both directions, and <out>.port the server's port.
load_with_waits() {  # load_with_waits <protocol> <rate> <out>
  load "$1" "$2" "$3.json" &
  local load_pid=$!
  sleep "$waits_delay_seconds"
  # TCP carries h2 and h2-tls, and UDP carries h3.
  local transport=tcp
  if [ "$1" = h3 ]; then transport=udp; fi
  # tcpdump drops root for its own user before it opens a file, and that user cannot write into
  # this script's scratch directory, so tcpdump writes to its output and this shell writes the file.
  sudo -n taskset -c "$capture_core" timeout "$capture_seconds" tcpdump -U -i lo -s "$capture_snap_len" \
    -w - "$transport port $port" >"$3.pcap" 2>"$3.tcpdump" || true
  echo "$port" >"$3.port"
  # A packet the kernel dropped leaves a turn with no end, so the job's log names such a capture.
  if ! grep -q "^0 packets dropped by kernel" "$3.tcpdump"; then
    echo "run_latency.sh: the capture of $3 may have dropped packets" >&2
    cat "$3.tcpdump" >&2
  fi
  # A capture with no packet holds its file header alone: the job's log says so, with tcpdump's
  # own words.
  if [ "$(wc -c <"$3.pcap")" -le "$pcap_header_len" ]; then
    echo "run_latency.sh: the capture of $3 holds no packet" >&2
    cat "$3.tcpdump" >&2
  fi
  sudo -n perf sched record -C "$server_core" -o "$3.data" -- sleep "$waits_record_seconds" >/dev/null 2>&1
  # The events of bench/run.sh's judge, and `duration_time`, the nanoseconds perf counted for.
  sudo -n perf stat -x, -o "$3.counts" \
    -e instructions:u,instructions:k,cycles:u,cycles:k,task-clock,raw_syscalls:sys_enter,duration_time \
    -p "$server_pid" -- sleep "$waits_count_seconds" >/dev/null 2>&1 || true
  wait "$load_pid"
  sudo -n perf sched timehist -i "$3.data" --pid "$server_pid" >"$3.waits" 2>/dev/null
  sudo -n rm -f "$3.data"
}

# Makes the loopback device a path netem drops single packets on: an MTU of 1500, and no TCP
# segmentation or receive coalescing, so that each packet is one unit netem keeps or drops.
prepare_lo() {
  for tool in tc ethtool; do
    if ! command -v "$tool" >/dev/null; then
      echo "run_latency.sh: --network needs $tool" >&2
      exit 1
    fi
  done
  sudo -n modprobe sch_netem 2>/dev/null || true
  lo_mtu="$(cat /sys/class/net/lo/mtu)"
  # The state of each offload before, as the words `ethtool -K` takes back.
  local feature
  for feature in tcp-segmentation-offload generic-segmentation-offload generic-receive-offload; do
    lo_offloads+=("$(ethtool -k lo | sed -n "s/^${feature}: \(on\|off\).*/\1/p")")
  done
  sudo -n ip link set dev lo mtu "$network_mtu"
  sudo -n ethtool -K lo tso off gso off gro off >/dev/null
}

restore_lo() {
  sudo -n tc qdisc del dev lo root 2>/dev/null || true
  sudo -n ethtool -K lo tso "${lo_offloads[0]}" gso "${lo_offloads[1]}" gro "${lo_offloads[2]}" >/dev/null 2>&1 || true
  sudo -n ip link set dev lo mtu "$lo_mtu" || true
  lo_mtu=""
}

# Puts <profile>'s netem on the loopback device, in place of the one before it.
apply_profile() {  # apply_profile <profile>
  sudo -n tc qdisc del dev lo root 2>/dev/null || true
  local arguments
  arguments="$(profile_arguments "$1")"
  if [ -z "$arguments" ]; then return 0; fi
  # shellcheck disable=SC2086 # The profile's arguments are words for tc.
  if ! sudo -n tc qdisc add dev lo root netem limit "$netem_limit" $arguments rate "$netem_rate"; then
    echo "run_latency.sh: netem did not start; --network needs sch_netem" >&2
    exit 1
  fi
}

paila="$(paila_program)"
# set -e does not stop the script inside a command substitution, so a failed build shows here.
if [ ! -x "$paila" ]; then
  echo "run_latency.sh: no paila at $paila" >&2
  exit 1
fi
build_servers
# The GET routes, with each parameter given a value, as the paths paila sends to each server's port.
awk '$1 == "GET" { print $2 }' "$routes" | sed -E "s#:[a-z_]+#v1#g" >"$scratch/paths.txt"
machine >"$scratch/machine.txt"
if [ "$network" = true ]; then prepare_lo; fi
if [ "$waits" = true ] && ! sudo -n perf --version >/dev/null 2>&1; then
  echo "run_latency.sh: --waits needs perf through sudo -n" >&2
  exit 1
fi
if [ "$waits" = true ] && ! command -v tcpdump >/dev/null; then
  echo "run_latency.sh: --waits needs tcpdump" >&2
  exit 1
fi

# In each round the servers take turns, each through every rate of a protocol. Their list starts
# one place later each round, so in n rounds that follow one another, each of n servers goes
# first once.
# One round of every protocol, its servers in turns, into runs/<round>/<label>/: the protocol, or
# under --network the protocol and the profile, as h3@lossy.
measure_round() {  # measure_round <round> <label suffix>
  local round="$1" suffix="$2"
  for protocol in "${protocols[@]}"; do
    serving=()
    for server in "${servers[@]}"; do
      if serves "$server" "$protocol"; then serving+=("$server"); fi
    done
    for ((place = 0; place < ${#serving[@]}; place++)); do
      server="${serving[(round + place) % ${#serving[@]}]}"
      echo "run_latency.sh: round $round, $protocol$suffix, $server" >&2
      start_server "$server" "$protocol" && note_backend "$server" "$scratch/server.log"
      local folder="$scratch/runs/$round/$protocol$suffix/$server"
      mkdir -p "$folder"
      if [ "$waits" = true ]; then
        for rate in "${rates[@]}"; do load_with_waits "$protocol" "$rate" "$folder/$rate"; done
      else
        ladder_load "$protocol" "$folder"
      fi
      stop_server
    done
  done
}

for round in $(seq 0 "$rounds"); do
  if [ "$network" = false ]; then
    measure_round "$round" ""
    continue
  fi
  for profile in "${profiles[@]}"; do
    apply_profile "$profile"
    measure_round "$round" "@$profile"
  done
done

report_arguments=(--p99-bound-ms "$p99_bound_ms")
if [ "$network" = true ]; then report_arguments=(--network); fi
if [ "$waits" = true ]; then report_arguments=(--waits); fi
python3 "$repository_root/bench/report_latency.py" "$scratch" "$report" "${report_arguments[@]}"
