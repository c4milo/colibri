#!/usr/bin/env bash
#
# The judge of design §8 step 13a (decision 33 as amended on 2026-09-30): colibri's test-only h2
# server under h2load, with the server's instructions, cycles and system calls counted per request
# and per connection by perf stat. With --base, a second tree is built and measured in turns with
# this one, and the report gives each input's ratio of the change to the base; the run fails when
# an input loses past the floor. With --competitors, nginx and h2o answer the same requests from
# memory, set up by bench/competitors/, in turns with colibri's server, and the report gives
# colibri's ratio to each without failing the run (design §8 step 13c). hyper, in Rust, and
# http.zig, in Zig, answer too (design §8 step 13g); BENCH_COMPETITORS names a part of the list.
# Two inputs send a POST to a route of that table, whose route reads the whole body: one with a
# body that arrives with its header, and one with a body that arrives later (design §8 step 50b).
# h2-k8s-routes-many sends the GET routes of a sample of the Kubernetes API's routes to the server
# with `--routes kubernetes`, whose segments are longer than the GitHub API's (design §8 step 13l).
# A tree whose server names no such table, one from before that step, does not run it.
# h2-large-many and h2-tls-large-many answer every GET with a body longer than the server's output,
# from the server with `--body`, so the judge counts what a large response costs (design §8 step
# 13n). A tree whose server does not take the option does not run them.
# h2-coded-many asks for gzip, from the server with `--coded`, which codes each answer, so the
# judge counts what a coded response costs (design §8 step 13t).
# With --h11, four h11 inputs join the four h2 ones. wrk sends them, for h11_seconds each: h2load
# counts no answer whose reason phrase is empty, as http.zig's is (RFC 9112 §4 allows it). With
# --h3, the test-only UDP server answers the same load over h3, from h2load built with HTTP/3
# (design §8 step 13d), and answers h3-bbr-many and h3-bbr-one under BBRv3 (design §8 step 29d).
# With --competitors and --h3, quic-go's server and axum on quinn answer the h3 inputs too (design
# §8 step 13r).
# With --latency, bench/run_latency.sh runs instead: the throughput and the latency of servers
# that route, at fixed request rates, under paila (design §8 step 13f), or with --network, --waits
# or --bulk after --latency, the inputs of steps 13i, 13j and 13k. With --h3 too, --waits records
# colibri's and axum's servers over h3 alone (https://github.com/c4milo/colibri/issues/179). The
# other runs of --latency ignore --h3. With --profile, perf record
# samples the server's call stacks under each input, and with --websocket and --competitors each
# alternative's too (bench/run_profile.sh). With --throughput, each
# server answers h2load or wrk at full speed for a fixed time instead (bench/run_throughput.sh).
# With --websocket, the WebSocket inputs run in place of the others: each server echoes the
# messages of bench/websocket/load, and with --competitors the alternatives of
# bench/run_websocket.sh answer too (design §8 step 128). --websocket with --throughput loads
# them at full speed for a fixed time, and --websocket before --latency at fixed rates, with each
# echo timed (bench/run_websocket_rates.sh, design §8 step 131).
#
#   bench/run.sh [--filter] [--base <tree>] [--competitors] [--h11] [--h3] [--latency] [--profile] [--throughput] [--websocket] [--rounds <n>] [report.md]
#
# The judge runs on Linux with perf and taskset, as .github/workflows/bench.yml runs it on the
# ubuntu-24.04-arm runner. --filter runs without either and reads the server's CPU time from each
# thread's /proc schedstat: its numbers order candidates on a laptop and are never published
# (docs/performance.md).
# It needs Zig, h2load, curl, python3, and Go for the TLS identity unless BENCH_IDENTITY names one,
# and wrk with --h11. With --competitors it needs nginx and h2o on the PATH, cargo to build
# hyper, and with --h3 axum, and BENCH_ZIG_HTTPZ naming the Zig 0.17.1 that builds http.zig.
# BENCH_HYPER, BENCH_AXUM and BENCH_HTTPZ name servers built already. Ubuntu's and Debian's h2load have no HTTP/3, so --h3
# runs the image tools/h3load/Dockerfile builds, on the load generator's cores, and needs Docker;
# BENCH_H3LOAD=native says the h2load on the PATH has HTTP/3 itself.
# BENCH_SERVER and BENCH_BASE_SERVER name servers built already, for a machine with no Zig, and
# BENCH_QUIC_SERVER and BENCH_BASE_QUIC_SERVER the UDP servers.
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode=judge
base=""
competitors=""
h11=""
h3=""
profile=""
throughput=""
websocket=""
latency=""
rounds=5
report="${repository_root}/bench-report.md"
while [ $# -gt 0 ]; do
  case "$1" in
    --filter) mode=filter; shift ;;
    --base) base="$(cd "$2" && pwd)"; shift 2 ;;
    --competitors) competitors=yes; shift ;;
    --h11) h11=yes; shift ;;
    --h3) h3=yes; shift ;;
    --profile) profile=yes; shift ;;
    --throughput) throughput=yes; shift ;;
    --websocket) websocket=yes; shift ;;
    # --h3 before --latency makes --waits record h3 (https://github.com/c4milo/colibri/issues/179).
    --latency) shift; latency=yes; [ -n "$websocket" ] || exec "$repository_root/bench/run_latency.sh" --rounds "$rounds" ${h3:+--h3} "$@" ;;
    --rounds) rounds="$2"; shift 2 ;;
    *) report="$1"; shift ;;
  esac
done

readonly port=18480
# Decision 33 as amended: the server and the load generator each run on cores of their own.
readonly server_core=1
readonly load_cores=2,3
# Many requests on a connection: the requests, the connections at once and the streams on each.
readonly many_requests=20000
readonly many_clients=16
readonly many_streams=10
# The bodies of the two POST inputs (design §8 step 50b), in bytes. The small one arrives in the
# receive of its header. The late one is the test server's `routes_body_bytes`: with many streams
# at once it passes h2's first window of 65,535 bytes (RFC 9113 §6.9.2), so it arrives later.
readonly post_small_len=128
readonly post_late_len=8192
# The POST route the two inputs name: a route of the GitHub API's with no parameter.
readonly post_path=/user/repos
# The body of each answer of the two large inputs, past the server's output several times, and
# their requests: a tenth of the other inputs', so a round sends 512 MiB (design §8 step 13n).
readonly large_body_len=262144
readonly large_requests=2000
# One request on each connection: h2load runs this many times, with this many connections each,
# within the 32 connections one worker holds at once.
readonly one_runs=40
readonly one_clients=16
# The requests before each measurement that are never counted: the server's first connections
# touch memory the operating system has not mapped yet.
readonly warm_requests=2000
# The requests the script sends, 0.1 s apart, before it gives up on a server that has not started,
# and the seconds each may take: a TCP connection nothing listens for is refused at once, and
# h2load waits out a QUIC handshake nothing answers.
readonly ready_tries=100
readonly ready_seconds=1
inputs=(h2-many h2-tls-many h2-one h2-tls-one h2-routes-many h2-k8s-routes-many h2-routes-post-many h2-routes-post-late-many h2-large-many h2-tls-large-many h2-coded-many)
if [ -n "$h11" ]; then inputs+=(h11-many h11-tls-many h11-one h11-tls-one); fi
if [ -n "$h3" ]; then inputs+=(h3-many h3-one h3-bbr-many h3-bbr-one); fi
# --throughput loads the inputs of many requests on each connection alone (design §8 step 13q).
if [ -n "$throughput" ]; then
  inputs=(h2-many h2-tls-many)
  if [ -n "$h11" ]; then inputs+=(h11-many h11-tls-many); fi
  if [ -n "$h3" ]; then inputs+=(h3-many); fi
fi
# --websocket runs the WebSocket inputs alone (design §8 step 128).
if [ -n "$websocket" ]; then inputs=(websocket-small-many websocket-large-many websocket-deflate-many); fi
readonly inputs
# The competitors --competitors measures, each in turns with colibri's server: the h2 and h11
# servers, and with --h3 the h3 servers too.
default_competitors="nginx h2o hyper httpz nethttp fasthttp fastify"
if [ -n "$h3" ]; then default_competitors+=" quic-go axum"; fi
if [ -n "$websocket" ]; then default_competitors="uwebsockets gorilla tungstenite ws"; fi
read -r -a competitor_names <<<"${BENCH_COMPETITORS:-$default_competitors}"
readonly competitor_names
# The seconds wrk sends each h11 input for, and before it the seconds of its warm-up, with one
# thread on each core of load_cores.
readonly h11_seconds=2
readonly h11_warm_seconds=1
readonly wrk_threads=2
# The one TLS 1.3 suite h2load offers, so that every server runs the same cipher: colibri's server
# chooses by its own order, which puts this suite first, and nginx and h2o follow the client's.
readonly tls_suite=TLS_AES_256_GCM_SHA384
# The field each request of h2-coded-many carries: gzip, one of the two codings the server writes
# (decision 101).
readonly coded_accept="accept-encoding: gzip"
# The h3 pieces: the load of the h3 inputs, colibri's UDP servers and quic-go's container.
# shellcheck source-path=SCRIPTDIR source=run_h3.sh
source "$repository_root/bench/run_h3.sh"
# shellcheck source-path=SCRIPTDIR source=run_profile.sh
source "$repository_root/bench/run_profile.sh"
# shellcheck source-path=SCRIPTDIR source=run_servers.sh
source "$repository_root/bench/run_servers.sh"
# shellcheck source-path=SCRIPTDIR source=run_version.sh
source "$repository_root/bench/run_version.sh"
# shellcheck source-path=SCRIPTDIR source=run_events.sh
source "$repository_root/bench/run_events.sh"
check_profile
check_events

scratch="$(mktemp -d)"
server_pid=""
cleanup() {
  if [ -n "$server_container" ]; then
    docker rm -f "$server_container" >/dev/null 2>&1 || true
  elif [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT

build() {  # build <tree> <prefix>
  echo "run.sh: building $1" >&2
  (cd "$1" && zig build install -Drelease --prefix "$2" >/dev/null)
}

url() {  # url <variant> <input>
  local at
  at="$(port_of "$1")"
  case "$2" in
    h3-*) echo "https://127.0.0.1:${at}/${h3_file}" ;;
    *-tls-*) echo "https://127.0.0.1:${at}/" ;;
    *-routes-post-*) echo "http://127.0.0.1:${at}${post_path}" ;;
    # A route of the Kubernetes API's or of the GitHub API's, since `/` names none of them.
    *-k8s-routes-*) echo "http://127.0.0.1:${at}$(head -1 "$scratch/paths_kubernetes.txt")" ;;
    *-routes-*) echo "http://127.0.0.1:${at}$(head -1 "$scratch/paths.txt")" ;;
    *) echo "http://127.0.0.1:${at}/" ;;
  esac
}

# What h2load offers for <input>, into the array `offer`: over TLS the one suite of tls_suite. For
# an h3 input, `succeeded` adds that suite itself, as load.sh does.
offer_of() {  # offer_of <input>
  offer=()
  case "$1" in *-tls-*) offer+=(--tls13-ciphers="$tls_suite") ;; esac
  # With -d, h2load sends a POST with the file as its body.
  case "$1" in
    *-routes-post-late-*) offer+=(-d "$scratch/post_late.bin") ;;
    *-routes-post-*) offer+=(-d "$scratch/post_small.bin") ;;
    *-coded-*) offer+=(-H "$coded_accept") ;;
  esac
}

# Whether <variant> serves <input>. A build of colibri serves every input whose route table its
# server names (design §8 step 13l). http.zig has no TLS and speaks h11 alone, nginx, h2o and
# hyper serve no h3 input, and quic-go and axum serve h3-many and h3-one alone, because the
# controller of each is its own.
serves() {  # serves <variant> <input>
  case "$1" in
    change) serves_colibri "$change_server" "$2" ;;
    base) serves_colibri "$base_server" "$2" ;;
    uwebsockets | gorilla | tungstenite | ws) serves_websocket "$1" "$2" ;;
    httpz) [[ "$2" == h11-* && "$2" != *-tls-* ]] ;;
    fasthttp) [[ "$2" == h11-* ]] ;;
    nginx | h2o | hyper | nethttp | fastify) [[ "$2" != h3-* && "$2" != *-routes-* && "$2" != *-large-* && "$2" != *-coded-* && "$2" != websocket-* ]] ;;
    quic-go | axum) [[ "$2" == h3-* && "$2" != h3-bbr-* ]] ;;
    *) true ;;
  esac
}

# wrk has no option for TLS 1.3 suites, so OpenSSL's configuration offers tls_suite alone to it.
cat >"$scratch/openssl.cnf" <<EOF
openssl_conf = colibri_bench
[colibri_bench]
ssl_conf = colibri_bench_ssl
[colibri_bench_ssl]
system_default = colibri_bench_tls
[colibri_bench_tls]
MinProtocol = TLSv1.3
Ciphersuites = ${tls_suite}
EOF

# The load each input names, against the port its second argument names, as a script of its own,
# because perf runs it under sudo, which keeps no function or variable of this shell. h2load's
# reports go to standard output.
cat >"$scratch/load.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\$1" in websocket-*) exec bash ${scratch}/websocket_load.sh "\$@" ;; esac
case "\$1" in
  *-tls-*) target=https://127.0.0.1:\$2/; options=(--tls13-ciphers=${tls_suite}) ;;
  *) target=http://127.0.0.1:\$2/; options=() ;;
esac
# An h11 input: wrk, for the seconds the third argument names, one request at a time on each
# connection, and with -one a close after each, which the request's Connection asks for. The
# command goes first in the output, where report.py reads it.
case "\$1" in
  h11-*)
    headers=()
    case "\$1" in *-one) headers=(-H "Connection: close") ;; esac
    echo "load: wrk \${headers[*]} \$target"
    OPENSSL_CONF=${scratch}/openssl.cnf exec wrk -t ${wrk_threads} -c ${many_clients} \\
      -d "\${3:-${h11_seconds}}s" "\${headers[@]}" "\$target"
    ;;
esac
# An h3 input's load is one shell command, so that the image starts once for all of its runs.
h3="h2load --alpn-list=h3 --tls13-ciphers=${tls_suite}"
h3_target=https://127.0.0.1:\$2/${h3_file}
case "\$1" in
  h3-many | h3-bbr-many) ${h3_shell[*]} "\$h3 -n ${many_requests} -c ${many_clients} -m ${many_streams} \$h3_target" ;;
  h3-one | h3-bbr-one) ${h3_shell[*]} "for run in \\\$(seq 1 ${one_h3_runs}); do \$h3 -n ${one_h3_clients} -c ${one_h3_clients} \$h3_target; done" ;;
  # A POST route of the GitHub API's, whose route reads its whole body (design §8 step 50b).
  *-routes-post-late-many) h2load -d ${scratch}/post_late.bin -n ${many_requests} -c ${many_clients} -m ${many_streams} "\${target%/}${post_path}" ;;
  *-routes-post-many) h2load -d ${scratch}/post_small.bin -n ${many_requests} -c ${many_clients} -m ${many_streams} "\${target%/}${post_path}" ;;
  # The sampled Kubernetes API's GET routes in turn, each parameter given a value (design §8 step
  # 13l).
  *-k8s-routes-many) sed "s#^#\$target#;s#//#/#2" ${scratch}/paths_kubernetes.txt >${scratch}/urls_kubernetes.txt
    h2load -i ${scratch}/urls_kubernetes.txt -n ${many_requests} -c ${many_clients} -m ${many_streams} ;;
  # The GitHub API's GET routes in turn, each parameter given a value (design §8 step 13h).
  *-routes-many) sed "s#^#\$target#;s#//#/#2" ${scratch}/paths.txt >${scratch}/urls.txt
    h2load -i ${scratch}/urls.txt -n ${many_requests} -c ${many_clients} -m ${many_streams} ;;
  # Answers longer than the server's output (design §8 step 13n).
  *-large-many) h2load "\${options[@]}" -n ${large_requests} -c ${many_clients} -m ${many_streams} "\$target" ;;
  # Answers coded in gzip, which each request accepts (design §8 step 13t).
  *-coded-many) h2load -H "${coded_accept}" -n ${many_requests} -c ${many_clients} -m ${many_streams} "\$target" ;;
  *-many) h2load "\${options[@]}" -n ${many_requests} -c ${many_clients} -m ${many_streams} "\$target" ;;
  *-one) for _ in \$(seq 1 ${one_runs}); do h2load "\${options[@]}" -n ${one_clients} -c ${one_clients} "\$target"; done ;;
esac
EOF

# shellcheck source-path=SCRIPTDIR source=run_ready.sh
source "$repository_root/bench/run_ready.sh"

fail() {  # fail <message> <server log>
  save_container_log
  echo "run.sh: $1; the server's log ends:" >&2
  tail -20 "$2" >&2
  # A server that cannot bind the port shows AddressInUse in its log, and these lines name the
  # sockets that hold the port and their processes.
  echo "run.sh: the sockets on port $port:" >&2
  { sudo -n ss -tuanp "sport = :$port" 2>/dev/null || ss -tuan "sport = :$port"; } >&2 || true
  exit 1
}

start_server() {  # start_server <variant> <input> <log>
  server_log="$3"
  if runs_from_image "$1"; then
    start_container "$1"
  else
    server_command "$1" "$2"
    # The process started here is the server itself, which taskset executes in place of itself, so
    # that stop_server ends the server and no later measurement reaches an earlier one.
    if [ "$mode" = judge ]; then
      taskset -c "$server_core" "${command[@]}" >"$3" 2>&1 &
    else
      "${command[@]}" >"$3" 2>&1 &
    fi
    server_pid=$!
  fi
  local ready=""
  for _ in $(seq 1 "$ready_tries"); do
    if answers "$1" "$2"; then ready=yes; break; fi
    sleep 0.1
  done
  [ -n "$ready" ] || fail "$1 answered no request for $2 in $ready_tries tries" "$3"
  warms "$1" "$2" || fail "the warm-up of $1 for $2 did not succeed in full" "$3"
  codes "$1" "$2" || fail "$1 did not code its answer for $2" "$3"
  note_backend "$1" "$3"
}

stop_server() {
  if [ -n "$server_container" ]; then stop_container; return; fi
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  if kill -0 "$server_pid" 2>/dev/null; then
    echo "run.sh: the server $server_pid did not stop" >&2
    exit 1
  fi
  server_pid=""
  wait_udp_port_free
}

# A server on io_uring can hold its UDP socket after it exits, because the kernel ends the ring's
# requests after the process. The next h3 server then fails with AddressInUse, so this waits until
# no UDP socket holds the port, for at most ready_tries tenths of a second, and logs each wait.
wait_udp_port_free() {
  local tries
  for tries in $(seq 0 "$ready_tries"); do
    if [ -z "$(ss -Huan "sport = :$port")" ]; then
      if [ "$tries" -gt 0 ]; then echo "run.sh: UDP port $port free after $tries waits" >&2; fi
      return 0
    fi
    sleep 0.1
  done
  echo "run.sh: UDP port $port is still in use after the server stopped" >&2
  exit 1
}

# The nanoseconds the process's threads have run, from the first field of each thread's schedstat.
# /proc/<pid>/stat counts in ticks of 10 ms, too coarse for a run that lasts a second. The server's
# threads all start before the warm-up and none ends before the server does.
cpu_nanoseconds() {  # cpu_nanoseconds <pid>
  cat "/proc/$1/task/"*/schedstat | awk '{ total += $1 } END { printf "%.0f\n", total }'
}

measure() {  # measure <variant> <input> <round>
  local name="$1-$2-$3"
  # Each measurement keeps its server's log, which report.py prints when the load failed.
  start_server "$1" "$2" "$scratch/$name.server"
  if [ -n "$profile" ] && [ "$3" -gt 0 ]; then
    record_profile "$name" "$1" "$2"
  elif [ "$mode" = judge ]; then
    sudo -n "${PERF:-perf}" stat -x, -o "$scratch/$name.perf" \
      -e "instructions:u,instructions:k,cycles:u,cycles:k,task-clock,raw_syscalls:sys_enter${extra_events:+,$extra_events}" \
      -p "$server_pid" -- taskset -c "$load_cores" bash "$scratch/load.sh" "$2" "$(port_of "$1")" >"$scratch/$name.h2load"
  else
    local before
    before="$(cpu_nanoseconds "$server_pid")"
    bash "$scratch/load.sh" "$2" "$(port_of "$1")" >"$scratch/$name.h2load"
    echo "$(($(cpu_nanoseconds "$server_pid") - before)),,cpu_nanoseconds" >"$scratch/$name.perf"
  fi
  stop_server
  echo "$1,$2,$3,$scratch/$name.perf,$scratch/$name.h2load" >>"$scratch/records.csv"
}

# Whose memset a server links: stdx's, which each program exports on Linux under Zig 0.16
# (decision 198), the server's own of src/testing/memset.zig in a base tree before that decision,
# or compiler_rt's, which writes one byte at a time. nm's output is read whole, as h2load's is.
memset_of() {  # memset_of <server>
  local symbols
  symbols="$(nm "$1" 2>/dev/null)" || true
  if [ -z "$symbols" ]; then
    echo unknown
  elif [[ "$symbols" == *" platform_memset.memset"* ]]; then
    echo "stdx's, platform.memset"
  elif [[ "$symbols" == *" memset.memset"* ]]; then
    echo "its own, src/testing/memset.zig"
  else
    echo "compiler_rt's"
  fi
}

machine() {
  echo "mode=$mode"
  echo "cpu=$(lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -1)"
  echo "cores=$(nproc)"
  echo "kernel=$(uname -sr)"
  machine_events
  echo "runner=${RUNNER_LABEL:-none}"
  echo "change=${BENCH_SERVER:-$(git -C "$repository_root" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
  echo "version=$(colibri_version "$repository_root")"
  [ -n "$base" ] && echo "base=${BENCH_BASE_SERVER:-$(git -C "$base" rev-parse --short HEAD 2>/dev/null || echo unknown)}"
  echo "zig=$(zig version 2>/dev/null || echo none)"
  echo "memset, change=$(memset_of "$change_server")"
  [ -n "$base" ] && echo "memset, base=$(memset_of "$base_server")"
  echo "h2load=$(h2load --version 2>/dev/null | head -1)"
  if [ -n "$h11" ]; then
    echo "wrk=$(wrk --version 2>&1 | head -1 | cut -d' ' -f1-2), TLS 1.3 with ${tls_suite} alone"
  fi
  h3_machine
  if [ -n "$competitors" ]; then competitors_machine; fi
  if [ -n "$websocket" ]; then websocket_machine; fi
  [ "$mode" = judge ] && echo "perf=$(sudo -n "${PERF:-perf}" --version)"
  [ -n "$profile" ] && echo "profile=${profile_event} at ${profile_frequency} Hz, ${profile_loads} loads, frame pointers"
  echo "rounds=$rounds"
  # Decision 33: the path, the socket buffer sizes and the certificate type go beside the numbers.
  # The report adds the cipher suite each build ran, from h2load's output.
  echo "path=loopback, 127.0.0.1"
  echo "tcp_rmem=$(tr '\t' ' ' 2>/dev/null </proc/sys/net/ipv4/tcp_rmem || echo unknown)"
  echo "tcp_wmem=$(tr '\t' ' ' 2>/dev/null </proc/sys/net/ipv4/tcp_wmem || echo unknown)"
  local certificate
  certificate="$(openssl x509 -in "$identity.chain.pem" -noout -text 2>/dev/null |
    sed -n 's/^ *\(Public Key Algorithm\|NIST CURVE\): *//p' | paste -sd ' ' -)"
  echo "certificate=${certificate:-unknown}"
}

change_server="${BENCH_SERVER:-}"
if [ -z "$change_server" ]; then
  build "$repository_root" "$scratch/change"
  change_server="$scratch/change/bin/http-server"
fi
base_server="${BENCH_BASE_SERVER:-}"
if [ -z "$base_server" ] && [ -n "$base" ]; then
  build "$base" "$scratch/base"
  base_server="$scratch/base/bin/http-server"
fi
identity="${BENCH_IDENTITY:-}"
if [ -z "$identity" ]; then
  (cd "$repository_root" && go run tools/h2_interop/tls_identity.go "$scratch/identity")
  identity="$scratch/identity"
fi
# shellcheck source-path=SCRIPTDIR source=run_timing.sh
source "$repository_root/bench/run_timing.sh"
check_timing "$change_server" "$identity"
# shellcheck source-path=SCRIPTDIR source=run_competitors.sh
source "$repository_root/bench/run_competitors.sh"
# shellcheck source-path=SCRIPTDIR source=run_websocket.sh
if [ -n "$websocket" ]; then source "$repository_root/bench/run_websocket.sh"; fi
# shellcheck source-path=SCRIPTDIR source=run_backend.sh
source "$repository_root/bench/run_backend.sh"
# shellcheck source-path=SCRIPTDIR source=run_throughput.sh
if [ -n "$throughput" ]; then source "$repository_root/bench/run_throughput.sh"; fi

prepare_h3
# The GET routes of the routed input, each parameter given a value, as bench/run_latency.sh writes
# them.
awk '$1 == "GET" { print $2 }' "$repository_root/bench/router/competitors/github_routes.txt" |
  sed -E "s#:[a-z_]+#v1#g" >"$scratch/paths.txt"
awk '$1 == "GET" { print $2 }' "$repository_root/bench/router/competitors/kubernetes_sample_routes.txt" |
  sed -E "s#:[a-z_]+#v1#g" >"$scratch/paths_kubernetes.txt"
# The bodies of the two POST inputs.
head -c "$post_small_len" /dev/zero | tr '\0' 'x' >"$scratch/post_small.bin"
head -c "$post_late_len" /dev/zero | tr '\0' 'x' >"$scratch/post_late.bin"
machine >"$scratch/machine.txt"
if [ -n "$throughput" ]; then throughput_machine >>"$scratch/machine.txt"; fi

variants=(change)
if [ -n "$base_server" ]; then variants+=(base); fi
if [ -n "$competitors" ]; then variants+=("${competitor_names[@]}"); fi

# Round 0 is the warm-up, which the report discards. In each later round, the variants that serve
# an input take turns. Their list starts one place later each round, so in n rounds that follow
# one another, each of n variants goes first once.
measure_with=measure
if [ -n "$throughput" ]; then measure_with=measure_throughput; fi
if [ -n "$latency" ]; then measure_with=measure_websocket_latency; fi
for round in $(seq 0 "$rounds"); do
  for input in "${inputs[@]}"; do
    echo "run.sh: round $round, $input" >&2
    serving=()
    for variant in "${variants[@]}"; do
      if serves "$variant" "$input"; then serving+=("$variant"); fi
    done
    for ((place = 0; place < ${#serving[@]}; place++)); do
      "$measure_with" "${serving[(round + place) % ${#serving[@]}]}" "$input" "$round"
    done
  done
done

if [ -n "$profile" ]; then
  python3 "$repository_root/bench/report_profile.py" "$scratch" "$report"
elif [ -n "$throughput" ]; then
  python3 "$repository_root/bench/report_throughput.py" "$scratch" "$report"
elif [ -n "$latency" ]; then
  python3 "$repository_root/bench/report_websocket_latency.py" "$scratch" "$report" --p99-bound-ms "$websocket_latency_bound_ms"
else
  python3 "$repository_root/bench/report.py" "$scratch" "$report" \
    --many-requests "$many_requests" --one-connections "$((one_runs * one_clients))" --large-requests "$large_requests"
fi
