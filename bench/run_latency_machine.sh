# shellcheck shell=bash
#
# What bench/run_latency.sh writes above its report: the date, the machine, each server's and
# each load tool's version, and the shape of the load. run_latency.sh sources this file. Check
# the files with `shellcheck -x bench/run_latency.sh`.

machine() {
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel=$(uname -sr)"
  echo "cpu=$(sed -n 's/^model name\t*: //p;s/^CPU part\t*: //p' /proc/cpuinfo 2>/dev/null | sort -u | paste -sd ' ' -)"
  echo "colibri=$(git -C "$repository_root" rev-parse --short HEAD), zig $(zig version)"
  echo "version=$(colibri_version "$repository_root")"
  echo "chi=$(sed -n 's|.*go-chi/chi/v5 \(v[0-9.]*\).*|\1|p' "$repository_root/bench/competitors/chi/go.mod" | head -1), $(go version | cut -d' ' -f3)"
  echo "axum=$(awk '$0 == "name = \"axum\"" { getline; gsub(/version = |"/, ""); print; exit }' "$repository_root/bench/competitors/axum/Cargo.lock"), $(cd "$repository_root/bench/competitors/axum" && rustc --version)"
  if [ "$every_server" = true ]; then
    echo "http.zig=$(sed -n 's|.*karlseguin/http.zig#\([0-9a-f]*\).*|\1|p' "$repository_root/bench/competitors/httpz/build.zig.zon" | head -1), zig $("$BENCH_ZIG_HTTPZ" version)"
    echo "fastify=$(sed -n 's/.*"fastify": "\(.*\)".*/\1/p' "$repository_root/bench/competitors/fastify/package.json"), node $(node --version)"
  fi
  echo "quic-go=$(sed -n 's|.*quic-go/quic-go \(v[0-9.]*\).*|\1|p' "$repository_root/bench/competitors/chi/go.mod" | head -1)"
  echo "h3=$(awk '$0 == "name = \"h3\"" { getline; gsub(/version = |"/, ""); print; exit }' "$repository_root/bench/competitors/axum/Cargo.lock"), quinn $(awk '$0 == "name = \"quinn\"" { getline; gsub(/version = |"/, ""); print; exit }' "$repository_root/bench/competitors/axum/Cargo.lock")"
  echo "paila=$("$paila" --version), $(paila_source)"
  echo "rounds=$rounds seconds=$seconds p99_bound_ms=$p99_bound_ms"
  # --waits runs a load of paila for each rate, and the other runs one ladder of the rates for each
  # server and protocol (design §8 step 13f.11).
  local each="each server's rates as one ladder on the connections paila opened once"
  if [ "$waits" = true ]; then
    each="a load of paila for each rate"
    echo "busy=the server's threads' run time from ${busy_delay_seconds} s after each load starts to ${busy_delay_seconds} s before it ends"
  else
    echo "busy=the server's threads' run time from ${busy_delay_seconds} s after each step starts to ${busy_delay_seconds} s before its plan ends, read each ${sample_seconds} s"
  fi
  # bench/chart.py keeps the load in the latency chart's method, so a chart of another load tool or
  # shape marks no change against the previous release (design §8 step 13u).
  if [ "$network" = false ]; then
    echo "load=paila, ${each}, h11 ${h11_connections} connections, h2, h2-tls and h3 ${paila_connections} connections of ${paila_streams} streams, a worker on each of cores ${load_cores}"
  fi
  if [ "$network" = true ]; then
    echo "load=paila, ${each}, h2-tls and h3 ${paila_connections} connections of ${paila_streams} streams, a worker on each of cores ${load_cores}"
    echo "path=loopback, 127.0.0.1, MTU ${network_mtu}, TSO, GSO and GRO off, no GSO in the h3 servers"
    for profile in "${profiles[@]}"; do
      echo "profile ${profile}=netem limit ${netem_limit} $(profile_arguments "$profile") rate ${netem_rate}"
    done
  else
    echo "path=loopback, 127.0.0.1"
  fi
  if [ "$waits" = true ]; then
    echo "waits=perf sched record of core ${server_core} for ${waits_record_seconds} s, ${waits_delay_seconds} s into each load, $(sudo -n perf --version)"
    echo "counts=perf stat of the server for ${waits_count_seconds} s, after the record"
  fi
}
