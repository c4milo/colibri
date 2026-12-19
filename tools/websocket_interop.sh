#!/usr/bin/env bash
#
# WebSocket (RFC 6455) and permessage-deflate (RFC 7692) against another implementation (design
# §8 step 127): Python's websockets library, pinned and installed into a cached virtual
# environment. Each part runs in cleartext and over TLS, under the test identity of
# src/testing/testdata/.
#   1. Python's client against design §9's server in its `--routes websocket` mode. The cases of
#      tools/websocket_interop/client_cases.py must hold: the handshakes that the server refuses,
#      the subprotocol, each offer of permessage-deflate, text and binary messages at each length
#      of a frame's header, fragmented messages, Pings in both directions, each way to close,
#      and the status code of each failure. The server's log must then hold one line for each
#      tunnel, with the close that the client expects, and no error of a route.
#   2. Design §9's client in its `--websocket` mode against Python's server,
#      tools/websocket_interop/echo_server.py. The client's report and the server's line must be
#      the ones below: with permessage-deflate as the library agrees it, which names a window
#      of 12 bits for the server's compressor (RFC 7692 §7.1.2.1), with no extension and no
#      subprotocol, with a window of 10 bits, and with a server that closes first. In
#      cleartext the server also sends a frame with a mask, and must read the client's Close
#      frame with the status code 1002 (RFC 6455 §5.1).
# It needs python3, and it is not part of `zig build test`.
#
#   tools/websocket_interop.sh
#
# Each peer binds port 0, and the run reads the port the kernel chose from the peer's log, so two
# runs on one machine do not collide (https://github.com/c4milo/colibri/issues/94).
set -euo pipefail

# The release of Python's websockets library the check runs.
readonly websockets_version="17.4"
readonly venv="${XDG_CACHE_HOME:-$HOME/.cache}/colibri/websockets-${websockets_version}"
# The test identity, for localhost and 127.0.0.1, and the CA bundle Python judges it with.
readonly identity="src/testing/testdata/identity"
# Seconds one client may take. Each takes a few, so a client that reaches the bound stalled.
readonly client_seconds=300
# Seconds a peer has to write the line of a tunnel that ended.
readonly log_seconds=10
readonly reads_per_second=10

fail() {
  echo "websocket_interop.sh: $*" >&2
  exit 1
}

command -v python3 >/dev/null 2>&1 || fail "python3 is not installed"

readonly scratch="$(mktemp -d)"
peer_pid=""
stop_peer() {
  if [ -n "${peer_pid}" ]; then
    kill "${peer_pid}" 2>/dev/null || true
    wait "${peer_pid}" 2>/dev/null || true
    peer_pid=""
  fi
}
cleanup() {
  stop_peer
  rm -rf "${scratch}"
}
trap cleanup EXIT

tools/python_venv.sh "${venv}" websockets "websockets==${websockets_version}"
readonly python="${venv}/bin/python"

echo "websocket_interop.sh: building the endpoints"
zig build install -Drelease
readonly server="zig-out/bin/http-server"
readonly client="zig-out/bin/http-client"

# wait_lines <log> <pattern> <count>: waits until <log> holds <count> lines that match.
wait_lines() {
  local log="$1" pattern="$2" count="$3"
  for _ in $(seq "$((log_seconds * reads_per_second))"); do
    [ "$(grep -c -- "${pattern}" "${log}" || true)" -ge "${count}" ] && return 0
    sleep "$(awk "BEGIN { print 1 / ${reads_per_second} }")"
  done
  return 1
}

# python_client <label> <scheme> <server option...>: part 1 for one scheme.
python_client() {
  local label="$1" scheme="$2"
  shift 2
  local log="${scratch}/server-${scheme}.log" output="${scratch}/client-${scheme}.out" port
  "${server}" --port 0 --routes websocket "$@" >"${log}" 2>&1 &
  peer_pid="$!"
  port="$(tools/listening_port.sh "${log}")"
  local arguments=("${scheme}" "${port}")
  [ "${scheme}" = ws ] || arguments+=("${identity}.bundle.pem")
  timeout "${client_seconds}" "${python}" -I tools/websocket_interop/client_cases.py "${arguments[@]}" >"${output}" 2>&1 || {
    cat "${output}" >&2
    cat "${log}" >&2
    fail "${label}: a case of Python's client does not hold"
  }
  local expected="${scratch}/expected-${scheme}" logged="${scratch}/logged-${scheme}" tunnels
  sed -n 's/^server: //p' "${output}" | sort >"${expected}"
  tunnels="$(wc -l <"${expected}" | tr -d ' ')"
  [ "${tunnels}" -gt 0 ] || fail "${label}: Python's client named no tunnel"
  wait_lines "${log}" '^http-server: websocket ' "${tunnels}" || true
  stop_peer
  sed -n 's/^http-server: \(websocket .*\)$/\1/p' "${log}" | sort >"${logged}"
  diff "${expected}" "${logged}" >&2 || fail "${label}: the server's log does not hold the tunnels that Python's client closed"
  echo "websocket_interop.sh: ${label}: Python's client: $(grep -c '^case: ' "${output}") cases hold, and the server's log holds each of ${tunnels} tunnels"
}

# colibri_client <label> <scheme> <mode> <path> <status> <report> <tunnel> <client option...>:
# part 2 for one mode of Python's server. <report> is the client's line after "websocket ", and
# <tunnel> the server's after "tunnel: ".
colibri_client() {
  local label="$1" scheme="$2" mode="$3" path="$4" status="$5" report="$6" tunnel="$7"
  shift 7
  local log="${scratch}/python-${scheme}-${mode}.log" output="${scratch}/colibri-${scheme}-${mode}.out" port got=0
  : >"${log}"
  "${python}" -I tools/websocket_interop/echo_server.py "${scheme}" "${mode}" "${identity}" >"${log}" 2>&1 &
  peer_pid="$!"
  port="$(tools/listening_port.sh "${log}")"
  timeout "${client_seconds}" "${client}" --h11 --port "${port}" "$@" --websocket "${path}" >"${output}" 2>&1 || got="$?"
  wait_lines "${log}" '^tunnel: ' 1 || true
  stop_peer
  local wrong=""
  [ "${got}" = "${status}" ] || wrong="the client exited ${got}, not ${status}"
  grep -qxF "http-client: websocket ${report}" "${output}" || wrong="${wrong:+${wrong}; }the client did not report: ${report}"
  grep -qxF "tunnel: ${tunnel}" "${log}" || wrong="${wrong:+${wrong}; }Python's server did not log: ${tunnel}"
  if [ -n "${wrong}" ]; then
    cat "${output}" "${log}" >&2
    fail "${label}: ${wrong}"
  fi
  echo "websocket_interop.sh: ${label}: colibri's client: ${report}"
}

# What the client reports once each of its steps got its answer, and what Python's server reads.
readonly whole="echoes=8 server_pings=1 pongs=1 close=1000 reason=done clean=true failure=none"
readonly gone="echoes=0 server_pings=0 pongs=0 close=1001 reason=going away clean=true failure=none"
readonly refused="echoes=0 server_pings=0 pongs=0 close=0 reason= clean=false failure=FrameMasked"

# colibri_clients <label> <scheme> <client option...>: the modes of part 2 that both schemes run.
colibri_clients() {
  local label="$1" scheme="$2"
  shift 2
  colibri_client "${label}, permessage-deflate" "${scheme}" deflate /echo 0 \
    "switched=true subprotocol=true deflate=true ${whole}" \
    "path=/echo messages=8 window=[12] close=1000 reason=done" "$@"
  colibri_client "${label}, no extension" "${scheme}" plain /echo 0 \
    "switched=true subprotocol=false deflate=false ${whole}" \
    "path=/echo messages=8 window=none close=1000 reason=done" "$@"
  colibri_client "${label}, a window of 10 bits" "${scheme}" window /echo 0 \
    "switched=true subprotocol=true deflate=true ${whole}" \
    "path=/echo messages=8 window=[10] close=1000 reason=done" "$@"
  colibri_client "${label}, the server closes first" "${scheme}" deflate /close 0 \
    "switched=true subprotocol=true deflate=true ${gone}" \
    "path=/close messages=1 window=[12] close=1001 reason=" "$@"
}

python_client "cleartext" ws
python_client "TLS" wss --tls "${identity}"

colibri_clients "cleartext" ws
# RFC 6455 §5.1: a client fails the connection at a server's frame with a mask, with 1002.
colibri_client "cleartext, a masked frame" ws masked /echo 1 \
  "switched=true subprotocol=false deflate=false ${refused}" "masked close=[1002]"
# chapulin judges the server's chain at an instant, which the script reads from the clock.
colibri_clients "TLS" wss --tls "${identity}" --seconds "$(date +%s)"

echo "websocket_interop.sh: every WebSocket check passed"
