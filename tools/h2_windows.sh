#!/usr/bin/env bash
#
# h2's receive windows over a path whose round trip is 50 ms (decision 179 as amended, design §8
# step 84). A relay on loopback, `tools/h2_windows/delay_relay.py`, holds each byte for 25 ms in
# each direction. Through it, over TLS under the test identity:
#   1. curl posts 32 MiB of the content pattern as a form's file to design §9's test-only server
#      in its `--routes forms` mode. Its route opens the stream's window to the body
#      (`server.Engine.expect_body`), and the server must report the file's bytes and SHA-256.
#   2. Go's net/http posts the same 32 MiB to the server in its `--pattern` mode, which reads no
#      route: the stream's window grows from round trips. The server checks each byte where it
#      arrives, and must answer 200.
#   3. The test-only client fetches 16 responses of 1 MiB of the pattern on one connection, on
#      its pool's clock, into stream windows of 10 MiB and a connection window opened to 64 MiB.
#      The CRC-32 of each must be the pattern's.
# Each transfer must also move at least `rate_floor` MiB a second. A window of 65,535 bytes that
# never grows or opens moves 65,535 bytes a round trip, 1.25 MiB a second at 50 ms, so a window
# that stops growing fails the check by a factor of 8. No other check measures speed at a round
# trip. It needs curl with HTTP/2, go and python3, and it is not part of `zig build test`.
#
#   tools/h2_windows.sh
#
# Each server and the relay bind port 0, and the run reads the ports from their logs, so two runs
# on one machine do not collide (https://github.com/c4milo/colibri/issues/94).
set -euo pipefail

# Half the path's round trip, which the relay holds each byte for in each direction.
readonly one_way_ms=25
# Bytes of each upload: 512 times the 65,535-byte window a stream starts with (RFC 9113 §6.9.2).
readonly upload_len=$((32 * 1024 * 1024))
# Bytes of each response the client fetches, the most it keeps for one (response_content_len_max),
# and the responses it fetches on one connection (requests_max).
readonly download_len=$((1024 * 1024))
readonly downloads=16
# The least MiB a second each transfer must move: 8 times what a window of 65,535 bytes moves.
readonly rate_floor=10
# Seconds one transfer may take. Each takes under 4 seconds at the floor.
readonly transfer_seconds=60
# The period of the content pattern (src/testing/constants.zig, request_content_period).
readonly period=251
# The test identity, for localhost and 127.0.0.1, and the CA bundle the clients judge it with.
readonly identity="src/testing/testdata/identity"

fail() {
  echo "h2_windows.sh: $*" >&2
  exit 1
}

for tool in curl go python3 sha256sum; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} is not installed"
done

readonly scratch="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do
    kill "${pid}" 2>/dev/null || true
  done
  rm -rf "${scratch}"
}
trap cleanup EXIT

echo "h2_windows.sh: building the server, the client and Go's peer"
zig build install -Drelease
readonly server="zig-out/bin/http-server"
readonly client="zig-out/bin/http-client"
(cd tools/h2_windows && go build -o "${scratch}/go_upload" go_upload.go)

python3 - "${scratch}" "${period}" "${upload_len}" <<'PYTHON'
import sys

scratch, period, upload_len = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(f"{scratch}/upload.bin", "wb") as upload:
    upload.write((bytes(range(period)) * (upload_len // period + 1))[:upload_len])
PYTHON
readonly upload_sha256="$(sha256sum "${scratch}/upload.bin" | cut -d ' ' -f 1)"
readonly form_report="name=file filename=upload.bin type=application/octet-stream bytes=${upload_len} sha256=${upload_sha256}"
readonly download_crc32="$(python3 -c "
import zlib
print(f'0x{zlib.crc32((bytes(range(${period})) * (${download_len} // ${period} + 1))[:${download_len}]):08x}')")"

# start <name> <command...>: starts a process whose log is <name>.log, and prints its port.
start() {
  local name="$1"
  shift
  "$@" >"${scratch}/${name}.log" 2>&1 &
  pids+=("$!")
  tools/listening_port.sh "${scratch}/${name}.log" 20 || fail "${name} did not start"
}

# relay <name> <port>: starts a relay to <port>, and prints its own port.
relay() {
  start "$1" python3 tools/h2_windows/delay_relay.py "$2" "${one_way_ms}"
}

# rate <bytes> <start> <end>: the MiB a second of a transfer of <bytes> between two instants.
rate() {
  python3 -c "print(f'{$1 / (1024 * 1024) / ($3 - $2):.1f}')"
}

# check_rate <label> <MiB a second>: the transfer moved at least the floor.
check_rate() {
  python3 -c "import sys; sys.exit(0 if $2 >= ${rate_floor} else 1)" ||
    fail "$1 moved ${2} MiB/s, under ${rate_floor} MiB/s"
}

forms_port="$(start forms "${server}" --port 0 --routes forms --tls "${identity}")"
pattern_port="$(start pattern "${server}" --port 0 --pattern --tls "${identity}")"
download_port="$(start download "${server}" --port 0 --pattern --body "${download_len}" --tls "${identity}")"

# 1. curl's form, which a route reads.
port="$(relay forms-relay "${forms_port}")"
started="$(date +%s.%N)"
curl -sS --fail --http2 --cacert "${identity}.bundle.pem" --max-time "${transfer_seconds}" \
  -F "file=@${scratch}/upload.bin" -o "${scratch}/form.report" "https://localhost:${port}/form" ||
  fail "curl's form failed"
ended="$(date +%s.%N)"
[[ "$(cat "${scratch}/form.report")" == "${form_report}" ]] || {
  cat "${scratch}/form.report" >&2
  fail "curl's form was not read as ${form_report}"
}
mib="$(rate "${upload_len}" "${started}" "${ended}")"
check_rate "curl's form" "${mib}"
echo "h2_windows.sh: h2 curl posts 32 MiB as a form's file at a round trip of 50 ms: read whole, ${mib} MiB/s"

# 2. Go's post, which the server checks byte for byte.
port="$(relay pattern-relay "${pattern_port}")"
started="$(date +%s.%N)"
answer="$(timeout "${transfer_seconds}" "${scratch}/go_upload" "https://localhost:${port}/" \
  "${identity}.bundle.pem" "${scratch}/upload.bin")" || fail "Go's post failed"
ended="$(date +%s.%N)"
[[ "${answer}" == "HTTP/2.0 200" ]] || fail "Go's post ended with ${answer}, not HTTP/2.0 200"
mib="$(rate "${upload_len}" "${started}" "${ended}")"
check_rate "Go's post" "${mib}"
echo "h2_windows.sh: h2 Go posts 32 MiB of the pattern at a round trip of 50 ms: 200, ${mib} MiB/s"

# 3. colibri's client fetches 16 MiB on one connection.
port="$(relay download-relay "${download_port}")"
gets=()
for _ in $(seq "${downloads}"); do
  gets+=(--get /)
done
started="$(date +%s.%N)"
report="$(timeout "${transfer_seconds}" "${client}" --pool --tcp-first --port "${port}" \
  --tls "${identity}" --seconds "$(date +%s)" "${gets[@]}" 2>&1)" || {
  echo "${report}" >&2
  fail "the client's fetches failed"
}
ended="$(date +%s.%N)"
whole="$(grep -c "status=200 .* received=${download_len} received_crc32=${download_crc32} " <<<"${report}" || true)"
[[ "${whole}" -eq "${downloads}" ]] || {
  echo "${report}" >&2
  fail "the client read ${whole} of ${downloads} responses of the pattern whole with 200"
}
mib="$(rate $((downloads * download_len)) "${started}" "${ended}")"
check_rate "the client's fetches" "${mib}"
echo "h2_windows.sh: h2 colibri's client fetches 16 MiB on one connection at a round trip of 50 ms: CRC-32s match, ${mib} MiB/s"

echo "h2_windows.sh: every transfer moved at least ${rate_floor} MiB/s"
