#!/usr/bin/env bash
#
# Large transfers on many connections, against design §9's test-only server (design §8 step 81).
# The server runs in its `--pattern` mode, where byte i of every content is i % 251, as the
# test-only client's request content is. A byte that is lost, added, changed or moved is then a
# byte out of its place. Over h11 and over h2, each in cleartext and over TLS:
#   1. h2load fetches a response of 4 MiB on 16 connections, 64 times over h11 and 160 times over
#      h2, 10 streams a connection. Every request must end with 200, and the content must add up
#      to every byte.
#   2. curl fetches the response 16 times at once on 16 connections, and over h2 also as 16
#      streams of one connection. Each response must be the pattern, byte for byte.
#   3. h2load posts 32 MiB of the pattern 16 times at once on 16 connections. The server checks
#      each byte where it arrives, and every request must end with 200.
#   4. curl posts the same content with its last byte changed, which must end with 422: the
#      server read the content to its end, and its check refuses a wrong byte.
#   5. curl posts the 32 MiB as the file of a form 16 times at once, to a server in its
#      `--routes forms` mode (design §8 step 82). The server reads each body through
#      http.MultipartReader, which holds no part, and must report the file's bytes and SHA-256.
# The judge found the server losing responses of 256 KiB over TLS on 16 connections, and no check
# did (design §8 step 80). It needs curl with HTTP/2, h2load and python3, and it is not part of
# `zig build test`.
#
#   tools/large_transfers.sh
#
# Each server binds port 0, and the run reads the ports the kernel chose from their logs, so two
# runs on one machine do not collide (https://github.com/c4milo/colibri/issues/94).
set -euo pipefail

# The connections of each load, and the streams h2load opens on each over h2.
readonly connections=16
readonly h2_streams=10
# Bytes of each response: 85 times the 49,161 bytes a connection's output holds.
readonly download_len=$((4 * 1024 * 1024))
# Bytes of each request's content: 512 times the 65,535-byte window an h2 stream starts with
# (RFC 9113 §6.9.2).
readonly upload_len=$((32 * 1024 * 1024))
# The responses h2load fetches: four on each connection over h11, and one on each stream over h2.
readonly h11_downloads=$((4 * connections))
readonly h2_downloads=$((connections * h2_streams))
# Seconds one load may take. Each takes under a second, so a load that reaches the bound stalled.
readonly load_seconds=120
# The period of the content pattern (src/testing/constants.zig, request_content_period).
readonly period=251
# The status of a request whose content is not the pattern (RFC 9110 §15.5.21).
readonly refused=422
# The test identity, for localhost and 127.0.0.1, and the CA bundle curl judges it with.
readonly identity="src/testing/testdata/identity"

fail() {
  echo "large_transfers.sh: $*" >&2
  exit 1
}

for tool in curl h2load python3 cmp sha256sum; do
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

echo "large_transfers.sh: building the server"
zig build install -Drelease
readonly server="zig-out/bin/http-server"

# The pattern's first download_len bytes, its first upload_len bytes, and those with the last one
# changed.
python3 - "${scratch}" "${period}" "${download_len}" "${upload_len}" <<'PYTHON'
import sys

scratch, period, download_len, upload_len = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])


def pattern(length):
    return (bytes(range(period)) * (length // period + 1))[:length]


with open(f"{scratch}/download.expected", "wb") as expected:
    expected.write(pattern(download_len))
with open(f"{scratch}/upload.bin", "wb") as upload:
    upload.write(pattern(upload_len))
changed = bytearray(pattern(upload_len))
changed[-1] ^= 1
with open(f"{scratch}/changed.bin", "wb") as upload:
    upload.write(changed)
PYTHON

# start <name> <option...>: starts a server whose log is <name>.log.
start() {
  local name="$1"
  shift
  "${server}" --port 0 --pattern "$@" >"${scratch}/${name}.log" 2>&1 &
  pids+=("$!")
}
start download-cleartext --body "${download_len}"
start download-tls --body "${download_len}" --tls "${identity}"
start upload-cleartext
start upload-tls --tls "${identity}"
# The servers of the forms. A route table answers there, so the mode takes no `--pattern`.
"${server}" --port 0 --routes forms >"${scratch}/forms-cleartext.log" 2>&1 &
pids+=("$!")
"${server}" --port 0 --routes forms --tls "${identity}" >"${scratch}/forms-tls.log" 2>&1 &
pids+=("$!")
# What `POST /form` reports for the upload as a form's file: its bytes and their SHA-256.
readonly upload_sha256="$(sha256sum "${scratch}/upload.bin" | cut -d ' ' -f 1)"
readonly form_report="name=file filename=upload.bin type=application/octet-stream bytes=${upload_len} sha256=${upload_sha256}"

# load <h2load argument...>: one h2load run, whose output is the function's. A run that fails or
# reaches the bound ends the check.
load() {
  local output
  output="$(timeout "${load_seconds}" h2load "$@" 2>&1)" || {
    echo "${output}" >&2
    fail "h2load $* failed, or did not end in ${load_seconds} seconds"
  }
  echo "${output}"
}

# ended_with_200 <output> <requests>: whether every request of an h2load run ended with 200.
ended_with_200() {
  grep -q "^requests: $2 total, $2 started, $2 done, $2 succeeded, 0 failed, 0 errored, 0 timeout" <<<"$1" &&
    grep -q "^status codes: $2 2xx, 0 3xx, 0 4xx, 0 5xx" <<<"$1"
}

# counted_downloads <label> <requests> <url> <h2load argument...>: every request ends with 200,
# and the content h2load counted is every byte of every response.
counted_downloads() {
  local label="$1" requests="$2" url="$3"
  shift 3
  local output data
  output="$(load "$@" -n "${requests}" -c "${connections}" "${url}")"
  ended_with_200 "${output}" "${requests}" || {
    echo "${output}" >&2
    fail "${label}: a download did not end with 200"
  }
  data="$(sed -n 's/^traffic: .*(\([0-9]*\)) data.*/\1/p' <<<"${output}")"
  [ "${data}" = "$((requests * download_len))" ] ||
    fail "${label}: ${requests} downloads carried ${data} bytes of content, not $((requests * download_len))"
  echo "large_transfers.sh: ${label}: ${requests} downloads of ${download_len} bytes on ${connections} connections, ${data} bytes of content"
}

# checked_downloads <label> <connections> <url> <curl argument...>: curl fetches the response
# once for each of `connections` at once, over that many connections, and each one is the pattern.
checked_downloads() {
  local label="$1" expected_connections="$2" url="$3"
  shift 3
  local fetched="${scratch}/fetched" answers opened
  rm -rf "${fetched}"
  mkdir "${fetched}"
  # Each transfer writes its status and the connections it opened.
  answers="$(curl -sS "$@" --max-time "${load_seconds}" --parallel --parallel-max "${connections}" \
    -o "${fetched}/#1" -w '%{http_code} %{num_connects}\n' "${url}[1-${connections}]")" ||
    fail "${label}: curl failed"
  [ "$(grep -c '^200 ' <<<"${answers}")" -eq "${connections}" ] ||
    fail "${label}: not every download ended with 200: ${answers}"
  opened="$(awk '{ sum += $2 } END { print sum }' <<<"${answers}")"
  [ "${opened}" -eq "${expected_connections}" ] ||
    fail "${label}: curl opened ${opened} connections, not ${expected_connections}"
  for number in $(seq "${connections}"); do
    cmp "${fetched}/${number}" "${scratch}/download.expected" >&2 ||
      fail "${label}: download ${number} is not the pattern"
  done
  local shape="on ${opened} connections"
  [ "${opened}" -ne 1 ] || shape="as ${connections} streams of one connection"
  echo "large_transfers.sh: ${label}: ${connections} downloads at once ${shape}, each the pattern byte for byte"
}

# uploads <label> <url> <h2load arguments> <curl argument...>: every upload of the pattern ends
# with 200, and one whose last byte differs ends with 422. The h2load arguments are one word.
uploads() {
  local label="$1" url="$2" load_arguments="$3"
  shift 3
  local output status
  # shellcheck disable=SC2086 # The h2load arguments are several words, or none.
  output="$(load ${load_arguments} -d "${scratch}/upload.bin" -n "${connections}" -c "${connections}" -m 1 "${url}")"
  ended_with_200 "${output}" "${connections}" || {
    echo "${output}" >&2
    fail "${label}: an upload did not end with 200"
  }
  status="$(curl -sS "$@" --max-time "${load_seconds}" -o /dev/null -w '%{http_code}' \
    --data-binary "@${scratch}/changed.bin" "${url}")" || fail "${label}: curl failed"
  [ "${status}" = "${refused}" ] ||
    fail "${label}: an upload whose last byte is changed ended with ${status}, not ${refused}"
  echo "large_transfers.sh: ${label}: ${connections} uploads of ${upload_len} bytes on ${connections} connections ended with 200, and one with its last byte changed with ${refused}"
}

# form_uploads <label> <url> <curl argument...>: 16 curls post the upload as the file of a form
# at once, each on a connection of its own, and each report names every byte of the file. One
# curl with --parallel gives its form to one transfer alone, so each upload is a curl of its own.
form_uploads() {
  local label="$1" url="$2"
  shift 2
  local index curls=()
  rm -f "${scratch}"/form-*.report
  for ((index = 1; index <= connections; index++)); do
    curl -sS --fail "$@" --max-time "${load_seconds}" -F "file=@${scratch}/upload.bin" \
      -o "${scratch}/form-${index}.report" "${url}form" &
    curls+=("$!")
  done
  for index in "${!curls[@]}"; do
    wait "${curls[${index}]}" || fail "${label}: curl failed to post form $((index + 1))"
  done
  for ((index = 1; index <= connections; index++)); do
    [[ "$(cat "${scratch}/form-${index}.report")" == "${form_report}" ]] || {
      cat "${scratch}/form-${index}.report" >&2
      fail "${label}: form ${index} was not read as ${form_report}"
    }
  done
  echo "large_transfers.sh: ${label}: ${connections} forms with a file of ${upload_len} bytes read whole"
}

# transfers <transport> <scheme> <h11 curl argument> <h2 curl argument> [<curl argument>...]: the
# five checks over h11 and over h2, against the three servers of one transport.
transfers() {
  local transport="$1" scheme="$2" h11="$3" h2="$4"
  shift 4
  local download upload forms over="in cleartext"
  [ "${transport}" != tls ] || over="over TLS"
  download="${scheme}://127.0.0.1:$(tools/listening_port.sh "${scratch}/download-${transport}.log")/"
  upload="${scheme}://127.0.0.1:$(tools/listening_port.sh "${scratch}/upload-${transport}.log")/"
  forms="${scheme}://127.0.0.1:$(tools/listening_port.sh "${scratch}/forms-${transport}.log")/"
  counted_downloads "h11 ${over}" "${h11_downloads}" "${download}" --h1
  counted_downloads "h2 ${over}" "${h2_downloads}" "${download}" -m "${h2_streams}"
  checked_downloads "h11 ${over}" "${connections}" "${download}" "${h11}" "$@" --parallel-immediate
  checked_downloads "h2 ${over}" "${connections}" "${download}" "${h2}" "$@" --parallel-immediate
  # Without --parallel-immediate curl opens one connection, and the 16 responses share it.
  checked_downloads "h2 ${over}" 1 "${download}" "${h2}" "$@"
  uploads "h11 ${over}" "${upload}" "--h1" "${h11}" "$@"
  uploads "h2 ${over}" "${upload}" "" "${h2}" "$@"
  form_uploads "h11 ${over}" "${forms}" "${h11}" "$@"
  form_uploads "h2 ${over}" "${forms}" "${h2}" "$@"
}

transfers cleartext http --http1.1 --http2-prior-knowledge
transfers tls https --http1.1 --http2 --cacert "${identity}.bundle.pem"
echo "large_transfers.sh: every transfer arrived whole, over h11 and h2, in cleartext and over TLS"
