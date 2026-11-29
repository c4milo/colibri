#!/usr/bin/env bash
#
# Uploads of 1 GiB and of 5 GiB as the file of a form, over h11, h2 and h3 (design §8 step 82,
# decisions 177 and 178). The test-only servers run their `routes=forms` mode: the TCP server with
# `--routes forms`, in cleartext and over TLS, and the UDP server with `h3 routes=forms`. Their
# `POST /form` reads the body through http.MultipartReader, which holds no part, and answers with
# the file's bytes and SHA-256. Its `request_body_max` is 8 GiB.
#   1. curl posts the file with `-F`, over h11 and h2, in cleartext and over TLS.
#   2. aioquic's h3 client, tools/quic_interop/form_upload.py, posts it over h3.
#   3. Each report must name the file's bytes and SHA-256, and each upload ends with 200.
# The file's bytes count up, each MiB begins with its index, and each MiB ends with a CRLF and two
# hyphens, as a delimiter begins. So a lost, added or moved MiB changes the SHA-256, and the reader
# meets the first bytes of a delimiter at each MiB's end.
#
#   tools/large_uploads.sh [<bytes>...]
#
# With no argument it uploads 1 GiB and then 5 GiB. It needs curl with HTTP/2, python3, the disk
# for the largest file, and the network once for aioquic, which tools/python_venv.sh installs into a
# cached virtual environment. Each server binds port 0, and the run reads the ports from their logs
# (https://github.com/c4milo/colibri/issues/94).
set -euo pipefail

readonly default_sizes=($((1024 * 1024 * 1024)) $((5 * 1024 * 1024 * 1024)))
# Seconds one upload may take, and the servers have to say their ports.
readonly upload_seconds=1800
readonly start_seconds=10
# The test identity, for localhost and 127.0.0.1, and the CA bundle the clients judge it with.
readonly identity="src/testing/testdata/identity"
readonly bundle="${identity}.bundle.pem"
readonly server_name="localhost"
readonly aioquic_version="1.3.0"
readonly venv="${XDG_CACHE_HOME:-$HOME/.cache}/colibri/aioquic-${aioquic_version}"

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repository_root}"

fail() {
  echo "large_uploads.sh: $*" >&2
  exit 1
}

for tool in curl python3; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} is not installed"
done

sizes=("$@")
[[ ${#sizes[@]} -gt 0 ]] || sizes=("${default_sizes[@]}")

readonly scratch="$(mktemp -d)"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do
    kill "${pid}" 2>/dev/null || true
  done
  rm -rf "${scratch}"
}
trap cleanup EXIT

echo "large_uploads.sh: building the servers and the h3 peer"
zig build install -Drelease
tools/python_venv.sh "${venv}" aioquic "aioquic==${aioquic_version}"
mkdir -p "${scratch}/www"

# start <name> <command...>: starts a server whose log is <name>.log, and prints its port.
start() {
  local name="$1"
  shift
  "$@" >"${scratch}/${name}.log" 2>&1 &
  pids+=("$!")
}
start tcp zig-out/bin/http-server --port 0 --routes forms
start tls zig-out/bin/http-server --port 0 --routes forms --tls "${identity}"
start h3 zig-out/bin/quic-udp server 127.0.0.1 0 "${identity}" "${scratch}/www" h3 routes=forms
tcp_port="$(tools/listening_port.sh "${scratch}/tcp.log" "${start_seconds}")" || fail "the TCP server did not start"
tls_port="$(tools/listening_port.sh "${scratch}/tls.log" "${start_seconds}")" || fail "the TLS server did not start"
h3_port="$(tools/listening_port.sh "${scratch}/h3.log" "${start_seconds}")" || fail "the h3 server did not start"

# write_file <bytes>: writes upload.bin, and prints the report that `POST /form` must answer.
write_file() {
  python3 - "${scratch}/upload.bin" "$1" <<'PYTHON'
import hashlib
import sys

path, size = sys.argv[1], int(sys.argv[2])
block_len = 1 << 20
index_len = 8
delimiter_start = b"\r\n--"
block = bytearray(index % 256 for index in range(block_len))
block[-len(delimiter_start):] = delimiter_start
digest = hashlib.sha256()
with open(path, "wb") as file:
    for index in range(size // block_len + 1):
        piece_len = min(block_len, size - index * block_len)
        if piece_len <= 0:
            break
        block[:index_len] = index.to_bytes(index_len, "big")
        piece = bytes(block[:piece_len])
        digest.update(piece)
        file.write(piece)
print(f"name=file filename=upload.bin type=application/octet-stream bytes={size} sha256={digest.hexdigest()}")
PYTHON
}

# now_ms: the milliseconds of the run's clock.
now_ms() {
  local now="${EPOCHREALTIME/./}"
  echo "$((now / 1000))"
}

# check <label> <bytes> <milliseconds> <answer file>: the answer is 200 and the report the file's.
check() {
  local label="$1" size="$2" milliseconds="$3" answer="$4"
  [[ "$(head -n 1 "${answer}")" == "status 200" ]] || {
    cat "${answer}" >&2
    fail "${label}: the upload did not end with 200"
  }
  [[ "$(sed -n 2p "${answer}")" == "${expected}" ]] || {
    cat "${answer}" >&2
    fail "${label}: the form was not read as ${expected}"
  }
  local rate=$((size * 1000 / (milliseconds > 0 ? milliseconds : 1) / 1024 / 1024))
  echo "large_uploads.sh: ${label}: a form with a file of ${size} bytes read whole in ${milliseconds} ms, ${rate} MiB/s"
}

# curl_upload <label> <bytes> <url> <curl argument...>: curl posts the file, and the report is
# the file's.
curl_upload() {
  local label="$1" size="$2" url="$3"
  shift 3
  local started
  started="$(now_ms)"
  curl -sS "$@" --max-time "${upload_seconds}" -o "${scratch}/report" -w 'status %{http_code}\n' \
    -F "file=@${scratch}/upload.bin" "${url}" >"${scratch}/status" || fail "${label}: curl failed"
  cat "${scratch}/status" "${scratch}/report" >"${scratch}/answer"
  check "${label}" "${size}" "$(($(now_ms) - started))" "${scratch}/answer"
}

# h3_upload <bytes>: aioquic posts the file over h3, and the report is the file's.
h3_upload() {
  local size="$1" started
  started="$(now_ms)"
  timeout "${upload_seconds}" "${venv}/bin/python" tools/quic_interop/form_upload.py 127.0.0.1 "${h3_port}" \
    "${bundle}" "${server_name}" /form "${scratch}/upload.bin" upload.bin >"${scratch}/answer" ||
    fail "h3: aioquic's upload failed"
  check "h3" "${size}" "$(($(now_ms) - started))" "${scratch}/answer"
}

for size in "${sizes[@]}"; do
  echo "large_uploads.sh: writing a file of ${size} bytes"
  expected="$(write_file "${size}")"
  curl_upload "h11 in cleartext" "${size}" "http://127.0.0.1:${tcp_port}/form" --http1.1
  curl_upload "h2 in cleartext" "${size}" "http://127.0.0.1:${tcp_port}/form" --http2-prior-knowledge
  curl_upload "h11 over TLS" "${size}" "https://127.0.0.1:${tls_port}/form" --http1.1 --cacert "${bundle}"
  curl_upload "h2 over TLS" "${size}" "https://127.0.0.1:${tls_port}/form" --http2 --cacert "${bundle}"
  h3_upload "${size}"
  rm -f "${scratch}/upload.bin"
done
echo "large_uploads.sh: every upload was read whole, over h11, h2 and h3"
