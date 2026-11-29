#!/usr/bin/env bash
#
# Forms against curl and Go (design §8 step 82, decision 177). The test-only server runs in its
# `--routes forms` mode (src/testing/server/server_forms.zig): `POST /form` reads a
# multipart/form-data body through http.MultipartReader and answers with one line for each part,
# and `POST /pairs` reads a body of pairs. `GET /form` and `GET /pairs` answer with a form that
# http.MultipartWriter and http.QueryParameters.write wrote.
#   1. curl posts two fields and a file with `-F`, over h11 and over h2. The server's report must
#      name each part, its bytes and their SHA-256. curl writes a quote of the file's name as
#      `%22`, as a browser does, and the report holds the name as it was sent.
#   2. Go's mime/multipart posts the same form, and the report must be the same parts.
#   3. curl and Go's net/url post pairs, and the server must report each name and value decoded.
#   4. Go's mime/multipart reads the form that the server writes, and Go's net/url the pairs. Each
#      part and each pair must be the one that server_forms.zig holds.
#   5. Four bodies must get 400: a quote written as a backslash and a quote, which colibri does
#      not read (decision 177), a body cut before its close delimiter, a part coded in base64,
#      and a body that is no form.
# It needs curl with HTTP/2, go and python3, and it is not part of `zig build test`.
#
#   tools/forms_interop.sh
#
# The server binds port 0, and the run reads the port the kernel chose from its log, so two runs
# on one machine do not collide (https://github.com/c4milo/colibri/issues/94).
set -euo pipefail

# Bytes of the file that curl and Go post.
readonly upload_len=5000
# Seconds one request may take, and the server has to say its port.
readonly request_seconds=30
readonly start_seconds=10
# The status of a form that the server refuses (RFC 9110 §15.5.1).
readonly refused=400

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repository_root}"

fail() {
  echo "forms_interop.sh: $*" >&2
  exit 1
}

for tool in curl go python3 cmp; do
  command -v "${tool}" >/dev/null 2>&1 || fail "${tool} is not installed"
done

readonly scratch="$(mktemp -d)"
server_pid=""
cleanup() {
  [[ -z "${server_pid}" ]] || kill "${server_pid}" 2>/dev/null || true
  rm -rf "${scratch}"
}
trap cleanup EXIT

echo "forms_interop.sh: building the server and the Go peer"
zig build install -Drelease
(cd tools/forms_interop && go build -o "${scratch}/go_forms" go_forms.go)
readonly server="zig-out/bin/http-server"
readonly go_forms="${scratch}/go_forms"

# The file to post, the note with its line break, the four bodies that the server must refuse,
# and each report that the server or the Go peer must print.
python3 - "${scratch}" "${upload_len}" <<'PYTHON'
import hashlib
import sys

scratch, upload_len = sys.argv[1], int(sys.argv[2])
title = b"Holiday pictures"
note = b"Taken at the beach.\r\nThe second line."
# Every byte value, and the first bytes of a delimiter at the end of each run.
upload = bytes((index % 256 if index % 100 < 96 else b"\r\n--"[index % 100 - 96]) for index in range(upload_len))


def line(name, filename, kind, content):
    digest = hashlib.sha256(content).hexdigest()
    return f"name={name} filename={filename} type={kind} bytes={len(content)} sha256={digest}\n"


def write(name, content):
    with open(f"{scratch}/{name}", "wb") as file:
        file.write(content if isinstance(content, bytes) else content.encode())


write("upload.bin", upload)
write("note.txt", note)
fields = line("title", "-", "-", title) + line("note", "-", "-", note)
write("curl.expected", fields + line("picture", "beach %22day one%22.jpg", "image/jpeg", upload))
write("go.expected", "status 200\n" + fields + line("picture", "plain.jpg", "application/octet-stream", upload))
write("pairs.expected", "album=Summer 2026 & more\nsum=1+1=2 at 100%\nempty=\n")
write("go_pairs.expected", "status 200\nalbum=Summer 2026 & more\nempty=\nsum=1+1=2 at 100%\n")

# What server_forms.zig writes: its file counts up, and each run of 256 bytes ends as a delimiter
# begins.
written = bytes((index % 256 if index % 256 < 252 else b"\r\n--"[index % 256 - 252]) for index in range(2048))
write(
    "written.expected",
    fields
    + line("picture", "C:\\beach %22day one%22.jpg", "image/jpeg", written)
    + line("raw", "raw.bin", "application/octet-stream", b""),
)
write("written_pairs.expected", "album=Summer 2026 & more\ncaf\u00e9=\u2603\nempty=\nsum=1+1=2 at 100%\n")

head = b'--b\r\nContent-Disposition: form-data; name="a"'
write("quoted_pair.body", head + b'; filename="a\\"b"\r\n\r\nv\r\n--b--\r\n')
write("cut.body", head + b"\r\n\r\nv\r\n--b\r\n")
write("coded.body", head + b"\r\nContent-Transfer-Encoding: base64\r\n\r\ndg==\r\n--b--\r\n")
write("accepted.body", head + b"\r\n\r\nv\r\n--b--\r\n")
write("accepted.expected", line("a", "-", "-", b"v"))
PYTHON

"${server}" --port 0 --routes forms >"${scratch}/server.log" 2>&1 &
server_pid="$!"
port="$(tools/listening_port.sh "${scratch}/server.log" "${start_seconds}")" || fail "the server did not start"
readonly origin="http://127.0.0.1:${port}"

# same <label> <expected> <actual>: the two files hold the same bytes.
same() {
  cmp -s "${scratch}/$2" "${scratch}/$3" || {
    echo "forms_interop.sh: $1: expected" >&2
    cat "${scratch}/$2" >&2
    echo "forms_interop.sh: $1: got" >&2
    cat "${scratch}/$3" >&2
    fail "$1 differs"
  }
  echo "forms_interop.sh: $1"
}

# curl_form <label> <curl argument...>: curl posts the form, and the report names each part.
curl_form() {
  local label="$1"
  shift
  curl -sS --fail --max-time "${request_seconds}" "$@" \
    -F "title=Holiday pictures" -F "note=<${scratch}/note.txt" \
    -F "picture=@${scratch}/upload.bin;filename=beach \"day one\".jpg;type=image/jpeg" \
    "${origin}/form" >"${scratch}/curl.actual" || fail "${label}: curl failed"
  same "${label}" curl.expected curl.actual
}
curl_form "h11: the server read curl's form of two fields and a file" --http1.1
curl_form "h2: the server read curl's form of two fields and a file" --http2-prior-knowledge

"${go_forms}" post "${origin}/form" "${scratch}/upload.bin" plain.jpg >"${scratch}/go.actual" ||
  fail "the Go peer's post failed"
same "the server read the form of Go's mime/multipart" go.expected go.actual

curl -sS --fail --max-time "${request_seconds}" --data-urlencode "album=Summer 2026 & more" \
  --data-urlencode "sum=1+1=2 at 100%" --data-urlencode "empty=" "${origin}/pairs" \
  >"${scratch}/pairs.actual" || fail "curl's post of pairs failed"
same "the server read curl's pairs" pairs.expected pairs.actual
"${go_forms}" pairs "${origin}/pairs" >"${scratch}/go_pairs.actual" || fail "the Go peer's pairs failed"
same "the server read the pairs of Go's net/url" go_pairs.expected go_pairs.actual

"${go_forms}" read-form "${origin}/form" >"${scratch}/written.actual" ||
  fail "Go's mime/multipart refused the form that the server wrote"
same "Go's mime/multipart read the form that the server wrote" written.expected written.actual
"${go_forms}" read-pairs "${origin}/pairs" >"${scratch}/written_pairs.actual" ||
  fail "Go's net/url refused the pairs that the server wrote"
same "Go's net/url read the pairs that the server wrote" written_pairs.expected written_pairs.actual

# status_of <body> <content type>: the status the server answers the body with.
status_of() {
  curl -sS --max-time "${request_seconds}" -o "${scratch}/answer" -w '%{http_code}' \
    --data-binary "@${scratch}/$1" -H "content-type: $2" "${origin}/form"
}
readonly form_type="multipart/form-data; boundary=b"
status="$(status_of accepted.body "${form_type}")" || fail "curl failed"
[[ "${status}" == 200 ]] || fail "a form written by hand got ${status}, not 200"
same "the server read a form written by hand" accepted.expected answer
for body in quoted_pair cut coded; do
  status="$(status_of "${body}.body" "${form_type}")" || fail "curl failed"
  [[ "${status}" == "${refused}" ]] || fail "the body ${body} got ${status}, not ${refused}"
done
status="$(status_of accepted.body "text/plain")" || fail "curl failed"
[[ "${status}" == "${refused}" ]] || fail "a body that is no form got ${status}, not ${refused}"
echo "forms_interop.sh: the server refused a quoted-pair, a cut body, a coded part and a body that is no form with ${refused}"

echo "forms_interop.sh: every form arrived as it was sent"
