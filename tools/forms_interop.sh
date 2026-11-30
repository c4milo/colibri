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
#   6. `POST /small` takes 1,024 bytes of body (decision 178). A form within them is read, and
#      the form of 5,000 bytes gets 413, over h11 and over h2.
#   7. Over h3, the UDP server runs `h3 routes=forms`, the same routes. aioquic's client,
#      tools/quic_interop/form_upload.py, posts the file as a form: `/form` must report it, and
#      `/small` must answer 413.
#   8. `POST /fields` and `POST /fields-upload` name `.form` (decision 180), and report the
#      fields the router filled by name. curl posts pairs and parts to the first, over h11 and
#      over h2, and two fields and the file to the second, which reports the file that its
#      `on_file` got. Go's mime/multipart posts its form to the second. The first must answer a
#      file part and a form with no title with 400, and a body that is no form with 415.
# It needs curl with HTTP/2, go and python3, and the network once for aioquic, which
# tools/python_venv.sh installs into a cached virtual environment. It is not part of
# `zig build test`.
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
# The status of a form that the server refuses (RFC 9110 §15.5.1), of a body past the route's
# `request_body_max` (RFC 9110 §15.5.14), and of a body that is no form (RFC 9110 §15.5.16).
readonly refused=400
readonly too_large=413
readonly unsupported=415
# The test identity of the h3 server, the CA bundle aioquic judges it with, and aioquic's pin.
readonly identity="src/testing/testdata/identity"
readonly aioquic_version="1.3.0"
readonly venv="${XDG_CACHE_HOME:-$HOME/.cache}/colibri/aioquic-${aioquic_version}"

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
h3_pid=""
cleanup() {
  [[ -z "${server_pid}" ]] || kill "${server_pid}" 2>/dev/null || true
  [[ -z "${h3_pid}" ]] || kill "${h3_pid}" 2>/dev/null || true
  rm -rf "${scratch}"
}
trap cleanup EXIT

echo "forms_interop.sh: building the server and the Go peer"
zig build install -Drelease
(cd tools/forms_interop && go build -o "${scratch}/go_forms" go_forms.go)
tools/python_venv.sh "${venv}" aioquic "aioquic==${aioquic_version}"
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
write("h3.expected", "status 200\n" + line("file", "upload.bin", "application/octet-stream", upload))


def fields_report(field_title, field_note):
    return f"title={field_title}\nnote={field_note}\n"


write("fields_pairs.expected", fields_report("Holiday pictures & more", "1+1=2 at 100%"))
write("fields_parts.expected", fields_report("Holiday pictures", note.decode()))
file_line = "file " + line("picture", "beach %22day one%22.jpg", "image/jpeg", upload)
write("fields_upload.expected", fields_report("Holiday pictures", note.decode()) + file_line)
go_file_line = "file " + line("picture", "plain.jpg", "application/octet-stream", upload)
write("go_fields_upload.expected", "status 200\n" + fields_report("Holiday pictures", note.decode()) + go_file_line)
PYTHON

"${server}" --port 0 --routes forms >"${scratch}/server.log" 2>&1 &
server_pid="$!"
port="$(tools/listening_port.sh "${scratch}/server.log" "${start_seconds}")" || fail "the server did not start"
readonly origin="http://127.0.0.1:${port}"
mkdir -p "${scratch}/www"
zig-out/bin/quic-udp server 127.0.0.1 0 "${identity}" "${scratch}/www" h3 routes=forms >"${scratch}/h3.log" 2>&1 &
h3_pid="$!"
h3_port="$(tools/listening_port.sh "${scratch}/h3.log" "${start_seconds}")" || fail "the h3 server did not start"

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

# limited <label> <curl argument...>: a form within the limit of `/small` is read, and a longer
# one gets 413.
limited() {
  local label="$1" status
  shift
  status="$(curl -sS --max-time "${request_seconds}" "$@" -o "${scratch}/answer" -w '%{http_code}' \
    --data-binary "@${scratch}/accepted.body" -H "content-type: ${form_type}" "${origin}/small")" || fail "curl failed"
  [[ "${status}" == 200 ]] || fail "${label}: a form within the limit got ${status}, not 200"
  status="$(curl -sS --max-time "${request_seconds}" "$@" -o /dev/null -w '%{http_code}' \
    -F "picture=@${scratch}/upload.bin" "${origin}/small")" || fail "curl failed"
  [[ "${status}" == "${too_large}" ]] || fail "${label}: a form past the limit got ${status}, not ${too_large}"
  echo "forms_interop.sh: ${label}: the server read a form within a route's limit, and refused a longer one with ${too_large}"
}
limited h11 --http1.1
limited h2 --http2-prior-knowledge

# h3_post <path> <answer file>: aioquic posts the file as a form over h3.
h3_post() {
  timeout "${request_seconds}" "${venv}/bin/python" tools/quic_interop/form_upload.py 127.0.0.1 "${h3_port}" \
    "${identity}.bundle.pem" localhost "$1" "${scratch}/upload.bin" upload.bin >"${scratch}/$2" ||
    fail "h3: aioquic's post to $1 failed"
}
h3_post /form h3.actual
same "h3: the server read aioquic's form" h3.expected h3.actual
h3_post /small h3_small.actual
[[ "$(head -n 1 "${scratch}/h3_small.actual")" == "status ${too_large}" ]] ||
  fail "h3: a form past the limit got $(head -n 1 "${scratch}/h3_small.actual"), not ${too_large}"
echo "forms_interop.sh: h3: the server refused a form past a route's limit with ${too_large}"

# fields <label> <curl argument...>: the routes with `.form` fill their fields by name from pairs
# and from parts, report the file of a stream route, and refuse a body they do not take.
fields() {
  local label="$1" status
  shift
  curl -sS --fail --max-time "${request_seconds}" "$@" --data-urlencode "title=Holiday pictures & more" \
    --data-urlencode "note=1+1=2 at 100%" "${origin}/fields" >"${scratch}/fields_pairs.actual" || fail "${label}: curl failed"
  same "${label}: a route with .form filled its fields from curl's pairs" fields_pairs.expected fields_pairs.actual
  curl -sS --fail --max-time "${request_seconds}" "$@" -F "title=Holiday pictures" -F "note=<${scratch}/note.txt" \
    "${origin}/fields" >"${scratch}/fields_parts.actual" || fail "${label}: curl failed"
  same "${label}: a route with .form filled its fields from curl's parts" fields_parts.expected fields_parts.actual
  curl -sS --fail --max-time "${request_seconds}" "$@" -F "title=Holiday pictures" -F "note=<${scratch}/note.txt" \
    -F "picture=@${scratch}/upload.bin;filename=beach \"day one\".jpg;type=image/jpeg" \
    "${origin}/fields-upload" >"${scratch}/fields_upload.actual" || fail "${label}: curl failed"
  same "${label}: a stream route with .form got the fields, and the file in on_file" fields_upload.expected fields_upload.actual
  status="$(curl -sS --max-time "${request_seconds}" "$@" -o /dev/null -w '%{http_code}' \
    -F "title=t" -F "picture=@${scratch}/upload.bin" "${origin}/fields")" || fail "${label}: curl failed"
  [[ "${status}" == "${refused}" ]] || fail "${label}: a file part to a function route got ${status}, not ${refused}"
  status="$(curl -sS --max-time "${request_seconds}" "$@" -o /dev/null -w '%{http_code}' \
    --data-urlencode "note=x" "${origin}/fields")" || fail "${label}: curl failed"
  [[ "${status}" == "${refused}" ]] || fail "${label}: a form with no title got ${status}, not ${refused}"
  status="$(curl -sS --max-time "${request_seconds}" "$@" -o /dev/null -w '%{http_code}' \
    -H "content-type: text/plain" --data-binary "title=t" "${origin}/fields")" || fail "${label}: curl failed"
  [[ "${status}" == "${unsupported}" ]] || fail "${label}: a body that is no form got ${status}, not ${unsupported}"
  echo "forms_interop.sh: ${label}: a route with .form refused a file part and a missing field with ${refused}, and a body that is no form with ${unsupported}"
}
fields h11 --http1.1
fields h2 --http2-prior-knowledge
"${go_forms}" post "${origin}/fields-upload" "${scratch}/upload.bin" plain.jpg >"${scratch}/go_fields_upload.actual" ||
  fail "the Go peer's post to /fields-upload failed"
same "a stream route with .form read the form of Go's mime/multipart" go_fields_upload.expected go_fields_upload.actual

echo "forms_interop.sh: every form arrived as it was sent"
