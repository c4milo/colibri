#!/usr/bin/env bash
# Every check of this repository in one run, with a report: what .github/workflows/ci.yml runs on
# each push to main and on each pull request to main (docs/decisions.md entry 47 as amended on
# 2026-11-22), and what a person runs by hand to get the same answer. It runs every section even
# after one fails, so the report is whole, and exits non-zero when any section failed. The HTTP
# Garden and the QUIC Interop Runner run outside it, each in a job of its own that the workflow
# starts by hand and every Monday (entry 47 as amended). The TLA+ models and the seven trace checks
# run only with CI_TLA=all, and the nightly job of the workflow runs them (entries 47 and 67 as
# amended on 2026-11-05).
#
# The report separates two kinds of number. The counted costs and the simulator's checksums are
# exact: a change in one is a change in the code. The h2load throughput is indicative: a hosted
# runner pins no core and fixes no governor, which decision 33 requires of a published number, so
# it shows a large regression and proves nothing about a small one.
#
# Usage: [CI_TLA=all] tools/ci.sh [report.md]
set -uo pipefail

case "${CI_TLA:-}" in
  "" | all) ;;
  *)
    echo "ci.sh: CI_TLA is ${CI_TLA}, not all or empty" >&2
    exit 2
    ;;
esac

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly report="${1:-${repository_root}/ci-report.md}"
readonly scratch="$(mktemp -d)"
# The port the throughput run's server listens on, which the kernel chooses: no check binds a
# fixed port, so two runs on one machine do not collide
# (https://github.com/c4milo/colibri/issues/94).
h2load_port=""
readonly h2load_runs=5
readonly h2load_requests=200000
readonly h2load_clients=32
readonly h2load_streams=10
trap 'kill "${server_pid:-}" 2>/dev/null; rm -rf "${scratch}"' EXIT
cd "${repository_root}"

failed_sections=()

# minutes <seconds>: prints a wall time as minutes and seconds, such as 12:05.
minutes() {
  printf '%d:%02d' "$(($1 / 60))" "$(($1 % 60))"
}

# section <title> <command...>: runs the command, keeps its output, and writes the verdict and the
# wall time the command took.
section() {
  local title="$1"
  shift
  local log="${scratch}/section.log"
  local started="${SECONDS}"
  echo "ci.sh: ${title}"
  if "$@" >"${log}" 2>&1; then
    echo "| ${title} | passed | $(minutes $((SECONDS - started))) |" >>"${scratch}/verdicts"
  else
    echo "| ${title} | **failed** | $(minutes $((SECONDS - started))) |" >>"${scratch}/verdicts"
    failed_sections+=("${title}")
    {
      echo
      echo "### Failed: ${title}"
      echo
      # Zig names each failed or crashed test in an `error:` line, with its cause and stack after
      # it, and a lint rule or the compiler names a file, a line and a column before `error:`.
      # Zig indents the line of a failed test under its step, so the search allows leading space,
      # and a failed command or a check program writes `error:` with no test's name. With
      # --summary all, the step tree follows them, so the log's last lines lose them.
      local errors="^[[:space:]]*error: |^[[:space:]]*[^[:space:]|+][^:]*:[0-9]+:[0-9]+: error: "
      if grep -qE "${errors}" "${log}"; then
        echo '```text'
        grep -E -A8 "${errors}" "${log}" | head -120
        echo '```'
        echo
      fi
      # The step tree names each step that failed or crashed, and each command that failed. A
      # step that failed only because a step under it did says `transitive failure`.
      local steps="[0-9]+ (fail|crash)[,)]|[^e] failure$|^[[:space:]]*failed command: |Build Summary: "
      if grep -E "${steps}" "${log}" | grep -qv "transitive failure"; then
        echo '```text'
        grep -E "${steps}" "${log}" | grep -v "transitive failure" | head -40
        echo '```'
        echo
      fi
      echo '```text'
      tail -40 "${log}"
      echo '```'
    } >>"${scratch}/failures"
  fi
  cp "${log}" "${scratch}/last.log"
}

fenced() {
  echo '```text'
  cat
  echo '```'
}

machine() {
  echo "- Commit: \`$(git rev-parse HEAD)\`"
  echo "- Host: \`$(uname -srm)\`"
  if command -v lscpu >/dev/null 2>&1; then
    echo "- CPU: $(lscpu | sed -n 's/^Model name: *//p' | head -1), $(nproc) cores"
  else
    echo "- CPU: $(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
  fi
  echo "- Zig: $(zig version)"
}

simulator_checks() {
  local mode
  for mode in "" "-Drelease"; do
    for check in chunk connection tls h2-input qpack qpack-input h3 h3-long h3-trace h11-split \
      h11-connection h11-coding content-coding deadline h3-deadline endpoint; do
      zig build sim ${mode} -- "--${check}-check" 2>&1 | grep -E "^${check}:" || return 1
    done >"${scratch}/sim${mode}.txt"
  done
  # Non-negotiable 5: one seed replays byte-identically across build modes.
  diff "${scratch}/sim.txt" "${scratch}/sim-Drelease.txt" || return 1
  # The QUIC checks have no command line yet: their digests are pinned in their tests, so
  # passing in both modes is the same comparison the checks above make.
  zig build test-sim-run-quic && zig build test-sim-run-quic -Drelease
}

# One h2load run's requests per second, from the line "finished in 1.2s, 81234.56 req/s, ...".
# A run in which any request failed prints nothing, which fails the section.
h2load_once() {
  local output
  output="$(h2load -n "${h2load_requests}" -c "${h2load_clients}" -m "${h2load_streams}" \
    "http://127.0.0.1:${h2load_port}/" 2>&1)"
  grep -q "${h2load_requests} succeeded, 0 failed, 0 errored, 0 timeout" <<<"${output}" || return 1
  sed -n 's/^finished in .*, \([0-9.]*\) req\/s.*/\1/p' <<<"${output}"
}

throughput() {
  zig build install -Drelease || return 1
  zig-out/bin/http-server --port 0 2>"${scratch}/http-server.log" &
  server_pid=$!
  h2load_port="$(tools/listening_port.sh "${scratch}/http-server.log")" || return 1
  # Decision 83: the server runs on Rotor, whose backend on Linux is io_uring or, where the kernel
  # refuses it, epoll. The report names which one this number came from.
  local backend
  backend="$(grep -o "rotor backend [a-z_]*" "${scratch}/http-server.log" || echo "rotor backend unknown")"
  h2load_once >/dev/null # Warmup, discarded (decision 33).
  for _ in $(seq "${h2load_runs}"); do h2load_once; done | sort -n >"${scratch}/rates"
  kill "${server_pid}" 2>/dev/null
  [ "$(wc -l <"${scratch}/rates")" -eq "${h2load_runs}" ] || return 1
  echo "h2load -n ${h2load_requests} -c ${h2load_clients} -m ${h2load_streams}, ${h2load_runs} runs after one warmup, requests per second:"
  echo "median $(sed -n "$(((h2load_runs + 1) / 2))p" "${scratch}/rates"), lowest $(head -1 "${scratch}/rates"), highest $(tail -1 "${scratch}/rates")"
  echo "the server ran on ${backend}"
}

: >"${scratch}/verdicts"
: >"${scratch}/failures"

section "Format" zig build fmt
section "Lint and tests" zig build test --summary all
tests_line="$(grep -E "Build Summary" "${scratch}/last.log" | tail -1)"
# Decision 47 as amended: the tests in ReleaseSafe too, the mode colibri ships in.
section "Tests in ReleaseSafe" zig build test -Drelease --summary all
release_tests_line="$(grep -E "Build Summary" "${scratch}/last.log" | tail -1)"
# Decision 97 as amended for design §8 step 16e: the TLS tests pass a probe of the build target, so
# on a CPU model without the AES instructions no session's probe says `yes`, and each runs no AES
# instruction and ChaCha20 alone: x86-64's baseline, `x86_64`, or Arm's `generic`. Each
# architecture names its own models.
case "$(uname -m)" in
  x86_64 | amd64) cpu_without_aes=x86_64 ;;
  *) cpu_without_aes=generic ;;
esac
section "TLS tests on a CPU model without AES" zig build test-tls test-tls-keylog -Dcpu="${cpu_without_aes}" --summary all
# Decisions 96 and 181: every example project builds and runs, against this tree.
section "Examples" zig build examples
# Decision 181: each example fetches colibri at its pin, as a user's project does.
section "Examples as a user fetches them" tools/examples_fetch_check.sh
# Every Zig block in README.md and the docs is an excerpt of code that runs, and a project that
# depends on colibri builds and runs with the lines README.md shows.
section "Doc snippets" tools/doc_snippets.sh
section "A project that depends on colibri" tools/consumer_check.sh
section "Simulator checks, Debug and ReleaseSafe" simulator_checks
# chapulin comes from the package build.zig.zon pins (design §8 step 16a), so every run makes the
# TLS and QUIC handshakes: h2spec and the interop in both directions over TLS as well as
# cleartext, step 5's two handshakes against Go, and step 9e's QUIC checks.
section "The port helper every network check waits with" tools/listening_port_check.sh
section "The helper that keeps the aioquic environment whole" tools/python_venv_check.sh
section "h2spec, cleartext and TLS" tools/h2spec.sh --tls
h2spec_lines="$(grep -E "^h2spec.sh: [a-z]+: [0-9]+ passed" "${scratch}/last.log")"
# Design §8 step 12: h3spec against design §9's h3 server (decision 47 as amended). h3spec.sh
# prints the suite's count line twice, inside the suite's report and on its own, and uniq keeps
# one.
section "h3spec" tools/h3spec.sh
h3spec_lines="$(grep -E "^h3spec.sh: (running|ok)|^[0-9]+ examples?, [0-9]+ failures?$" "${scratch}/last.log" | uniq)"
section "Interop, client direction, cleartext and TLS" tools/h2_interop.sh --tls
interop_lines="$(grep -E "^h2_interop.sh: (go version|nghttpd|h2o version|over TLS|a refused handshake|every exchange)|^http-client:" "${scratch}/last.log")"
section "Interop, server direction, cleartext and TLS" tools/h2_server_interop.sh --tls
server_interop_lines="$(grep -E "^h2_server_interop.sh: (curl|nghttp|go|over TLS|a refused handshake|every request)" "${scratch}/last.log")"
# The same two directions over h11 (design §8 step 15d).
section "h11 interop, client direction, cleartext and TLS" tools/h11_interop.sh --tls
h11_interop_lines="$(grep -E "^h11_interop.sh: (go version|h2o version|over TLS|every exchange)" "${scratch}/last.log")"
section "h11 interop, server direction, cleartext and TLS" tools/h11_server_interop.sh --tls
h11_server_interop_lines="$(grep -E "^h11_server_interop.sh: (curl|go|over TLS|every request)" "${scratch}/last.log")"
# Decision 110: the test-only server's deadlines, over real sockets and on its loop's clock.
section "Deadlines of the test-only server" tools/deadlines.sh
deadline_lines="$(grep -E "^deadlines.sh: (an |every)" "${scratch}/last.log")"
# Decision 110 as amended: the same limits on the test-only h3 server, with aioquic as the slow
# peer (design §8 step 20c).
section "Deadlines of the test-only h3 server" tools/h3_deadlines.sh
deadline_lines="${deadline_lines}"$'\n'"$(grep -E "^slow_peer: " "${scratch}/last.log")"
# Design §8 step 81: responses of 4 MiB and request content of 32 MiB on 16 connections, over h11
# and h2, in cleartext and over TLS, each byte checked for its place.
section "Large transfers on 16 connections, cleartext and TLS" tools/large_transfers.sh
large_transfer_lines="$(grep -E "^large_transfers.sh: (h11|h2|every) " "${scratch}/last.log")"
# Design §8 step 82: forms against curl and Go's mime/multipart, read and written.
section "Forms against curl, Go and aioquic" tools/forms_interop.sh
forms_lines="$(grep -E "^forms_interop.sh: (h11|h2|h3|the server|Go's|every) " "${scratch}/last.log")"
# Design §8 step 82: forms with a file of 1 GiB and of 5 GiB, over h11, h2 and h3.
section "Uploads of 1 GiB and 5 GiB as a form's file" tools/large_uploads.sh
forms_lines="${forms_lines}"$'\n'"$(grep -E "^large_uploads.sh: (h11|h2|h3|every) " "${scratch}/last.log")"
# Decision 179 as amended: h2's windows at a round trip of 50 ms. curl's form, Go's post and the
# test-only client's fetches each move at least 10 MiB a second (design §8 step 84).
section "h2 windows at a round trip of 50 ms" tools/h2_windows.sh
window_lines="$(grep -E "^h2_windows.sh: (h2|every) " "${scratch}/last.log")"
# Design §8 step 127: WebSocket and permessage-deflate against Python's websockets, as a server and
# as a client, in cleartext and over TLS.
section "WebSocket against Python's websockets, cleartext and TLS" tools/websocket_interop.sh
websocket_lines="$(grep -E "^websocket_interop.sh: (cleartext|TLS|every) " "${scratch}/last.log")"
section "TLS handshake, colibri as client" tools/tls_handshake.sh
tls_lines="$(grep -E "^tls-handshake:|^tls_handshake: a refused handshake" "${scratch}/last.log")"
section "TLS handshake, colibri as server" tools/tls_accept.sh
tls_lines="${tls_lines}"$'\n'"$(grep -E "^tls-accept: complete|^tls-accept: records|^tls_client:|^tls_accept: a refused handshake" "${scratch}/last.log")"
# https://github.com/c4milo/colibri/issues/115: OpenSSL's client gets ML-KEM-1024 from colibri's
# servers over TCP and QUIC whenever it lists it, and its older groups still work.
section "TLS key exchange against OpenSSL, TCP and QUIC" tools/tls_openssl.sh
tls_lines="${tls_lines}"$'\n'"$(grep -E "^tls_openssl: (OpenSSL|tcp|quic)" "${scratch}/last.log")"
# Design §8 step 9e's QUIC checks: a colibri client and server over chapulin's QUIC object, in one
# process and over UDP, and colibri against aioquic.
section "QUIC handshake, colibri to colibri over chapulin" tools/quic_loopback.sh
quic_lines="$(grep -E "^quic-loopback:" "${scratch}/last.log")"
section "hq-interop over UDP, colibri to colibri over chapulin" tools/quic_udp.sh
quic_lines="${quic_lines}"$'\n'"$(grep -E "^quic-udp: (fetched|served)" "${scratch}/last.log")"
section "hq-interop over UDP, colibri against aioquic" tools/quic_aioquic.sh
quic_lines="${quic_lines}"$'\n'"$(grep -E "^quic_aioquic: " "${scratch}/last.log")"
# Design §8 step 17d: the client's pool mode fetches over h3 from aioquic and quic-go, and falls
# back to h2 against Go's server, which has no UDP.
section "Client pool, h3 from aioquic and quic-go, h2 fallback" tools/pool_interop.sh
quic_lines="${quic_lines}"$'\n'"$(grep -E "^pool_interop.sh: |^http-client: pool " "${scratch}/last.log")"
# Design §8 step 11: the QIF tools of design §9 against ls-qpack, through pylsqpack.
if command -v python3 >/dev/null 2>&1; then
  section "QIF interop, colibri against ls-qpack" tools/qif_interop.sh
  qif_lines="$(grep -E "^qif_interop: ok" "${scratch}/last.log")"
  # Design §8 step 13a: the verdicts of the judge's report on runs with a known cost.
  section "The judge's report, on synthetic runs" python3 bench/report.py --test
  section "The latency report, on synthetic runs" python3 bench/report_latency.py --test
  section "The bulk report, on synthetic runs" python3 bench/report_bulk.py --test
  section "The profile report, on synthetic stacks" python3 bench/report_profile.py --test
  # Design §8 step 135: the options that a profile and the WebSocket inputs run with.
  section "The options of a profile and of the WebSocket inputs" bash bench/run_options_test.sh
  section "The throughput report, on synthetic runs" python3 bench/report_throughput.py --test
  section "The WebSocket latency report, on synthetic runs" python3 bench/report_websocket_latency.py --test
  section "The README's charts, on synthetic reports" python3 bench/chart.py --test
  section "The release's charts and notes, on synthetic reports" python3 bench/chart_release.py --test
else
  qif_lines="No python3 on PATH, so this run made no QIF interop."
fi
# Design §8 step 128: the load of bench/run.sh --websocket, against the echo server of its tests.
section "The WebSocket load of the judge, on its own echo server" go -C bench/websocket/load test ./...
# Design §8 step 129 (decision 193): each case of a WebSocket echo at the instructions of one
# round, under cachegrind. bench/instructions.zon names x86-64 Linux, so the count runs where
# valgrind is on the path of such a host, and the workflow installs valgrind there. When a count
# moved, the section's log holds the counts as they stand, for a commit that says why they moved.
websocket_instructions() {
  zig build instructions && return 0
  cp bench/instructions.zon "${scratch}/instructions.zon"
  zig build instructions-rewrite >/dev/null 2>&1 && diff "${scratch}/instructions.zon" bench/instructions.zon
  cp "${scratch}/instructions.zon" bench/instructions.zon
  return 1
}
if command -v valgrind >/dev/null 2>&1 && [ "$(uname -sm)" = "Linux x86_64" ]; then
  section "Instructions of a WebSocket echo" websocket_instructions
  instructions_lines="$(grep -F "[instructions]" "${scratch}/last.log")"
else
  echo "ci.sh: instructions of a WebSocket echo skipped; the count needs valgrind on x86-64 Linux"
  echo "| Instructions of a WebSocket echo | skipped: no valgrind on x86-64 Linux | 0:00 |" >>"${scratch}/verdicts"
  instructions_lines="This run counted no instruction, because the count needs valgrind on x86-64 Linux."
fi
# Decision 67 as amended on 2026-11-05: the TLA+ specifications of spec/tla/, model-checked by TLC
# through pepegrillo, and the seven trace checks, only with CI_TLA=all. The nightly job of
# .github/workflows/ci.yml runs them every night.
if [ "${CI_TLA:-}" != "all" ]; then
  echo "ci.sh: TLA+ models and trace checks skipped; the nightly job runs them"
  echo "| TLA+ models and trace checks | skipped: the nightly job runs them | 0:00 |" >>"${scratch}/verdicts"
  tla_lines="This run checked no TLA+ model and ran no trace check, because CI_TLA is not all."
  tla_lines="${tla_lines}"$'\n'"The nightly job of .github/workflows/ci.yml runs them every night."
elif command -v java >/dev/null 2>&1; then
  section "TLA+ models" zig build tla
  tla_lines="$(grep -E "\[tla\]" "${scratch}/last.log")"
  # https://github.com/c4milo/colibri/issues/58: the h3 trace run's logs against the h3 model.
  section "h3 traces against the TLA+ model" tools/h3_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^h3_trace.sh: " "${scratch}/last.log")"
  # https://github.com/c4milo/colibri/issues/75: the h2 trace run's logs against the h2 model.
  section "h2 traces against the TLA+ model" tools/h2_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^h2_trace.sh: " "${scratch}/last.log")"
  # Decision 105: the client trace run's logs against the model of the client's exchanges.
  section "client traces against the TLA+ model" tools/client_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^client_trace.sh: " "${scratch}/last.log")"
  # Decision 125: the pool trace run's logs, from a pool of several h11 connections, against the
  # same model.
  section "pool traces against the TLA+ model" tools/pool_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^pool_trace.sh: " "${scratch}/last.log")"
  # https://github.com/c4milo/colibri/issues/86: the deadline trace run's logs against the model of
  # decision 110's deadlines.
  section "deadline traces against the TLA+ model" tools/deadline_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^deadline_trace.sh: " "${scratch}/last.log")"
  # Design §8 step 20d: the h3 deadline trace run's logs against the model of the h3 deadlines.
  section "h3 deadline traces against the TLA+ model" tools/h3_deadline_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^h3_deadline_trace.sh: " "${scratch}/last.log")"
  # https://github.com/c4milo/colibri/issues/79: the TCP trace run's logs, from the server and
  # client modules, against the h2 model.
  section "TCP traces against the TLA+ model" tools/tcp_trace.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^tcp_trace.sh: " "${scratch}/last.log")"
  # Design §8 step 112: random walks of the h11 server calls model, replayed against the code.
  section "h11 call walks against the TLA+ model" tools/h11_calls_replay.sh --nightly
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^h11_calls_replay.sh: " "${scratch}/last.log")"
  # Design §8 step 114: each hostile check from a first seed that the clock names. It needs no
  # TLC, and runs here because the nightly job is the one run that reads new seeds.
  section "hostile checks from new seeds" tools/hostile_seeds.sh
  tla_lines="${tla_lines}"$'\n'"$(grep -E "^hostile_seeds.sh: " "${scratch}/last.log")"
else
  # CI_TLA=all asks for every TLC check, so a run with no Java to start TLC fails.
  section "TLA+ models and trace checks" sh -c 'echo "CI_TLA is all, but no Java runtime is on PATH"; exit 1'
  tla_lines="CI_TLA is all, but no Java runtime is on PATH, so this run checked no TLA+ model."
fi
# Decision 77: the Lean proofs of spec/lean/, and the vectors the Zig tests read from them.
if command -v lake >/dev/null 2>&1 || [ -x "${HOME}/.elan/bin/lake" ]; then
  section "Lean proofs" zig build lean
  lean_lines="Every proof in spec/lean/ built, and the vector files match the proved definitions."
else
  lean_lines="No lake on PATH or in ~/.elan/bin, so this run built no Lean proof."
fi
# Decision 197: sapo's proofs of spec/sapo/ under CBMC. sapo's build takes cbmc from PATH, or
# fetches the bundle of an x86-64 or arm64 Linux host, or an arm64 macOS host.
section "sapo proofs" zig build verify
sapo_lines="$(grep -E "^sapo: " "${scratch}/last.log")"
# Each library module's share of lines that its tests run, under kcov 43, which runs on Linux alone.
if [ "$(uname -s)" = Linux ]; then
  section "Line coverage of the library modules" tools/line_coverage_check.sh
  coverage_lines="$(grep -F "[coverage]" "${scratch}/last.log")"
else
  echo "ci.sh: line coverage skipped; kcov runs on Linux alone"
  echo "| Line coverage of the library modules | skipped: kcov runs on Linux alone | 0:00 |" >>"${scratch}/verdicts"
  coverage_lines="This run counted no line, because kcov runs on Linux alone and this host runs $(uname -s)."
fi
if command -v h2load >/dev/null 2>&1; then
  section "Throughput, indicative" throughput
  throughput_lines="$(tail -3 "${scratch}/last.log")"
else
  throughput_lines="h2load is not installed, so this run measured nothing."
fi

{
  echo "# colibri checks"
  echo
  machine
  echo
  echo "| Section | Verdict | Wall time |"
  echo "|---|---|---|"
  cat "${scratch}/verdicts"
  echo
  echo "The whole run took $(minutes "${SECONDS}") of wall time, in minutes and seconds."
  echo
  echo "## Exact numbers"
  echo
  echo "A change in any of these is a change in the code."
  echo
  echo "Tests in Debug, then in ReleaseSafe:"
  echo
  printf '%s\n%s\n' "${tests_line}" "${release_tests_line}" | fenced
  echo
  echo "Simulator censuses, identical in Debug and ReleaseSafe:"
  echo
  {
    cat "${scratch}/sim.txt"
    # The QUIC checks' censuses are the ones their tests pin, read from the source.
    awk -F'[ =;]+' '/^pub const census_[a-z0-9]+_expected/ { sub(/census_/, "", $3); sub(/_expected:/, "", $3); gsub(/_/, "", $5); field[$3] = $5 }
      END { printf "packet: packets=%s octets=%s crc32=%s\n", field["packets"], field["octets"], field["crc32"] }' src/sim/packet_check.zig
    awk -F'[ =;]+' '/^pub const census_[a-z0-9]+_expected/ { sub(/census_/, "", $3); sub(/_expected:/, "", $3); gsub(/_/, "", $5); field[$3] = $5 }
      END { printf "network: sent=%s delivered=%s crc32=%s\n", field["sent"], field["delivered"], field["crc32"] }' src/sim/network_check.zig
  } | fenced
  echo
  echo "Counted cost of one request (\`src/sim/cost_check.zig\`):"
  echo
  awk '/^pub const [a-z_]+: Cost = /,/^};/' src/sim/cost_check.zig | fenced
  echo
  echo "Instructions of one round of each case of a WebSocket echo, under cachegrind, against"
  echo "\`bench/instructions.zon\` (\`zig build instructions\`, docs/design.md §8 step 129):"
  echo
  echo "${instructions_lines}" | fenced
  echo
  echo "## Line coverage"
  echo
  echo "The share of each library module's lines that the tests run, under kcov 43"
  echo "(\`tools/line_coverage_check.sh\`). Zig compiles only the functions that code references,"
  echo "so the share is of the lines that the tests compile."
  echo
  echo "${coverage_lines}" | fenced
  echo
  echo "## Conformance and interop"
  echo
  {
    echo "${h2spec_lines}"
    echo "${h3spec_lines}"
    echo "${interop_lines}"
    echo "${server_interop_lines}"
    echo "${h11_interop_lines}"
    echo "${h11_server_interop_lines}"
    echo "${deadline_lines}"
    echo "${large_transfer_lines}"
    echo "${forms_lines}"
    echo "${window_lines}"
    echo "${websocket_lines}"
  } | fenced
  echo
  echo "## TLS, both directions"
  echo
  echo "Design §8 step 5's two checks: colibri's chapulin-backed client against a Go server, and"
  echo "colibri's chapulin-backed server against a Go client (docs/decisions.md entry 10)."
  echo
  echo "${tls_lines}" | fenced
  echo
  echo "## QUIC over chapulin"
  echo
  echo "Design §8 step 9e's loopback check: a colibri client and a colibri server, each over one"
  echo "session of chapulin's \`TRANSPORT=quic-nonblocking ROLE=both\` object, finish a handshake"
  echo "and one stream."
  echo
  echo "${quic_lines}" | fenced
  echo
  echo "## QIF interop"
  echo
  echo "colibri's QIF tools and ls-qpack decode each other's files over the qpackers/qifs inputs"
  echo "(docs/design.md §8 step 11)."
  echo
  echo "${qif_lines}" | fenced
  echo
  echo "## TLA+ models"
  echo
  echo "Each configuration of spec/tla/ states whether TLC must find its properties holding or"
  echo "violated (docs/decisions.md entry 67). Each line that ends in \"behaviors of the model\""
  echo "counts the seeds of one trace run whose logs TLC found to be behaviors of its model. A run"
  echo "checks them only with CI_TLA=all, and the nightly job checks them every night (entry 67 as"
  echo "amended)."
  echo
  echo "${tla_lines}" | fenced
  echo
  echo "## Lean proofs"
  echo
  echo "spec/lean/ built by lake, and the vector files of src/qpack/ checked against the proved"
  echo "definitions (docs/decisions.md entry 77)."
  echo
  echo "${lean_lines}" | fenced
  echo
  echo "## sapo proofs"
  echo
  echo "Each proof of spec/sapo/, which CBMC checks for every value of its inputs, up to the bounds"
  echo "of its loops (docs/decisions.md entry 197)."
  echo
  echo "${sapo_lines}" | fenced
  echo
  echo "## Throughput, indicative"
  echo
  echo "From a machine that pins no core and fixes no governor, so it shows a large regression"
  echo "and proves nothing about a small one (docs/decisions.md entries 33 and 47)."
  echo
  echo "${throughput_lines}" | fenced
  cat "${scratch}/failures"
} >"${report}"

echo "ci.sh: report written to ${report}"
if [ "${#failed_sections[@]}" -gt 0 ]; then
  echo "ci.sh: failed: ${failed_sections[*]}" >&2
  exit 1
fi
