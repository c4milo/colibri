# shellcheck shell=bash
#
# Whether colibri's server holds the TLS suite that bench/run.sh offers on this machine.
# bench/run.sh offers TLS_AES_256_GCM_SHA384 alone. On arm64, a session holds an AES suite only on
# a thread whose PSTATE.DIT is set (decision 175). stdx sets the bit where AT_HWCAP has HWCAP_DIT,
# or where MIDR_EL1 names a core on its list. The list holds the Neoverse N2 alone (stdx decision
# 40). A hypervisor may hide HWCAP_DIT, as GitHub's arm64 runners do. On another core, the server
# holds TLS_CHACHA20_POLY1305_SHA256 alone, and each TLS input fails after the builds.
#
# bench/run.sh sources this file, and calls check_timing before it builds the competitors.

# Starts the server at $1 once with the identity at $2, and reads the features its log names. On
# arm64, it stops the run when the server holds no AES suite, and prints the core's MIDR_EL1.
check_timing() {  # check_timing <server> <identity>
  [ "$(uname -m)" = aarch64 ] || return 0
  local log="$scratch/timing.server" features
  "$1" --port 0 --tls "$2" >"$log" 2>&1 &
  server_pid=$!
  if ! bash "$repository_root/tools/listening_port.sh" "$log" >/dev/null; then
    echo "run.sh: the server did not start with TLS" >&2
    exit 1
  fi
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
  features="$(sed -n 's/^http-server: cpu //p' "$log" | head -1)"
  # The server holds an AES suite where the core has AES and PMULL and the thread's timing is
  # data-independent (decision 175).
  if [[ "$features" == *"aes true,"* && "$features" == *"pmull true,"* && "$features" == *"timing true" ]]; then
    return 0
  fi
  local midr dit=no
  midr="$(cat /sys/devices/system/cpu/cpu0/regs/identification/midr_el1 2>/dev/null || echo unknown)"
  if grep -m1 '^Features' /proc/cpuinfo | grep -qw dit; then dit=yes; fi
  echo "run.sh: on this core the server holds TLS_CHACHA20_POLY1305_SHA256 alone, and the bench offers ${tls_suite} alone" >&2
  echo "run.sh: the server's features: ${features:-none}" >&2
  echo "run.sh: MIDR_EL1 ${midr}, model $(lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -1)" >&2
  echo "run.sh: the kernel's Features line names dit: ${dit}" >&2
  grep -m4 -E '^CPU (implementer|variant|part|revision)' /proc/cpuinfo >&2 || true
  exit 1
}
