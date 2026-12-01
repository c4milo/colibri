# shellcheck shell=bash
#
# The backend Rotor ran each colibri server on, for the report's header. A colibri server names it
# in the line it prints once its socket is bound, as `http-server: listening on port <port>, rotor
# backend io_uring`. On Linux Rotor runs io_uring, and epoll where the kernel refuses io_uring, as
# Docker's default seccomp profile does. So a reader takes each number with the backend it came
# from. A server of another project prints no backend, and the header names none for it. Neither
# does a UDP server of a colibri build before 59e3e13.
#
# bench/run.sh and bench/run_latency.sh source this file after they write machine.txt.

# Adds `rotor backend, <variant> <program>=<backend>` to machine.txt, the first time the variant's
# program names its backend in <log>. One process chooses its backend once, so its first line holds.
note_backend() {  # note_backend <variant> <log>
  local pattern='^[a-z-]*: listening on port [0-9]*, rotor backend [a-z_]*'
  local line key
  line="$(grep -o -m 1 "$pattern" "$2" 2>/dev/null || true)"
  if [ -z "$line" ]; then return 0; fi
  key="rotor backend, $1 ${line%%:*}"
  if grep -q -F "$key=" "$scratch/machine.txt"; then return 0; fi
  echo "$key=${line##* }" >>"$scratch/machine.txt"
}
