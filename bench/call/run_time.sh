#!/usr/bin/env bash
#
# The instructions of one h11 request through `server.Engine` and `server.Router` (design §8 step
# 104). It builds bench/call/call.zig in ReleaseSafe for Linux on the host's architecture, from a
# copy of bench/call/ in the .zig-cache of a tree. Then it runs the probe under callgrind in the
# container that bench/router/valgrind.Dockerfile builds. For each input it prints the input and
# the instructions of one request: callgrind's count for <count> requests less its count for
# none, divided by <count>, then the remainder. callgrind's output of each input's counted run
# stays in the copy as callgrind.<input>.out, for callgrind_annotate.
#
#   bench/call/run_time.sh [--tree <tree>] [count]
#
# The tree is this checkout unless --tree names another. The count is 20000 by default. It needs
# Zig and Docker. Its numbers are a laptop's and are never published (decision 32).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly here
readonly inputs="wrk get post"
if [ "${1:-}" = "inside" ]; then
  # In the container: inside <probe> <count> <output directory>.
  probe="$2"
  count="$3"
  output="$4"
  instructions() {
    local out="$1"
    shift
    valgrind --tool=callgrind --callgrind-out-file="${out}" "$@" 2>&1 |
      sed -n 's/.*Collected : \([0-9]*\).*/\1/p'
  }
  for input in ${inputs}; do
    none="$(instructions /dev/null "${probe}" "${input}" 0)"
    all="$(instructions "${output}/callgrind.${input}.out" "${probe}" "${input}" "${count}")"
    echo "${input} $(((all - none) / count)) $(((all - none) % count))"
  done
  exit 0
fi

tree="$(cd "${here}/../.." && pwd)"
if [ "${1:-}" = "--tree" ]; then
  tree="$(cd "$2" && pwd)"
  shift 2
fi
count="${1:-20000}"
case "$(uname -m)" in
  arm64 | aarch64) arch=aarch64 ;;
  x86_64 | amd64) arch=x86_64 ;;
  *) echo "run_time.sh: no Linux target for $(uname -m)" >&2; exit 1 ;;
esac

readonly probe="${tree}/.zig-cache/bench-call"
mkdir -p "${probe}"
cp "${here}"/*.zig "${here}/build.zig.zon" "${here}/run_time.sh" "${probe}/"
(cd "${probe}" && zig build probe -Dtarget="${arch}-linux")
readonly image=colibri-bench-router-valgrind
docker build --quiet -t "${image}" -f "${here}/../router/valgrind.Dockerfile" "${here}/../router" >/dev/null
docker run --rm -v "${probe}:/probe" "${image}" /probe/run_time.sh inside /probe/zig-out/bin/probe "${count}" /probe
