#!/usr/bin/env bash
#
# Builds each project of examples/ as a user's project builds (decision 181). It runs in a scratch
# copy, with no `--fork`, so `zig build test` fetches colibri at the commit each build.zig.zon pins,
# and each other package at its own pin. It shows that each pin's URL and hash hold, and that each
# example builds and runs against the colibri it pins. `zig build examples` builds the same
# projects against this tree instead.
#
# Zig 0.16 keeps each package it fetched as `<hash>.tar.gz` under the global cache's `p/`, so the
# projects download each package once between them. It needs the network.
#
#   tools/examples_fetch_check.sh [project...]
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "${scratch}"' EXIT

# The harness first, then each example that build/examples.zig lists, or the projects named.
if (($# > 0)); then
  projects=("$@")
else
  mapfile -t listed < <(grep -o '\.name = "[a-z0-9_]*"' "${repository_root}/build/examples.zig" | cut -d '"' -f 2)
  projects=(harness "${listed[@]}")
fi

# A copy as a user has it: the projects and no package that a person's build fetched into one.
tar -C "${repository_root}" --exclude=zig-pkg -cf - examples | tar -C "${scratch}" -xf -

for project in "${projects[@]}"; do
  folder="${scratch}/examples/${project}"
  if [[ ! -f "${folder}/build.zig.zon" ]]; then
    echo "examples_fetch_check.sh: examples/${project} is no project" >&2
    exit 1
  fi
  if ! (cd "${folder}" && zig build test) >"${scratch}/${project}.log" 2>&1; then
    echo "examples_fetch_check.sh: examples/${project} failed as a user builds it:" >&2
    tail -20 "${scratch}/${project}.log" >&2
    exit 1
  fi
  pinned="$(grep -o 'c4milo/colibri#[0-9a-f]*' "${folder}/build.zig.zon" || echo "no colibri")"
  echo "examples_fetch_check.sh: examples/${project} fetched its packages and passed (${pinned})"
done
