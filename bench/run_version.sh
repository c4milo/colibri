# shellcheck shell=bash
#
# colibri's version at a checkout, for the report's header, which each chart names under its title
# (design §8 step 102). It is the release tag at the commit, or the latest tag before it and the
# count of commits after that tag, as `v0.26.3+4`. A checkout with no tag in its history, or with
# no history, names `unknown`, and bench/chart.py then takes the tag that `--release` names.
#
# bench/run.sh and bench/run_latency.sh source this file before they write machine.txt.

# Prints the version of the checkout at $1.
colibri_version() {
  local described
  if ! described="$(git -C "$1" describe --tags --match 'v[0-9]*' 2>/dev/null)"; then
    echo unknown
    return
  fi
  if [[ "$described" =~ ^(.*)-([0-9]+)-g[0-9a-f]+$ ]]; then
    described="${BASH_REMATCH[1]}+${BASH_REMATCH[2]}"
  fi
  echo "$described"
}
