# shellcheck shell=bash
#
# The hardware events that bench/run.sh counts beside the judge's six, from BENCH_EVENTS (design
# §8 step 139): l2d_cache_refill, for one. perf stat counts each in the same rounds as the judge's
# events, and bench/report.py gives each per unit, as it gives the others. The judge's verdict
# still reads the user instructions alone. The report also names the caches of the server's core,
# whose sizes tell the judge's processors apart.
#
# run.sh assigns the variables that this file reads, as run_h3.sh does. Check the files with
# `shellcheck bench/run.sh`.

# The events perf stat counts beside the judge's, joined by commas, or none.
extra_events=""

# An event is a lowercase name with an optional modifier, such as l2d_cache_refill:u, and the
# events are joined by commas, so no value reaches perf as an option of its own. perf stat counts
# them in a run of the judge's rounds alone: a profile, a filter, and the rate loads count nothing.
check_events() {
  local requested="${BENCH_EVENTS:-}"
  [ -z "$requested" ] && return 0
  if [[ ! "$requested" =~ ^[a-z0-9_]+(:[a-z]+)?(,[a-z0-9_]+(:[a-z]+)?)*$ ]]; then
    echo "run.sh: BENCH_EVENTS holds a name that perf does not take: $requested" >&2
    exit 2
  fi
  if [ "$mode" != judge ] || [ -n "$profile" ] || [ -n "$throughput" ] || [ -n "$latency" ]; then
    echo "run.sh: BENCH_EVENTS needs perf, and takes no --filter, --profile, --throughput or --latency" >&2
    exit 2
  fi
  extra_events="$requested"
}

# The lines this file adds to the report's machine: the events, when BENCH_EVENTS names any, and
# the caches of the server's core.
machine_events() {
  if [ -n "$extra_events" ]; then
    echo "events=$extra_events"
  fi
  echo "caches=$(server_caches)"
}

# The caches of the server's core, as sysfs names them, such as "L1d 64K, L1i 64K, L2 1024K", or
# "unknown" on a kernel that names none.
server_caches() {
  local index letter found=""
  for index in /sys/devices/system/cpu/cpu"$server_core"/cache/index*; do
    [ -r "$index/size" ] || continue
    case "$(cat "$index/type")" in
      Data) letter=d ;;
      Instruction) letter=i ;;
      *) letter="" ;;
    esac
    found+="${found:+, }L$(cat "$index/level")$letter $(cat "$index/size")"
  done
  echo "${found:-unknown}"
}
