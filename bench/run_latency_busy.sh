# shellcheck shell=bash
#
# The counts of bench/run_latency.sh that say which side of a load was the limit (design §8 step
# 13s): how long the threads of a process ran, how long its cores were busy, and the UDP datagrams
# the kernel took in, sent and dropped.
# run_latency.sh sources this file. Check the two files with `shellcheck -x bench/run_latency.sh`.

# Each thread of <pid>, one line each: its number and the nanoseconds it has run, from the first
# field of its schedstat. A thread that ends as the loop reads it is left out.
thread_nanoseconds() {  # thread_nanoseconds <pid>
  local stat ns rest thread
  for stat in /proc/"$1"/task/*/schedstat; do
    { read -r ns rest <"$stat"; } 2>/dev/null || continue
    thread="${stat%/schedstat}"
    echo "${thread##*/} $ns"
  done
}

# The ticks <cores>, a list such as 2,3, spent busy and in all since the kernel started, from
# /proc/stat, on one line: busy, then all. Busy is every field but idle and iowait. So it holds the
# time the cores spent on interrupts, which a kernel built with IRQ_TIME_ACCOUNTING counts in no
# thread's run time (design §8 step 13f.8).
core_ticks() {  # core_ticks <cores>
  awk -v cores="$1" '
    BEGIN { count = split(cores, list, ","); for (i = 1; i <= count; i++) named["cpu" list[i]] = 1 }
    $1 in named { for (i = 2; i <= 9; i++) all += $i; busy += $2 + $3 + $4 + $7 + $8 + $9 }
    END { print busy + 0, all + 0 }' /proc/stat
}

# What had run at one <moment> of a load, before or after its middle: each thread of the server
# and of oha, and the ticks of the server's core and of oha's cores, as core_ticks counts them.
busy_counts() {  # busy_counts <moment> <server pid> <oha pid> <server core> <oha's cores>
  thread_nanoseconds "$2" | sed "s/^/server_$1 /"
  thread_nanoseconds "$3" | sed "s/^/oha_$1 /"
  echo "cores_$1 server $(core_ticks "$4")"
  echo "cores_$1 oha $(core_ticks "$5")"
}

# The UDP datagrams of every socket since the kernel started, from /proc/net/snmp, on one line:
# those it took in, those it sent, and those it dropped. The drops are InErrors, which counts the
# drops of a full receive buffer, and SndbufErrors. A send of segments counts once, as one send.
udp_counts() {
  awk '$1 == "Udp:" && !named { for (i = 2; i <= NF; i++) column[$i] = i; named = 1; next }
    $1 == "Udp:" { print $column["InDatagrams"], $column["OutDatagrams"], $column["InErrors"] + $column["SndbufErrors"] }' /proc/net/snmp
}
