# Design §8 step 135: the test server reads 64 KiB at once, a response gives room in its connection's output, and a tunnel whose response waits reads no byte, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 195](../../decisions/0195-a-response-gives-room-in-its-connections-output.md)).
Step 132 left colibri behind uWebSockets at 16 KiB: it ran 1.14 of its instructions and 1.73 of
its cycles for a message, and echoed half of its messages a second. On 2026-12-20 the owner
chose a read of 64 KiB first, and then the removal of h11's copy, and allowed that step to
change public names of `h11` and of `server`.

## Goal

The server runs fewer instructions and fewer cycles for one echoed binary message of 16 KiB.
It runs no more for a message of 64 bytes and for a compressed one of 1 KiB, and no h11 or h2
input loses.

## What the judge found before

Step 132's runs measured commit `8d57cfea`, on a Neoverse-N2.

- Run 50604091533: colibri ran 49,950 and 50,371 instructions for an echo of 16 KiB, and 40,274
  and 39,380 cycles. uWebSockets ran 43,848 and 43,912 instructions, and 23,264 and 22,587
  cycles.
- Run 50604082154: colibri echoed 73,849 and 76,607 messages of 16 KiB a second, 0.51 and 0.52
  of uWebSockets' 145,159 and 147,670.

## The changes

### 1. The test server reads 64 KiB at once

Commit `3611c17d`. `read_buffer_len` of `src/testing/constants.zig` was 16,393 bytes, so a
connection read 16,645 bytes at once, `wire_read_len`. A client's frame of 16 KiB is 16,392
bytes with its header, so a read cut each message in two, and the route placed each half by
itself.

- `read_buffer_len` is 65,536 bytes, the MTU of Linux's loopback. A read holds three such
  frames whole, 49,176 bytes, and 16,360 bytes of a fourth.
- Each connection of the test server holds 48,891 bytes more. The value is one of
  `src/testing/`, and no limit of a library module changes.
- Step 132's record gave the frame as 16,398 bytes. A length of 16,384 takes the 16-bit form
  (RFC 6455 §5.2), so the header is 8 bytes, and that record now says 16,392.

### 2. A profile samples the WebSocket inputs

Commit `ff1301c5`. The judge counts a server's cycles and cannot say where they go, and
`bench/run.sh` refused `--profile` with `--websocket`.

- `bench/run.sh --websocket --profile` samples the server under each WebSocket input, and with
  `--competitors` each alternative under the same input. `bench.yml` takes the same inputs.
- Each section of the report gives the share of its samples that the kernel took.
- `bench/run_options_test.sh` calls the two option checks with no perf, and `tools/ci.sh` runs
  it.

### 3. `Response.place` and `Response.placed`

Decision 195 holds the choices. h11 copied each byte of a response's content from the
response's memory into the connection's output, the bytes that the socket sends.

- `server.Response.place(len_min)` gives the free part of that output, whole, when it holds
  `len_min` bytes or more. `Response.placed(len)` counts the first `len` bytes of it as content.
  The engine sends them from where they lie.
- The response gives room once its head went out, while it is open, with no middleware around
  its body and with no byte in the writer or waiting for the engine. So the bytes placed leave
  after each byte written before them.
- The connection gives room to an uncoded response over HTTP/1.1 whose content is not chunked.
  Chunked content, a coded response, a response to HEAD and each response over h2 or h3 get
  null. Their bytes go through `body` as before.
- Null is no failure. A program that places bytes keeps the path through `body`.

Where the code lies:

| File | What it holds |
|---|---|
| `src/server/response/response.zig` | `place` and `placed`, and `place_len`, the room that is out |
| `src/server/response/response_internal.zig` | `places`, which says whether the response may give room |
| `src/server/response/response_sink.zig`, new | The engine's calls that a response makes, moved out of `response_internal.zig` for length, with two more |
| `src/server/engine/engine_state_response.zig`, new | The state's answers to a response: `held_len` and `wait_release`, moved out of `engine_state.zig` for length, and `place_body` and `placed_body` |
| `src/server/connection/connection.zig` | `place_body` and `placed_body`, which refuse a connection that closed or failed |
| `src/server/connection/connection_h11.zig` | `body_room` and `body_placed`, which hold the rules of h11's content, and refuse h2 and a coded response by them |

### 4. The echo route writes a run's whole messages into the room

`src/testing/server/server_websocket.zig` unmasked each whole message into the response's
memory. It now asks the response for the room once in a run of a tunnel's bytes.

- `echo_room` gives the place of the next echo: in the room while the room holds it, and else in
  the writer's memory. `take_message` unmasks the message there, behind the header that
  `write_data_header` wrote.
- `count_direct` counts the room's echoes once: at the end of the run, or before the first byte
  that goes through the writer.
- A response that refuses is not asked again in the same run. A run of messages of 64 bytes
  then costs one call that refuses, and no more.
- A message that the end of a run cuts, a Pong, a Close frame and a compressed echo go through
  the writer, as before.
- The tunnel's state and these two functions moved to `server_websocket_tunnel.zig`, which
  keeps each file under 500 lines.

The first form of `place` gave room for one message, so the route called `place` and `placed`
for each. Under callgrind an echo of 64 bytes then ran 1,053 to 1,064 instructions, where it
ran 690. That form is gone.

## The public names

`server.Response` gains `place` and `placed`. No name of `h11` changes, and none of `websocket`.
`server.Connection` gains `place_body` and `placed_body`, and the root does not export that
type (decision 121). No value of a `constants_limits.zig` changes.

`docs/usage.md` shows the two calls in the response's table and under it, and names the route's
`echo_room` and `count_direct` as the example. No project of `examples/` places bytes: the
WebSocket example echoes through `body`.

## Where the cost was

### What callgrind counted

callgrind counted the test server under the benchmark's loads, as in step 132: the same
wrapper, the epoll backend, x86-64-v3, on the machine of "Checks met". Instructions a message,
three runs of each build. The first row is of the runs that commit `3611c17d` records, and the
runs of the other two were taken in turns:

| Build | 16 KiB | 64 bytes | Compressed 1 KiB |
|---|---|---|---|
| Step 132, `34ce7b72` | 10,961 to 10,975 | 689 to 702 | 66,025 to 66,032 |
| With the read of 64 KiB, `3611c17d` | 6,352 to 6,525 | 688 to 715 | 66,014 to 66,031 |
| This step's tree | 5,737 to 5,810 | 681 to 693 | 66,022 to 66,029 |

- **The read of 64 KiB: 40% fewer at 16 KiB.** A whole message goes through `take_message`
  once, where two halves went through `receive_into` and the tunnel's state.
- **The room: 9% to 12% fewer at 16 KiB.** `memcpy` ran 6.60 million instructions of the
  counted load before, and 3.20 to 4.01 million with the room. `frame.mask_copy` runs 5.30 to
  5.32 million in both.
- **64 bytes and compressed 1 KiB: within the spread of two runs.** An echo of 64 bytes saves a
  copy of 66 bytes, and a compressed echo never asks for room.

### What the sends hold

`strace` counted the reads and the sends of both builds under the load of 16 KiB, with the
epoll backend, which makes one system call for each.

- The load keeps 4 messages on their way on each connection, and sends 4,000. The build of
  change 1 read three frames, 49,176 bytes, in 1,297 of its 1,396 calls to read, and a build
  with the room in 1,137 of 1,615.
- The first sent 49,161 bytes in 1,326 of its 1,360 sends, and the second in 1,286 of 1,444.
  That is the whole of `server.constants.limits.output_len`. Three echoes are 49,164 bytes, 3
  more.
- So each send ends 3 bytes or more short of an echo's end, and the next send starts with
  them. The room holds two echoes of a read's three, and the third goes through the writer.

### What the profile found

Run 50627531661 sampled colibri and each alternative under the three loads, commit `ff1301c5`,
both jobs on a Neoverse-N2. A profile is no measurement, and this record gives no number of
it (docs/performance.md).

- **The kernel takes most of both servers' samples at 16 KiB,** and a larger share of
  uWebSockets' than of colibri's.
- **colibri's samples in the kernel's send path outnumber uWebSockets'.** Three places hold
  most of the difference. The first is the wake-up of the load's reader, under
  `sock_def_readable`. The second is the copy from the server's memory,
  `__arch_copy_from_user`. The third is the work for the peer's acknowledgements.
- **colibri's receive path takes fewer samples than uWebSockets'.**
- **In colibri's own code, `frame.mask_copy` comes first and `memcpy` second.** The second is
  h11's copy. The engine's and the router's work for each event comes after them, spread over
  many functions.
- **uWebSockets' own samples lie in one function of its own and in libc.**

The judge's counts agree with it. After change 1 colibri runs 31,506 instructions and 30,431
cycles for a message of 16 KiB, in run 50626157235. uWebSockets ran 43,848 and 23,264 in run
50604091533, on the same CPU model. So colibri runs 0.72 of its instructions and 1.31 of its
cycles: the instructions do not hold the gap.

## What the judge found for the read of 64 KiB

Four runs of `bench.yml` measured change 1 against `34ce7b72`, the head of `main`, each with
five counted rounds in each of two jobs on `ubuntu-24.04-arm`. A job checks out the branch's
head when it starts. `ff1301c5` was pushed while some waited, so those jobs measured it. It
changes no file under `src/`, so both commits build the same server.

### The change against `main`

Run 50626157235 ran the WebSocket inputs, both jobs on `3611c17d`, on a Neoverse-N2.

| Load | Job | Change / base | Noise | Verdict | Instructions, base | Change | Cycles, base | Change |
|---|---|---|---|---|---|---|---|---|
| 64 bytes | 1 | 1.0033 | 0.80% | within the noise | 2,164.2 | 2,171.4 | 1,406.6 | 1,408.5 |
| 64 bytes | 2 | 1.0018 | 0.52% | within the noise | 2,168.2 | 2,172.1 | 1,410.3 | 1,413.9 |
| 16 KiB | 1 | 0.6276 | 2.38% | wins | 50,201.4 | 31,506.0 | 42,490.0 | 30,431.0 |
| 16 KiB | 2 | 0.6272 | 1.61% | wins | 50,250.5 | 31,515.2 | 44,940.9 | 30,985.7 |
| Compressed 1 KiB | 1 | 1.0000 | 0.50% | within the noise | 61,498.4 | 61,500.5 | 20,209.2 | 20,280.4 |
| Compressed 1 KiB | 2 | 1.0000 | 0.50% | within the noise | 61,503.7 | 61,501.6 | 21,115.8 | 20,392.7 |

- **16 KiB: 37% fewer instructions,** in both jobs, and 28% and 31% fewer cycles. The server's
  own instructions fall from 12,946 and 12,955 to 8,746 and 8,746.
- **16 KiB: half the system calls,** 0.064 a message where the base made 0.127.
- **64 bytes and compressed 1 KiB: within the noise.**

### The other inputs

| Run | Inputs | Job 1 | Job 2 |
|---|---|---|---|
| 50626167961 | h2 | `3611c17d`, Neoverse-N2 | `ff1301c5`, Neoverse-N2 |
| 50626178728 | h11 and h2 | `ff1301c5`, Neoverse-V3 | `ff1301c5`, Neoverse-N2 |

- **Each h11 input is within the noise,** by all instructions and by the server's own, in both
  jobs.
- **Each h2 input but one is within the noise,** in all four jobs.
- **`h2-routes-post-late-many` wins:** 0.7962 and 0.8019 in the first run, and 0.7483 and
  0.7987 in the second. Its requests carry content that arrives late, and a longer read takes
  more of it at once.
- No input loses.

### colibri against the other servers, by messages a second

Run 50626189355 loaded each server at full speed for 10 seconds a round, both jobs on
`ff1301c5`, on a Neoverse-N2. Messages a second, the median of the rounds with their spread:

| Load | Server | Job 1 | Job 2 |
|---|---|---|---|
| 64 bytes | colibri | 2,502,603 (1.59%) | 2,477,563 (1.13%) |
| 64 bytes | uWebSockets | 2,509,330 (1.22%), the load the limit | 2,489,077 (1.24%), the load the limit |
| 64 bytes | tokio-tungstenite | 222,097 (1.72%) | 221,366 (2.85%) |
| 64 bytes | gorilla | 202,079 (1.31%) | 204,867 (2.34%) |
| 64 bytes | ws | 80,136 (4.75%) | 82,344 (13.83%) |
| 16 KiB | colibri | 121,710 (4.44%) | 113,375 (3.71%) |
| 16 KiB | uWebSockets | 145,106 (6.20%) | 145,446 (4.87%) |
| 16 KiB | tokio-tungstenite | 97,312 (4.54%) | 93,851 (4.80%) |
| 16 KiB | gorilla | 50,251 (4.05%) | 49,321 (2.93%) |
| 16 KiB | ws | 41,828 (9.68%) | 40,765 (5.63%) |
| Compressed 1 KiB | colibri | 168,053 (8.35%) | 165,883 (7.55%) |
| Compressed 1 KiB | uWebSockets | 143,402 (1.23%) | 142,642 (1.18%) |
| Compressed 1 KiB | gorilla | 78,903 (2.78%) | 80,128 (2.89%) |
| Compressed 1 KiB | ws | 10,422 (7.27%) | 9,426 (4.91%) |

- **16 KiB: colibri echoes 0.84 and 0.78 of uWebSockets' messages,** where step 132's run gave
  0.51 and 0.52. It now echoes more of them than tokio-tungstenite, 1.25 and 1.21.
- **64 bytes: colibri echoes 1.00 of uWebSockets' messages,** in both jobs. uWebSockets ran
  0.94 and 0.95 of its core, so the load was its limit, and it serves at least that rate.
- **Compressed 1 KiB: colibri echoes 1.17 and 1.16 of uWebSockets' messages.**

## What the judge found for the room

Five runs of `bench.yml` measured commit `cb89100e`, which holds changes 3 and 4, each with five
counted rounds in each of two jobs on `ubuntu-24.04-arm`.

### The change against the read of 64 KiB

Run 50640050723 ran the WebSocket inputs with `ff1301c5` as the base, both jobs on a
Neoverse-V3. The ratio is of all instructions a message.

| Load | Job | Change / base | Noise | Verdict | Own instructions, base | Change | Cycles, base | Change |
|---|---|---|---|---|---|---|---|---|
| 64 bytes | 1 | 0.9846 | 2.07% | within the noise | 678.3 | 653.4 | 981.6 | 997.6 |
| 64 bytes | 2 | 0.9909 | 1.63% | within the noise | 674.1 | 652.4 | 1,031.1 | 1,040.3 |
| 16 KiB | 1 | 0.9200 | 0.82% | wins | 9,071.8 | 6,616.1 | 13,493.6 | 12,148.5 |
| 16 KiB | 2 | 0.9275 | 3.85% | wins | 9,085.1 | 6,743.4 | 14,028.8 | 12,815.8 |
| Compressed 1 KiB | 1 | 1.0003 | 0.50% | within the noise | 60,058.7 | 60,077.3 | 16,541.6 | 16,617.8 |
| Compressed 1 KiB | 2 | 1.0004 | 0.50% | within the noise | 60,058.7 | 60,077.3 | 16,671.6 | 17,524.4 |

- **16 KiB: 8% and 7% fewer instructions,** and 27% and 26% fewer of the server's own. The
  cycles fall by 10% and 9%.
- **64 bytes: within the noise.** The server's own instructions fall by 3.7% and 3.2%.
- **Compressed 1 KiB: within the noise.** A message costs 18.6 instructions more, 0.03%: the
  route looks for a room's echoes to count, and finds none.

### The other inputs

Runs 50640065799 and 50640058189 ran the h11 and the h2 inputs with `ff1301c5` as the base, all
four jobs on a Neoverse-N2. Each h11 input is within the noise, by all instructions and by the
server's own. Each h2 input is within the noise in all four jobs. No input loses.

### colibri against the other servers, by instructions

Run 50640080713 counted each server. Its first job ran on a Neoverse-N2 and its second on a
Neoverse-V3. Instructions, the server's own instructions and cycles a message, the first job's
value and then the second's:

| Load | Server | Instructions | Own instructions | Cycles |
|---|---|---|---|---|
| 64 bytes | colibri | 2,160.4, 2,166.1 | 654.7, 656.4 | 1,418.9, 1,016.0 |
| 64 bytes | uWebSockets | 2,048.6, 2,053.9 | 546.8, 549.5 | 1,312.3, 1,003.6 |
| 16 KiB | colibri | 29,306.0, 29,238.4 | 6,428.9, 6,545.7 | 24,626.3, 11,779.0 |
| 16 KiB | uWebSockets | 43,842.5, 44,926.6 | 9,440.0, 9,436.5 | 23,955.2, 18,704.9 |
| 16 KiB | tokio-tungstenite | 47,779.5, 47,674.9 | 12,507.0, 12,427.6 | 36,375.8, 20,334.5 |
| Compressed 1 KiB | colibri | 61,518.0, 61,717.2 | 59,871.5, 60,077.3 | 21,976.6, 17,410.1 |
| Compressed 1 KiB | uWebSockets | 72,952.3, 72,931.9 | 71,243.7, 71,243.7 | 23,692.3, 19,563.3 |

- **16 KiB: colibri runs 0.67 and 0.65 of uWebSockets' instructions,** where step 132's run
  gave 1.14 and 1.15.
- **16 KiB on the Neoverse-N2: colibri runs 1.03 of uWebSockets' cycles,** where step 132's run
  gave 1.73 and 1.74. The run of change 1 counted 30,431 and 30,986 cycles on that CPU model,
  and this one counts 24,626.
- **16 KiB on the Neoverse-V3: colibri runs 0.63 of uWebSockets' cycles.** colibri's cycles
  halve from one CPU model to the other, with the same instructions. uWebSockets' fall by a
  fifth.
- **64 bytes: colibri runs 1.05 of uWebSockets' instructions,** as in step 132.
- **Compressed 1 KiB: colibri runs 0.84 and 0.85 of uWebSockets' instructions.**

### colibri against the other servers, by messages a second

Run 50640073458 loaded each server at full speed for 10 seconds a round, both jobs on a
Neoverse-N2. Messages a second, the median of the rounds with their spread:

| Load | Server | Job 1 | Job 2 |
|---|---|---|---|
| 64 bytes | colibri | 2,436,291 (3.38%) | 2,450,112 (1.27%) |
| 64 bytes | uWebSockets | 2,450,685 (1.01%) | 2,470,267 (1.06%) |
| 64 bytes | tokio-tungstenite | 216,889 (0.90%) | 221,266 (1.26%) |
| 64 bytes | gorilla | 198,508 (0.85%) | 203,011 (2.03%) |
| 64 bytes | ws | 79,586 (5.20%) | 78,220 (5.38%) |
| 16 KiB | colibri | 141,410 (5.41%) | 135,629 (1.72%) |
| 16 KiB | uWebSockets | 147,042 (3.47%) | 141,744 (2.60%) |
| 16 KiB | tokio-tungstenite | 94,936 (2.94%) | 92,400 (2.69%) |
| 16 KiB | gorilla | 47,009 (4.13%) | 46,741 (3.06%) |
| 16 KiB | ws | 39,273 (8.04%) | 38,700 (8.68%) |
| Compressed 1 KiB | colibri | 155,715 (8.70%) | 167,640 (3.40%) |
| Compressed 1 KiB | uWebSockets | 143,203 (0.63%) | 141,549 (1.02%) |
| Compressed 1 KiB | gorilla | 78,191 (1.56%) | 77,400 (3.70%) |
| Compressed 1 KiB | ws | 9,381 (6.02%) | 9,341 (3.07%) |

- **16 KiB: colibri echoes 0.96 of uWebSockets' messages,** in both jobs. The run of change 1
  gave 0.84 and 0.78, and step 132's 0.51 and 0.52.
- **64 bytes: colibri echoes 0.99 of uWebSockets' messages,** in both jobs. uWebSockets ran
  0.96 and 0.95 of its core, and colibri 0.99.
- **Compressed 1 KiB: colibri echoes 1.09 and 1.18 of uWebSockets' messages.**
- No job of this run ran on a Neoverse-V3, so no run gives the messages a second there.

By these runs the goal is met. An echo of 16 KiB runs fewer instructions and fewer cycles in
both jobs, for the read and for the room. An echo of 64 bytes and a compressed one stay within
the noise, and no h11 or h2 input loses. On the Neoverse-N2 uWebSockets still echoes 4% to 5%
more messages of 16 KiB a second. The judge's latency run then failed, and the read of 64 KiB
needed the hold below. With the hold, the latency run passed.

## The hold that the read of 64 KiB needed

The judge's latency run of the WebSocket inputs with the other servers, run 50640087902,
measured `cb89100e`. Its first job ran each of its rounds. Its second job failed in round 3: at
80,000 messages a second the ladder of `websocket-large-many` read `connection reset by peer`,
and the server's log ended with eight lines `websocket echo clean=false code=0 failure=none`.
The server had closed each tunnel with no Close frame.
[Decision 196](../../decisions/0196-a-tunnel-whose-response-waits-reads-no-byte.md) holds the
fault and the rule that ends it.

### What ran on this machine

The ladder of `websocket-large-many`, as `bench/run_websocket_rates.sh` writes it: 8
connections, 64 messages on their way on each, the rates from 2,000 to 80,000 a second, and the
server's log. The server ran on core 0, and the load's two threads on cores 2 and 3. Each rate
lasted 2 seconds, where the judge's last 5. Each server was built fresh from its commit with
`zig build http-server -Drelease -Dcpu=x86_64_v3`.

| Build | Ladders that reached 80,000 a second | Ladders that failed |
| --- | ---: | ---: |
| `34ce7b72`, the read of 16,393 bytes | 5 | 0 |
| `3611c17d`, the read of 64 KiB | 0 | 5 |
| `16c0dc75`, the read of 64 KiB and the room | 0 | 5 |
| The hold, on `16c0dc75` | 8 | 0 |

With the hold, the ladders of `websocket-small-many` and `websocket-deflate-many` each reached
their top rate in three runs of three.

- **The epoll backend fails too.** A build with the read of 64 KiB and no room failed three
  ladders of four under Rotor's epoll backend. Under `strace -f` with that backend, each of the
  four connections that failed first took 49,161 bytes in its last send, and the server's next
  call on it was its close.
- **The route's write failed.** A build of `16c0dc75` that printed the error of the router's
  cancel named `error.WriteFailed` from the route, after the 101 had gone out. The connection
  had not failed: h11 named no failure, no deadline had passed, and the peer had not closed.
- **The output does not take one read's echoes.** A read of 64 KiB brings four frames of 16,392
  bytes, whose echoes take 65,552 bytes, and the output holds 49,161. The engine read the next
  64 KiB while the response waited, so the echoes that waited grew with each read, until the
  response's memory of 140,000 bytes was full. A build whose output held 65,554 bytes, room for
  four echoes of 65,552, passed six ladders of six. Decision 196 says why a longer output is no
  fix.
- **The fix.** `take_stream` consumes no byte of an h11 tunnel whose response waits for room.
  The poll after it reports the `writable` once a send gave the output room, and the next read
  takes the bytes. The test server's socket arms no receive once its input of 64 KiB is full.

### What the judge found for the hold

Three runs measured `5d9b29c8`, the hold, each in two jobs. Each job ran on a Neoverse-N2,
except the second job of the h11 and h2 run, which ran on a Neoverse-V3.

- **Run 50655816435, the WebSocket inputs against `16c0dc75`:** each input within the noise in
  both jobs. `websocket-large-many` ran 0.9880 and 1.0041 of the base's instructions,
  `websocket-small-many` 0.9979 and 1.0002, and `websocket-deflate-many` 1.0000 in each.
- **Run 50655820635, the h11 and h2 inputs against `16c0dc75`:** each of the 4 h11 inputs and
  the 11 h2 inputs within the noise in both jobs, by instructions and by user instructions.
- **Run 50655818577, the latency of each server at fixed rates:** both jobs ran each round. No
  connection was reset, and colibri echoed every message of every rate. It held the top rate
  of each ladder, as uWebSockets did: 1,280,000 messages of 64 bytes a second, 80,000 of 16 KiB
  and 60,000 compressed ones of 1 KiB.

The median p99 at each ladder's top rate, in milliseconds, the first job's and then the second's,
with the share of a core the server was busy:

| Load | Rate | colibri p99 | uWebSockets p99 | colibri busy | uWebSockets busy |
|---|---:|---|---|---|---|
| 64 bytes | 1,280,000 | 0.125, 0.121 | 0.139, 0.131 | 1.00, 1.00 | 1.00, 1.00 |
| 16 KiB | 80,000 | 0.068, 0.061 | 0.046, 0.046 | 0.89, 0.87 | 0.81, 0.79 |
| Compressed 1 KiB | 60,000 | 0.041, 0.043 | 0.036, 0.035 | 0.84, 0.86 | 0.81, 0.80 |

- At 64 bytes colibri's p50 was 0.088 and 0.084 ms, and uWebSockets' 0.059 and 0.057.
- At 16 KiB and 80,000 a second, one round of the first job had a p99 of 30.933 ms. The other
  four rounds stayed between 0.061 and 0.072 ms.
- gorilla/websocket and ws held 40,000 messages of 16 KiB a second, and tokio-tungstenite 80,000
  with a p99 of 0.295 ms in the first job.

### The tests

- `engine_tunnel_test.zig`: a tunnel whose response waits takes no byte, and the `writable` comes
  before the bytes' event once a send empties the output. A request that opened no tunnel reads
  its content while its response waits.
- `server_websocket_flood_test.zig`: a client sends as fast as the worker reads, for 64 turns, and
  the socket's send takes each byte in flight at each turn. The connection stays open, the socket
  holds bytes that the engine did not consume in some turns, and the worker echoes each whole
  frame that it read, in its order. Without the hold the router cancelled the tunnel within the
  64 turns.
- **The engine hostile check's census changed.** `census_crc32_expected` was `0x4dce74f1` and is
  `0x716f726a`, the same in Debug and in ReleaseSafe. Of the counts of its 256 seeds, four move.
  The engine reported 3 events fewer, each the body of a tunnel: 29 where there were 32. And it
  consumed 288 bytes fewer, of 47,416,679. No other count moved.

## What the judge found for the output's size

The owner asked on 2026-12-20 for an A/B of two sizes of `server.constants.limits.output_len`
before any change to it: three echoes of 16 KiB, and four, which is one read's whole answer. Each
ran on the branch alone, and the branch then went back to 49,161 bytes.

- **Three echoes, 49,164 bytes, commit `738c9934`.** Run 50664856854 ran the WebSocket inputs and
  run 50664858447 the h11 and h2 inputs, each with `31febf49` as the base. Each input of both
  runs is within the noise in both jobs: the 3 WebSocket inputs, the 4 h11 inputs and the 11 h2
  inputs. The jobs ran on a Neoverse-N2, except the second job of the h11 and h2 run, which ran
  on a Neoverse-V3.

  | Job | All instructions, base | Change | Own instructions, base | Change | Cycles, base | Change |
  |---|---|---|---|---|---|---|
  | 1 | 29,259.8 | 29,244.7 | 6,401.5 | 6,262.7 | 23,451.9 | 23,983.8 |
  | 2 | 29,412.5 | 29,316.7 | 6,449.6 | 6,269.6 | 24,036.6 | 24,022.1 |

  These are `websocket-large-many`'s counts for one message. The server's own instructions fall
  by 2.2% and 2.8%, and all instructions by 0.05% and 0.33%. The load keeps 4 messages on their
  way on each connection, so the output seldom fills. No latency run measured this size.
- **Four echoes, 65,552 bytes, commit `7a945459`.** The judge's build failed, and runs
  50667812046 and 50667814030 were cancelled before they measured. Two assertions at compile time
  refused the size:
  - `src/sim/deadline_trace_world.zig` requires `writes_per_offer_max`, 4,917, times 10 bytes to
    reach the output.
  - `server_websocket_flood_test.zig` requires one read of the test server, 64 KiB, to bring more
    bytes than the output holds. At 65,552 bytes the output holds one read's echoes, so the test
    would not flood, and the hold would never act in it. The size would hide the fault again,
    as the model of design §8 step 136 shows.
  - Six tests of `server` failed at that size too. Three drain into a test output of 65,536
    bytes. Three coded h2 tests assume that the output fills before h2's first window of 65,535
    bytes.
- **The owner ruled on 2026-12-20 to keep 49,161 bytes.**

## What this step leaves

Each of these changes a named limit, the engine or what a program links, and needs the
owner's word first.

- **The output is 3 bytes short of three echoes.** `server.constants.limits.output_len` is
  49,161 bytes, and three echoes of 16 KiB are 49,164. So one echo of each three goes through
  the writer, with h11's copy. The judge measured three echoes and found no change, and the
  owner kept 49,161 ("What the judge found for the output's size" above).
- **A message that a read's end cuts** still goes through the response's memory. A room does
  not hold from one run of a tunnel's bytes to the next.
- **The kernel's send path.** colibri sends a read's echoes in one send of 49,161 bytes, from
  memory that it wrote a while before. uWebSockets makes 1.30 system calls for a message of 16
  KiB, where colibri makes 0.07. The profile of change 1 holds colibri's extra samples there.
  No profile of the room ran.
- **The CPU model moves colibri's cycles more than uWebSockets'.** This step did not measure
  why. Each connection of the test server holds an input of 64 KiB and an output of 49,161
  bytes, and a load of 8 connections passes through each in turn.
- **The engine's work for each event,** as step 132 left it. At 16 KiB a read brings three
  messages, so each message carries a third of an event's work.
- **No project of `examples/` places bytes.** `docs/usage.md` names the test server's route.

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0 and valgrind 3.26.0.

- `zig build test --summary all`, on the tree with the hold and with `main` merged: 495 of 495
  steps succeed, and 4,879 of 4,881 tests pass, with 2 skipped. Before the hold, the tree had
  passed 4,868 of 4,870.
- `zig build test-server` and `zig build test-testing`: pass.
- `zig build sim -- --engine-hostile-check`: the census is `0x716f726a`, the same in Debug and
  in ReleaseSafe ("The tests" above).
- `zig build instructions`, on the tree with the hold: exit 0, each of the ten cases at +0.0% of
  its baseline. The gate counts `websocket` alone, which this step does not change.
- `zig build lint` and `zig fmt --check`: pass. The lint refused the first form of `Sink.init`
  at cognitive complexity 21, and the two calls that place content now have a function of
  their own, `Placing`.
- `tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- callgrind and `strace`: "Where the cost was" above.
- `bench/run.sh --filter --websocket --base` did not run. callgrind's counts ordered each
  change on this machine, and the judge then ran.

## Mutations

42 mutations ran, each against the tests of its module. Four of the first pass did not compile,
each for a name left with no use, and ran again in a form that compiles.

`body_room` and `body_placed`, in `connection_h11.zig`, against `zig build test-server`:

| Mutation | Result |
|---|---|
| Content gets room before its head and after its end | CAUGHT |
| Chunked content gets room | CAUGHT |
| Content that the close ends gets no room | CAUGHT, by a new test |
| A room with fewer bytes than asked is given | CAUGHT |
| A room of exactly the bytes asked is refused | CAUGHT |
| The room is cut to the bytes asked | CAUGHT |
| A request that is not the current one gets room | CAUGHT |
| Bytes placed do not count against the Content-Length | CAUGHT |
| Bytes placed do not join the output | CAUGHT |
| Bytes are counted for a request that is not the current one | CAUGHT |

`place_body` and `placed_body`, in `connection.zig` and in `engine_state_response.zig`, against
`zig build test-server`:

| Mutation | Result |
|---|---|
| A coded response gets room | NOT CAUGHT, and the line is gone |
| A response over h2 gets room | NOT CAUGHT, and the check is gone |
| A connection that a deadline cut gives room | CAUGHT |
| A connection that a deadline cut counts bytes placed | CAUGHT |
| A request over QUIC gets a TCP slot's room | CAUGHT |
| A request over QUIC counts bytes in a TCP slot | CAUGHT |
| The slot has no send to begin after bytes placed | NOT CAUGHT, then CAUGHT by the test changed |

`Response.place`, `Response.placed` and the sink, against `zig build test-server`:

| Mutation | Result |
|---|---|
| A response gives room before its head | CAUGHT |
| A response gives room after its end | CAUGHT |
| A response gives room for a wrapped body | CAUGHT |
| A response gives room while bytes wait in the writer | CAUGHT |
| A response gives room while a run waits for the engine | CAUGHT |
| Bytes placed do not move the response's mark | CAUGHT |
| A count of no bytes calls the engine | CAUGHT |
| The room stays out after its bytes are counted | CAUGHT |
| `place` keeps no record of the room it gave | CAUGHT |
| A test's engine with its own call gives no room | CAUGHT |
| A test's engine with its own call counts no byte | CAUGHT |
| An engine with no call for it counts bytes placed | CAUGHT |
| The engine's state gives a response no room | CAUGHT, against `zig build test-testing` |

The route, against `zig build test-testing`:

| Mutation | Result |
|---|---|
| The route asks the response for no room | CAUGHT |
| The route asks again after the response refused | CAUGHT |
| A refusal is not kept for the run's other echoes | CAUGHT |
| A refusal holds for each later run | CAUGHT |
| Bytes in the writer keep the room from the echoes after them | CAUGHT |
| An echo after a full room takes the room's rest | CAUGHT |
| A piece's echoes are not counted at its end | NOT CAUGHT, and the line is gone |
| What `receive_into` reads leaves before the echoes in the room | CAUGHT |
| An echo in the room moves the writer | CAUGHT |
| An echo in the writer's memory counts in the room | CAUGHT |
| `count_direct` counts no byte | CAUGHT |
| `count_direct` keeps its count for the next room | CAUGHT |

- **A coded response gets room.** `place_body` asked the coding table first. An HTTP/1.0
  request gets no coding (decision 101), so a coded response over HTTP/1.1 is chunked, and
  `body_room` refuses chunked content. The line decided nothing, and it is gone. The test of a
  coded response stays, and the mutation of chunked content fails it.
- **A response over h2 gets room.** `place_body` checked the session first. h11 alone names a
  current request, so `body_room` refuses each request of an h2 connection by its first line.
  The check is gone, and an assertion in `body_room` states the session.
- **The slot has no send to begin after bytes placed.** The test counted the bytes while the slot
  was still in the ring of slots that the engine asks, so the engine found the bytes with no call
  of `touch`. The test now lets the engine find no event first.
- **A piece's echoes are not counted at its end.** `read_frames` counts the room's echoes
  before each call of `receive_into`, and its last pass makes that call. The second count in
  `read_tunnel` found nothing to count. An assertion stands in its place.
- The route's mutations and seven others ran again on the tree after these four changes, each
  CAUGHT.
- Ten of the mutations ended a test at an assertion, or at a null where the test names a value.

The hold, in `engine_state_tcp.zig` and `connection_queries.zig`, against `zig build test-server`
and `zig build test-testing`:

| Mutation | Result |
|---|---|
| The gate holds no read | CAUGHT |
| The gate holds the read of any request that waits | CAUGHT |
| The gate holds a tunnel's read with no response waiting | CAUGHT |
| Every h11 connection carries a tunnel | CAUGHT |
| The gate reports the `writable` itself | NOT CAUGHT, and the call is gone |

- **The gate reports the `writable` itself.** Its first form called `writable_of`. The engine's
  `receive` polls the slots after a read that reports nothing, and that poll found the
  `writable`. The call is gone.
- The hold of any request that waits also failed the test of `writable` over h2: the
  WINDOW_UPDATE that the response waits for comes in the input.
- The four mutations ran on the gate's first form, and again once a function of its own held
  the test, each CAUGHT.
