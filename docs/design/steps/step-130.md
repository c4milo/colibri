# Design §8 step 130: a WebSocket echo takes fewer instructions, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 193](../../decisions/0193-websocket-has-a-benchmark-a-chart-and-a-gate.md)). Step
128 measured the server's cost of one echoed message on the judge. colibri lost at 16 KiB and
at 64 bytes, and the loss was in user space. This step lowers that cost. It changes no public
name.

## Goal

The server runs fewer user instructions for one echoed binary message of 16 KiB and of 64
bytes, and no more for a compressed message of 1 KiB.

## What the judge found before

Run 50540601901 of `bench.yml`, at commit `2c6a3d83`, in two jobs on `ubuntu-24.04-arm`
(step 128):

- 16 KiB: colibri ran 37,462 user instructions a message, uWebSockets 9,439 and
  tokio-tungstenite 12,463. colibri took 15.5 and 17.6 µs of CPU time a message.
- 64 bytes: colibri ran 4,043 instructions a message, the kernel's among them, and
  uWebSockets 2,082.
- Compressed 1 KiB: colibri ran the fewest, 62,672.

## Where the cost was

No profile existed. `bench/run.sh --websocket` has no `--profile` mode, and the machine of this
step has no `perf`. So callgrind counted the test server under the benchmark's load tool.

- The server is `zig build http-server -Drelease -Dcpu=x86_64_v3`. valgrind decodes no AVX-512,
  which the machine's own CPU has.
- valgrind does not follow io_uring. A wrapper of 27 lines of C refused `io_uring_setup` with a
  seccomp filter, as a container's default profile does, so Rotor ran epoll.
- `valgrind --tool=callgrind --instr-atstart=no` ran `http-server --routes websocket`.
  `bench/websocket/load` first sent 400 messages on 8 connections. `callgrind_control -i on`
  then counted one load: 4,000 messages of 16 KiB with 4 on their way on each connection,
  40,000 of 64 bytes with 16, or 10,000 compressed ones of 1 KiB with 16.
- A count below is the load's instructions over its messages. The load is live, so two runs of
  one build differ by 1% or less.
- Under callgrind the server is slow. Each read of the socket is then full, and cuts a frame at
  a place that moves from read to read. On the judge a read mostly holds whole frames.

The base, commit `7e17317`, at 16 KiB: 30,790 instructions a message.

| Part | Instructions a message | Share |
|---|---|---|
| `frame.mask`, 8 bytes a pass | 12,546 | 40.7% |
| `memcpy`: five copies of the message | 7,017 | 22.8% |
| `memset`: the 0xAA fill of two scratch arrays at each call | 2,288 | 7.4% |
| The rest: the engine, h11, Rotor and the connection's states | 8,939 | 29.0% |

The five copies are the route's four, and h11's. The route copied a message into its input,
into the message, into a frame and into the response's memory. h11 then copies it from the
response's memory into the bytes that the socket writes.

## The changes

### 1. The mask takes 64 bytes a pass

`frame.mask` took one word of 8 bytes a pass. Zig 0.16 writes no vector code for a loop whose
length is known only as it runs, so a payload of 16 KiB took 2,048 passes.

- The mask now takes a vector of 64 bytes a pass, named in the code. It then takes whole words,
  and then bytes.
- It turns the key to the payload's offset with one rotate, where a loop built each byte of the
  word with a remainder.
- `websocket.constants.policy.mask_block_len` names the 64 bytes.

A first version built the block through an array of words and turned the key in a checked loop.
`zig build instructions` counted `echo-64` at 1,038 instructions and `client-64` at 1,051, past
the bound of 2%. The version that stayed counts 977 and 990.

### 2. The route echoes a message from its input

`src/testing/server/server_websocket.zig` is the route that the judge loads. A connection
unmasks a payload in place, and gives the message's bytes as a slice of the caller's input.

- The route holds those bytes where they are, and echoes the message from its input. It copies
  them into the message only where they do not follow one another in the input: after a control
  frame between two fragments, in a compressed message, or in a message that fills the input.
- The route writes each frame of an echo into the response's memory, where the engine reads it:
  `std.Io.Writer.unusedCapacitySlice` gives the memory, and `advance` counts the frame. A frame
  that the memory at the writer cannot hold goes through one spare frame, and that write moves
  the writer to memory the engine released (decision 103).
- The two scratch arrays are the worker thread's. ReleaseSafe filled each at each call: 4,096
  bytes for the bytes a compressed message inflates to, and a frame's bytes for an echo.
- The input holds four frames of 16,384 bytes of payload, 65,592 bytes. It held 16,384 bytes,
  less than one such frame with its header. Bytes that wait for the rest of their frame move
  to the input's start once the route holds no byte of a message.
- A full input whose held bytes are fewer than the bytes before them moves them to its start,
  with the bytes that wait. Otherwise the route copies them into the message, which frees the
  whole input. The rule bounds the bytes that move by the bytes that the move frees.

Three copies of a message remain: into the route's input, into the response's memory, and h11's.

A first version of the route called `websocket.Connection.write_data` from two places, one
for the response's memory and one for the spare frame. The compiler then no longer inlined the
call, and an echo of 64 bytes cost about 60 instructions more. The route calls it from one
place.

### 3. An echo's frame holds 16,384 bytes

`constants.websocket.frame_payload_len` was 4,096, so the echo of the benchmark's largest
message took four frames. It is 16,384, and that echo is one frame, as the message is. A longer
echo still goes in several frames (RFC 6455 §5.4). `tools/websocket_interop/client_cases.py`
gains the lengths 16,384 and 16,385.

## The public names

None changes. Three constants change:

- `websocket.constants.policy.mask_block_len` is new.
- `input_len` and `frame_payload_len` of `src/testing/constants_websocket.zig`, the test-only
  server's, hold new values. Neither is in a `constants_limits.zig`.

## What callgrind counted

Instructions a message, x86-64-v3, on the machine of "Checks met". Two values are two runs.

| Build | 16 KiB | 64 bytes | Compressed 1 KiB |
|---|---|---|---|
| The base, `7e17317` | 30,790 | 2,526 | 66,985 |
| With the mask of 64 bytes | 19,834 | 2,472 | not counted |
| With the echo from the input | 14,357 and 14,373 | 1,520 and 1,530 | 66,067 |
| With frames of 16,384 bytes | 13,365 and 13,331 | 1,530 and 1,539 | 66,070 |

At 16 KiB the last build runs 4,176 instructions a message in `memcpy`, for three copies, and
1,452 in `frame.mask`. The rest is the engine, h11, Rotor and the connection's states.

## What the gate holds

`zig build instructions-rewrite` wrote `bench/instructions.zon` anew with the first change. For
one round, before and after:

| Case | Before | After |
|---|---|---|
| `echo-64` | 1,026 | 977 |
| `echo-16k` | 22,481 | 13,768 |
| `echo-text-1k` | 2,717 | 2,164 |
| `echo-deflate-1k` | 104,436 | 104,390 |
| `client-64` | 993 | 990 |
| `handshake` | 3,910 | 3,910 |

The gate counts `websocket.Connection` alone, so the second and third changes move none of its
cases.

## What the judge found

Run [50559566645](https://github.com/c4milo/colibri/actions/runs/50559566645) of `bench.yml`,
2026-12-20, with the inputs `websocket` and `base`: the change at commit `c816468` in turns
with the base, `7e17317`, in 5 rounds, on Linux 7.0.0-1020-azure, with Rotor on io_uring for
both builds. Job 1 ran on a Neoverse-N2 and job 2 on a Neoverse-V3, each of 4 cores. The
report's verdict reads all instructions of a message, the kernel's among them, with a floor of
0.50%.

| Input | Job 1: change / base, noise | Job 2: change / base, noise | Verdict in both |
|---|---|---|---|
| `websocket-large-many` | 0.7123, 1.95% | 0.7120, 0.70% | wins |
| `websocket-small-many` | 0.7160, 0.50% | 0.7179, 0.50% | wins |
| `websocket-deflate-many` | 0.9833, 0.50% | 0.9830, 0.50% | wins |

User instructions a message, the median of the rounds, for the base and then the change:

| Input | Job 1 | Job 2 |
|---|---|---|
| `websocket-large-many` | 37,489.3 to 16,310.1 | 37,468.5 to 16,305.6 |
| `websocket-small-many` | 2,552.3 to 1,418.0 | 2,551.0 to 1,417.4 |
| `websocket-deflate-many` | 61,002.5 to 59,956.7 | 61,210.6 to 60,143.0 |

CPU time a message in nanoseconds, with its spread:

| Input | Job 1, base | Job 1, change | Job 2, base | Job 2, change |
|---|---|---|---|---|
| `websocket-large-many` | 16,780.5 (8.65%) | 14,403.2 (5.03%) | 8,902.8 (2.74%) | 7,409.2 (0.77%) |
| `websocket-small-many` | 720.9 (15.46%) | 522.6 (10.20%) | 516.7 (17.04%) | 402.3 (0.96%) |
| `websocket-deflate-many` | 6,231.3 (7.42%) | 6,012.3 (9.06%) | 5,626.7 (7.84%) | 5,248.6 (9.56%) |

- **16 KiB.** The user's instructions fall by 56% in both jobs. The kernel runs about 37,500
  instructions a message for each build, which no change of this step reaches, so all
  instructions fall by 29%, and the CPU time by 14% and 17%.
- **64 bytes.** The user's instructions fall by 44%, all instructions by 28%, and the CPU time
  by 28% and 22%. In job 1 the two times have spreads of 15.46% and 10.20%.
- **Compressed 1 KiB.** The count falls by 1.7%, so the path stays under its baseline. The
  two CPU times of each job are within their spreads.
- **Against the other servers.** This run measured colibri alone. Run 50540601901 gave
  uWebSockets 9,439 user instructions a message at 16 KiB and tokio-tungstenite 12,463, where
  colibri now runs 16,310. At 64 bytes it gave uWebSockets 2,082 instructions, where colibri
  now runs 2,893. "What this step leaves" names what still costs.

The judge ran commit `c816468`. Commit `efa77dd` after it moves the line that names the
route's tests, and changes no code that the server runs.

## What this step leaves

Each of these needs the owner's word first: it changes a public name of `websocket` or of
`server`, or what a program links.

- **One pass for the copy and the mask.** `Connection.receive` unmasks its input in place, and
  a route's piece is `[]const u8`, so the route copies each byte before the connection unmasks
  it. A `receive` that reads a constant input and writes the unmasked bytes elsewhere would
  make one pass of the two.
- **A frame by reference.** `write_data` copies the payload after the header. A call that
  writes the header alone would let a program send the payload from where it is, if `server`
  could send bytes that it does not copy.
- **h11's copy.** h11 copies each byte of a tunnel from the response's memory into the bytes
  that the socket writes.
- **One event for a whole message.** A message of one frame takes three calls of `receive`:
  `message`, `data` and `end`. At 64 bytes the connection's states are most of the cost.
- **A `memcpy` for the measured programs.** compiler_rt's `memcpy` moves one vector a pass: 16
  bytes on arm64. `src/testing/memset.zig` already gives the measured programs a `memset` of
  their own. A `memcpy` beside it would reach each input of each chart, so the judge would have
  to run them all.
- **A `--profile` mode for `--websocket`.** It needs `perf`, which the machine of this step
  lacks, so nothing here could check it.

## Checks met

2026-12-19 and 2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.30 GHz,
x86-64, Linux 6.18, with Zig 0.16.0 and valgrind 3.26.0.

- `zig build test`: exit 0, at commit `efa77dd`.
- `zig build test-testing`: 103 of 103 tests pass, 11 of them the route's.
- `zig build test-testing-client`: 76 of 76 tests pass.
- `zig build test-websocket`: pass.
- `zig build instructions`: exit 0, each of the six cases at +0.0% of the new baseline.
- `zig build lint`, `zig fmt --check` and `zig build lint-commits`: pass.
- `tools/websocket_interop.sh`: every check passed. Python's client holds its 11 cases in
  cleartext and over TLS, and the server's log holds each of 25 tunnels.
- callgrind: "What callgrind counted" above.
- `bench/run.sh --filter --websocket --base` did not run. callgrind's counts ordered each
  change on this machine, and the judge then ran.

The first `zig build test` of this step failed. The route's tests hung from the route's file,
`server_websocket.zig`, which the client's test program reads through `server_session.zig`.
The tests brought the worker's pools into that program. Its `.data` grew from 1.71 GB to
2.14 GB, and a call at its start then reached past the 2 GB that its code addresses: the
program ended with SIGSEGV before its first test. `server_worker.zig` now names the tests,
beside the worker's own, and the client's test program holds no pool of the worker.

## Mutations

The mask, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| The block's XOR is cancelled | CAUGHT |
| The block comes from the key not turned | CAUGHT, by the new test alone |
| One block fewer is masked as a block | CAUGHT, by the assertion |
| The key turns left | CAUGHT |
| A word's bytes are swapped | CAUGHT |

The route, against `zig build test-testing`, with frames of 16,384 bytes. A build of the tests
for one mutation writes about 1 GB to `.zig-cache`: the first pass filled the disk, and its
results after that were discarded and run again.

| Mutation | Result |
|---|---|
| Bytes that do not follow the held ones in the input count as following them | CAUGHT |
| Bytes count as a message's first after others went into the message | CAUGHT, by an assertion |
| A full input whose held bytes start it makes room with no copy into the message | CAUGHT, by an assertion |
| The copy into the message leaves the waiting bytes where they are | CAUGHT, by an assertion |
| One waiting byte does not move to the input's start | CAUGHT |
| The copy into the message reads from the input's start | CAUGHT |
| Bytes go into the message with no copy of the held ones before them | CAUGHT, by an assertion |
| The waiting bytes move while the route holds bytes of the input | CAUGHT |
| A full input makes no room | CAUGHT, by an assertion |
| A message that ended keeps its held bytes | CAUGHT, by an assertion |
| A message that ended keeps its copied bytes | CAUGHT, by an assertion |
| The place of bytes in the input is always 0 | CAUGHT |
| Bytes past the input's end count as the input's | CAUGHT, by an assertion |
| The route reads a message it holds in the input from the copy | CAUGHT |
| The move to the input's start leaves `held_start` | CAUGHT |
| The move to the input's start leaves `input_start` | CAUGHT, by a bounds check |
| The move to the input's start leaves `input_end` | CAUGHT, by a bounds check |
| The move to the input's start takes the held bytes alone | CAUGHT |
| A frame's length leaves out its header | CAUGHT |
| A frame's room is one byte past the rest of the message | CAUGHT |
| A frame is written in place with no room for it | CAUGHT, by a bounds check |
| The writer advances by the frame's room | CAUGHT |
| The spare frame is written with its room | CAUGHT |
| The spare frame holds one byte of payload | CAUGHT |
| The input holds one frame | CAUGHT, by a test's own premise |
| A full input always moves its held bytes to its start, when any byte is before them | NOT CAUGHT |
| A full input always copies its held bytes into the message | NOT CAUGHT |
| Each frame goes through the spare frame | NOT CAUGHT |

- With frames of 16,384 bytes, the first pass did not catch "the move leaves `held_start`".
  The route copied the held bytes from the place they left before a later byte lay over it.
  The test of a full input now puts a message of half the input before the fragment, so the
  rest of the run lies over that place first.
- With an input of 65,592 bytes, the first pass did not catch "the copy leaves the waiting
  bytes". A run of one byte that meets a full input then loses its byte. A message longer
  than the input now arrives one byte a run, and `take_piece` asserts that it took each byte.
- The three mutations that no test catches echo the same bytes. Each changes the cost alone:
  which bytes move, and whether a frame is copied once more. No test of this tree counts a
  copy. The judge holds the cost.
