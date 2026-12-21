# Design §8 step 132: a WebSocket connection reads an input it does not write, and a message in one call, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 194](../../decisions/0194-a-websocket-connection-reads-an-input-it-does-not-write.md)).
Step 131 measured colibri against uWebSockets on the judge. uWebSockets echoed more messages of
64 bytes and of 16 KiB a second, and ran fewer user instructions for each. The owner asked on
2026-12-20 whether colibri can beat it, and allowed the changes to public names that step 130
had left. This step makes three of them.

## Goal

The server runs fewer user instructions for one echoed binary message of 64 bytes and of 16
KiB, and no more for a compressed message of 1 KiB.

## What the judge found before

- Run 50559566645 (step 130): colibri ran 1,418 user instructions for an echo of 64 bytes, and
  16,310 for one of 16 KiB.
- Run 50540601901 (step 128): uWebSockets ran 550 and 9,439.
- Run 50585803771 (step 131): colibri echoed 0.80 and 0.83 of uWebSockets' messages of 64
  bytes a second on the two CPUs, and 0.47 and 0.79 of its messages of 16 KiB.

## Where the cost was

callgrind counted the test server under the benchmark's load, as in step 130: the same
wrapper, the same loads, x86-64-v3. Step 130's build ran 1,530 instructions for a message of
64 bytes, and 13,365 for one of 16 KiB.

- **64 bytes.** A message of one frame took three calls of `Connection.receive`: `message`,
  `data` and `end`. The connection's phases, the route's switch on each event and
  `write_data` ran about 1,100 instructions a message. The engine, h11 and Rotor ran the rest.
- **16 KiB.** Three copies of each byte remained: into the route's input, into the response's
  memory, and h11's. `frame.mask` passed over each byte once more.

## The changes

### 1. `receive_into` reads an input that it does not write

`Connection.receive` unmasks a payload in place. A route's piece of a tunnel is constant, so
the route copied each piece into its input first.

- `Connection.receive_into(input, output)` reads a constant input. `frame.mask_copy` unmasks
  a payload's bytes into `output`, 64 bytes a pass, so one pass reads and writes each byte.
- A control frame's payload goes into `Connection.control`, 125 bytes of the connection. So a
  Ping is read whatever room the caller has for a message.
- A compressed payload is unmasked into 512 bytes of the call,
  `constants.policy.unmask_len`, and the decoder reads it there.
- `receive` and `receive_into` are one function in `connection_receive.zig`. A compile-time
  flag picks the input's type and the payload's path, so each rule of a header is written once.

### 2. `message_len` says where a message's bytes go

The header of a message of one frame states the message's length (RFC 6455 §5.2).
`Connection.message_len()` gives it at the `message` event.

- The route's echo of such a message is one frame of the same bytes. So the route hands the
  connection the response's memory as `output`, after the place of the echo's header.
- `Connection.write_data_header` then writes the header alone, before the bytes, and the
  writer takes both. The pass that unmasks a byte is the one copy of it that the route makes.
- A message in fragments, a compressed one, one that the route compresses and one longer than
  a frame of an echo still go through the tunnel's `message`, as before.

### 3. `peek_message` and `take_message` read a message in one call

A piece mostly holds whole frames. `Connection.peek_message(input)` names the message at the
start of `input` when one frame holds it whole there, and changes nothing.
`take_message(input, message, output)` unmasks it into `output`.

- `peek_message` reads a header with a length of 125 or less by hand: two bytes, and the four
  of the key. Each other header goes through `frame.read_header`.
- It is null for each frame that is not a whole text or binary message, for a message past the
  limit, and for a connection that failed or read a Close frame. `receive_into` then reads the
  input, and names the failure.
- `take_message` holds a text message to UTF-8, and fails the connection as `receive` does.

### 4. The route reads each piece where the engine gives it

`src/testing/server/server_websocket.zig` no longer copies a piece.

- It tries `peek_message` first. A whole message goes into the response's memory with
  `take_message`, behind a header from `write_data_header`.
- A message that a piece's end cuts goes through `receive_into` and `message_len`, into the
  same place, over two pieces or more.
- The route keeps the bytes of a header or of a control frame that a piece cut: 139 bytes at
  most, in `Tunnel.cut`. The tunnel's input of 65,592 bytes is gone.
- `GET /ping` and `GET /close` place no message. The first writes a Ping at its timer, between
  two runs of a tunnel's bytes, and the second echoes none.
- The upgrade's answer moved to `server_websocket_upgrade.zig`, and the tests' helpers to
  `server_websocket_test_support.zig`, which keeps each file under 500 lines.

### 5. Six functions are `inline`

- With `receive_into`, `frame.read_header`, `check_header` and `start_message` had two callers
  each. The compiler no longer placed them in `receive`, and the gate counted `echo-64` at
  1,020 instructions, 4.4% past its baseline of 977. With `inline` it counts 973.
- `write_data_header` cost 177 instructions through three calls. With `inline` on it, on its
  function in `connection_send.zig` and on `frame.write_header`, it costs about 56.
- `frame.write_header` checks its room once, and then stores each byte with no check.

## The public names

Decision 194 holds them. `websocket.Connection` gains `receive_into`, `message_len`, `Message`,
`peek_message`, `take_message` and `write_data_header`. `websocket.constants.policy.unmask_len`
is new. No name of `server` changes, and no value of a `constants_limits.zig`.

Two constants of the test-only server change, in `src/testing/constants_websocket.zig`:
`input_len` is gone, and `client_piece_len` names the same bytes for the client's `--websocket`
mode, which still reads with `receive`.

## What callgrind counted

Instructions a message, x86-64-v3, on the machine of "Checks met", one run of each build. Two
runs of one build differ by 1% or less at 64 bytes and at the compressed load. At 16 KiB the
builds of this step lie within 2.4% of each other.

| Build | 16 KiB | 64 bytes | Compressed 1 KiB |
|---|---|---|---|
| Step 130, on `main` | 13,365 | 1,530 | 66,071 |
| With `receive_into` and `message_len` | 10,839 | 1,529 | not counted |
| With `peek_message` and `take_message` | 11,098 | 991 | not counted |
| With the short header read by hand, and `frame.write_header` inline | 11,036 | 781 | not counted |
| With `write_data_header` inline | not counted | 684 | not counted |
| This step's tree | 10,974 | 695 | 65,988 |

- **64 bytes: 55% fewer.** The connection and the route now run about 240 instructions a
  message, and the engine, h11, the session and Rotor about 450.
- **16 KiB: 18% fewer.** `memcpy` runs 1,686 instructions a message, which is h11's copy, and
  `frame.mask_copy` 1,494. The rest is the engine's work for each event.
- **Compressed 1 KiB: 0.1% fewer.** The route compresses that echo, so it still reads the
  message into the tunnel's `message`.

## What the gate holds

`zig build instructions-rewrite` wrote `bench/instructions.zon` anew. For one round:

| Case | Before | After |
|---|---|---|
| `echo-64` | 977 | 973 |
| `echo-16k` | 13,768 | 13,767 |
| `echo-text-1k` | 2,164 | 2,163 |
| `echo-deflate-1k` | 104,390 | 104,458 |
| `client-64` | 990 | 968 |
| `handshake` | 3,910 | 3,908 |
| `echo-into-64`, new | | 682 |
| `echo-into-16k`, new | | 4,298 |
| `echo-whole-64`, new | | 239 |
| `echo-whole-16k`, new | | 3,990 |

- The four new cases echo through `receive_into` and through the calls of change 3, each with
  `write_data_header`. A test of `tools/instructions.zig` requires each to cost less than the
  case it is measured against.
- `client-64` falls by 2.2%: the client writes its frames with `frame.write_header`.
- No old case grows by more than 0.07%.

## What the hostile check found

The simulator's hostile check must call each public function of `websocket.Connection`
(decision 187), and `zig build test` failed until it called the five new ones.

- `src/sim/websocket_hostile_into.zig`, a new file, reads with `receive_into` and with
  `peek_message` and `take_message`. It requires each to leave the input's bytes as they were,
  and holds `message_len` to the bytes that the message then gives.
- The program writes a frame with `write_data_header` too, and the second connection reads it.
- **Seed 0x30 failed.** `message_len` stated a length for a connection that had failed in a
  message's first header, past the limit of a message. A program would have placed bytes of a
  message that never comes. `message_len` is now null once the connection failed or read the
  peer's Close frame, and a unit test holds it.
- The census of 256 seeds changed, as each new call draws from the seed:
  `census_crc32_expected` was `0xcaf7a2a2` and is `0xbb038f69`, the same in Debug and in
  ReleaseSafe. It counts 4,637 lives and 184,659 reads, 120,979 of them through `receive_into`
  and 2,388 messages through `take_message`, and 19,257 headers of `write_data_header`.

## What this step leaves

Each of these changes a named limit, a public name of `server`, or what a program links, and
needs the owner's word first.

- **A message of 16 KiB lies across two reads.** The test server reads 16,645 bytes at a time,
  `wire_read_len` of `src/testing/constants.zig`, which follows `read_buffer_len`. A frame of
  16 KiB with its header is 16,392 bytes, so a read holds the end of one frame and the start
  of the next. `take_message` reads a message that lies whole in one read, and no message of
  16 KiB does. A longer read would give whole frames.
- **h11's copy.** h11 copies each byte of a tunnel from the response's memory into the bytes
  that the socket writes: 1,686 instructions for a message of 16 KiB.
- **The engine's work for each event.** At 64 bytes the engine, the session and Rotor run
  about 450 instructions a message, twice the connection and the route.
- **A `memcpy` for the measured programs,** and **a `--profile` mode for `--websocket`,** as
  step 130 left them.

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0 and valgrind 3.26.0.

- `zig build test --summary all`: 495 of 495 steps succeed, and 4,841 of 4,843 tests pass, with
  2 skipped.
- `zig build test-websocket` and `zig build test-testing`: pass.
- `zig build instructions`: exit 0, each of the ten cases at +0.0% of the new baseline.
- `zig build lint` and `zig fmt --check`: pass.
- `zig build sim -- --websocket-hostile-check`, in Debug and with `-Drelease`: 256 seeds with no
  violation, and the same census.
- callgrind: "What callgrind counted" above.
- `bench/run.sh --filter --websocket --base` did not run. callgrind's counts ordered each
  change on this machine, and the judge then ran: "What the judge found" below.

## What the judge found

Three runs of `bench.yml` measured commit `8d57cfea`, each with five counted rounds in each of
two jobs on `ubuntu-24.04-arm`. All six jobs ran on a Neoverse-N2 of 4 cores, on Linux 7.0.

### The change against `main`

Run 50604072881 ran the WebSocket inputs with `bc1e937d` as the base, the head of `main`.
The ratio is of all instructions a message, and the last two columns are the server's own.

| Load | Job | Change / base | Noise | Verdict | User instructions, base | Change |
|---|---|---|---|---|---|---|
| 64 bytes | 1 | 0.7476 | 0.50% | wins | 1,417.1 | 670.0 |
| 64 bytes | 2 | 0.7502 | 1.39% | wins | 1,417.6 | 672.0 |
| 16 KiB | 1 | 0.9324 | 2.18% | wins | 16,311.5 | 12,949.0 |
| 16 KiB | 2 | 0.9491 | 2.82% | wins | 16,309.8 | 12,949.1 |
| Compressed 1 KiB | 1 | 0.9982 | 0.50% | within the noise | 59,957.2 | 59,852.9 |
| Compressed 1 KiB | 2 | 0.9983 | 0.50% | within the noise | 59,957.0 | 59,852.1 |

- **64 bytes: 53% fewer user instructions,** in both jobs, and 25% fewer of all instructions.
- **16 KiB: 21% fewer user instructions,** in both jobs, and 5% to 7% fewer of all. The kernel
  runs about 37,000 of the 50,000 instructions of that message.
- **Compressed 1 KiB: 0.2% fewer,** within the noise. No input loses.
- **The server asks the kernel more often at 64 bytes:** 0.029 and 0.031 system calls a
  message, where the base made 0.017. This step did not look for the cause.

### colibri against the other servers, by instructions

Run 50604091533 counted each server. Instructions, user instructions and cycles a message, the
first job's value and then the second's:

| Load | Server | Instructions | User instructions | Cycles |
|---|---|---|---|---|
| 64 bytes | colibri | 2,161.5, 2,172.0 | 670.7, 671.9 | 1,346.2, 1,338.1 |
| 64 bytes | uWebSockets | 2,059.0, 2,063.6 | 548.0, 548.3 | 1,251.7, 1,262.4 |
| 16 KiB | colibri | 49,950.1, 50,371.4 | 12,954.9, 12,942.1 | 40,274.1, 39,380.2 |
| 16 KiB | uWebSockets | 43,847.9, 43,911.9 | 9,438.6, 9,438.7 | 23,263.7, 22,586.5 |
| 16 KiB | tokio-tungstenite | 47,853.7, 47,978.7 | 12,461.9, 12,459.9 | 33,829.6, 33,151.6 |
| Compressed 1 KiB | colibri | 61,493.6, 61,499.4 | 59,852.9, 59,852.7 | 20,125.0, 20,141.4 |
| Compressed 1 KiB | uWebSockets | 72,950.6, 72,959.6 | 71,243.7, 71,243.7 | 23,464.5, 23,406.5 |

- **64 bytes: colibri runs 1.05 of uWebSockets' instructions,** in both jobs, where `main` ran
  1.40. Its own are 671 against 548, and the kernel's are within 2% of each other.
- **16 KiB: colibri runs 1.14 and 1.15 of uWebSockets' instructions,** where `main` ran 1.22
  and 1.21. It runs 1.04 and 1.05 of tokio-tungstenite's.
- **16 KiB: colibri runs 1.73 and 1.74 of uWebSockets' cycles.** The instructions differ by a
  seventh, and the cycles by three quarters. The instructions do not hold that gap, and this
  step did not measure where the cycles go.
- **Compressed 1 KiB: colibri runs 0.84 of uWebSockets' instructions,** as before.
- colibri runs under a tenth of the instructions of gorilla, tokio-tungstenite and ws at 64
  bytes, and wins against gorilla and ws on the other two loads.

### colibri against the other servers, by messages a second

Run 50604082154 loaded each server at full speed for 10 seconds a round. Messages a second,
the median of the rounds with their spread:

| Load | Server | Job 1 | Job 2 |
|---|---|---|---|
| 64 bytes | colibri | 2,378,194 (2.21%) | 2,439,984 (3.39%) |
| 64 bytes | uWebSockets | 2,407,622 (0.78%), the load the limit | 2,465,973 (0.63%), the load the limit |
| 64 bytes | tokio-tungstenite | 211,135 (2.07%) | 219,749 (3.01%) |
| 64 bytes | gorilla | 194,796 (0.61%) | 201,189 (1.02%) |
| 64 bytes | ws | 75,188 (6.43%) | 81,917 (5.07%) |
| 16 KiB | colibri | 73,849 (7.30%) | 76,607 (9.47%) |
| 16 KiB | uWebSockets | 145,159 (2.44%) | 147,670 (1.51%) |
| 16 KiB | tokio-tungstenite | 88,151 (3.51%) | 92,668 (0.91%) |
| 16 KiB | gorilla | 44,170 (4.83%) | 46,035 (1.35%) |
| 16 KiB | ws | 37,569 (8.04%) | 38,490 (11.62%) |
| Compressed 1 KiB | colibri | 166,962 (8.49%) | 162,378 (7.58%) |
| Compressed 1 KiB | uWebSockets | 142,088 (1.16%) | 141,861 (2.15%) |
| Compressed 1 KiB | gorilla | 74,750 (1.79%) | 77,397 (3.91%) |
| Compressed 1 KiB | ws | 8,591 (7.64%) | 9,391 (8.21%) |

- **64 bytes: colibri echoes 0.99 of uWebSockets' messages,** in both jobs. Step 131's run gave
  0.80 on the same CPU model. uWebSockets ran 0.95 of its core, so the load was its limit, and
  it serves at least that rate. colibri's core was full. colibri does not lead here.
- **16 KiB: colibri echoes 0.51 and 0.52 of uWebSockets' messages,** where step 131's run gave
  0.47. tokio-tungstenite echoes more of them than colibri too. The cycles above hold most of
  that gap.
- **Compressed 1 KiB: colibri echoes 1.18 and 1.14 of uWebSockets' messages.**

The goal is met: fewer user instructions for a message of 64 bytes and of 16 KiB in both jobs,
and no more for the compressed one. uWebSockets still leads at 16 KiB, by cycles more than by
instructions. Step 135 measures where those cycles go.

## Mutations

94 mutations ran, each against the tests of its module. A build of the tests for one mutation
writes about 1 GB to `.zig-cache`. The first pass filled the disk, and its last ten results
were discarded and run again.

`frame.mask_copy` and `frame.write_header`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| `mask_copy` takes the key from its first byte whatever the offset | CAUGHT |
| `mask_copy` leaves the bytes after the last whole block unwritten | CAUGHT |
| `mask_copy` returns after any whole block | CAUGHT |
| `mask_copy` copies a block with no key | CAUGHT |
| `mask_copy` copies a word of the rest with no key | CAUGHT |
| `mask_copy` copies a last byte with no key | CAUGHT |
| `mask_copy` masks each last byte with the key's first byte | CAUGHT |
| `write_header` takes room of one byte less than the header | CAUGHT, by a check that ends the test |
| `write_header` refuses room of exactly the header | CAUGHT, by a check that ends the test |
| `write_header` writes a 16-bit length in little-endian order | CAUGHT |
| `write_header` writes a 64-bit length in little-endian order | CAUGHT, by a check that ends the test |
| `write_header` writes the masking key at the extended bytes' start | CAUGHT |
| `write_header` drops the mask bit of a short length | CAUGHT |
| `write_header` drops the mask bit of a 16-bit length | CAUGHT |
| `write_header` drops the mask bit of a 64-bit length | CAUGHT, by a check that ends the test |
| `write_header` drops FIN | CAUGHT |
| `write_header` drops RSV1 | CAUGHT |

`receive_into`, in `connection_receive.zig`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| A payload is copied past the output's end | CAUGHT, by a check that ends the test |
| A payload is unmasked from the key's first byte whatever the offset | CAUGHT |
| An unmasked payload is not copied | CAUGHT |
| A compressed payload is unmasked from the key's first byte whatever the offset | CAUGHT |
| A compressed run past `unmask_len` is unmasked whole | CAUGHT, by a check that ends the test |
| A compressed payload is read into no room | CAUGHT, by a new test |
| An unmasked control frame's payload is not copied | CAUGHT |
| A masked control frame's payload is copied masked | CAUGHT |

`message_len`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| A compressed message states a length | CAUGHT |
| A message in fragments states a length at its first frame | CAUGHT |
| The length leaves out the bytes read | CAUGHT |
| A failed connection states a length | CAUGHT |
| A connection whose peer closed states a length | CAUGHT |

`write_data_header`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| A header is written after a Close frame | CAUGHT |
| A header joins a compressed message in progress | CAUGHT |
| A header of another kind joins the message in progress | CAUGHT |
| A fragment leaves no message in progress | CAUGHT |
| The frame after a fragment is no continuation | CAUGHT |
| Short room is not refused | CAUGHT, by a check that ends the test |
| Room of exactly the header is refused | CAUGHT |
| Each frame carries FIN | CAUGHT |
| A frame is written with no masking key | CAUGHT |

`peek_message`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| A failed connection gives a message | CAUGHT |
| A connection whose peer closed gives a message | CAUGHT |
| A frame inside a message in fragments is a whole message | CAUGHT, by a check that ends the test |
| A text frame with no FIN is a whole message | CAUGHT |
| A binary frame with no FIN is a whole message | CAUGHT |
| A short frame with the wrong mask is a message | CAUGHT |
| A short message past the limit is a message | CAUGHT |
| A short message of exactly the limit is none | CAUGHT |
| A short frame one byte short of whole is a message | CAUGHT |
| A short frame that is exactly whole is none | CAUGHT |
| A frame of a long length is never a message | CAUGHT |
| A short frame's header leaves the masking key out | CAUGHT |
| One byte of input is read as a header | CAUGHT, by a check that ends the test |
| A long frame with no FIN is a whole message | CAUGHT, by a new test |
| A long compressed frame is a message | CAUGHT, by a new test |
| A long frame with RSV2 is a message | CAUGHT, by a new test |
| A long frame with RSV3 is a message | CAUGHT, by a new test |
| A long continuation frame is a binary message | CAUGHT, by a new test |
| A long frame with the wrong mask is a message | CAUGHT, by a new test |
| A long message past the limit is a message | CAUGHT, by a new test |
| A long message of exactly the limit is none | CAUGHT, by a check that ends the test |
| A long frame that is exactly whole is none | CAUGHT, by a check that ends the test |
| A long frame one byte short of whole is a message | CAUGHT |

`take_message`, against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| Text that is not UTF-8 is taken | CAUGHT |
| A binary message is held to UTF-8 | CAUGHT |
| An unmasked message is not copied | CAUGHT |
| A message is unmasked from the key's second byte | CAUGHT |
| Text that is not UTF-8 leaves the connection open | CAUGHT, by a check that ends the test |

The route, against `zig build test-testing`:

| Mutation | Result |
|---|---|
| `echo_whole` echoes a message that one frame does not echo as it came | CAUGHT |
| `start_placing` places a message that one frame does not echo as it came | CAUGHT |
| A long message echoes uncompressed on a connection that agreed to compress | CAUGHT |
| A message of exactly `compress_len_min` bytes echoes uncompressed | CAUGHT |
| A connection with no extension places no long message | CAUGHT |
| A message past one frame of an echo is echoed in one frame | CAUGHT |
| A message of exactly one frame of an echo is not placed | NOT CAUGHT |
| `echo_whole` writes the echo before a frame the connection has to send | CAUGHT |
| `echo_whole` places a message in room that does not hold it | CAUGHT, by a check that ends the test |
| `start_placing` writes the echo before a frame the connection has to send | CAUGHT, by a check that ends the test |
| `start_placing` places a message in room that does not hold it | CAUGHT, by a check that ends the test |
| A failed tunnel still places a message | CAUGHT, by a check that ends the test |
| A failed tunnel keeps the bytes a piece cut | NOT CAUGHT, and the line is gone |
| A failed tunnel keeps the message's bytes | NOT CAUGHT, and the line is gone |
| A full message gets no room | CAUGHT |
| The bytes placed start again at each piece | CAUGHT |
| The bytes placed leave no place for the header | CAUGHT |
| `GET /ping` and `GET /close` place a message | CAUGHT |
| `GET /ping` and `GET /close` echo a whole message at once | CAUGHT |
| `echo_whole` reads the frame and writes no echo | CAUGHT |
| `echo_whole` reads the header's bytes alone | CAUGHT |
| Text that is not UTF-8 is read again after it failed | NOT CAUGHT |
| The placed echo's writer takes the header alone | CAUGHT |
| A piece that the cut bytes do not end is an error | CAUGHT, by a check that ends the test |
| The bytes after the cut frame are read from the piece's start | CAUGHT |
| The bytes a piece's end cut are not kept | CAUGHT |
| `cut_len_max` holds no control frame | CAUGHT, by a check that ends the test |

- **The first pass did not catch eight.** No test read a compressed payload into no room, and
  each test of a frame that is no whole message used a length of 125 bytes or less, which
  `peek_message` reads by hand. A test of `receive_into` with no room and a test of seven long
  frames now catch them.
- **Two lines reset what nothing reads.** A failed tunnel cleared `cut_len` and `message_len`.
  The connection gives no event after a failure, so no code reads either again. Both lines are
  gone from `fail`, which keeps the one that the Close frame's place needs.
- **A message of exactly one frame of an echo is not placed.** The route then echoes the same
  bytes through the tunnel's `message`. The mutation changes the cost alone, and no test of
  this tree counts a copy. The judge holds the cost.
- **Text that is not UTF-8 is read again after it failed.** `echo_whole` then returns null
  where it returned the frame's length. In both, the next call is `receive_into` on the failed
  connection, which fails the tunnel. A test has no difference to read.
- Four mutations of the first pass did not compile, each for a name left with no use. Each ran
  again in a form that compiles.
