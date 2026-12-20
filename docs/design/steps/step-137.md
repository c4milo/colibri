# Design §8 step 137: a compressed message's payload is held to the message limit, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

`websocket.Connection` held a compressed message to `message_len_max` after decompression alone.
A peer could send a compressed message whose frames held far more payload bytes than the limit,
and the connection read each one while the payload decompressed to few bytes. The owner ruled
on 2026-12-20 that the payload of a compressed message holds `message_len_max` bytes at most, the
limit that its bytes after decompression keep.
[Decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md), as amended on
2026-12-20, records the ruling.

## Goal

A frame of a compressed message that takes the message's payload past `message_len_max` fails
the connection at its header, before a byte of its payload is read. The failure is
`MessageTooBig` with the status code 1009, and the message's decoder goes back to its pool. The
bound on the bytes after decompression holds as before.

## The check

- **`check_payload_len`** in `src/websocket/connection/connection_receive.zig` holds each data
  frame's header to the limit. A frame of a message that is not compressed is held as before. A
  frame of a compressed message is held to `message_len_max` less the payload bytes that the
  message's earlier frames stated, and its length is then added to that count. The line cites
  RFC 6455 §10.4, which asks for a limit on frame sizes and on the total size of a message after
  reassembly. RFC 7692 states no limit: its §8 names the CRIME exploit alone.
- **`reading_compressed_len`**, a field of `Connection` beside `reading_len`, holds the count.
  `init` and `start_message` set it to 0, where they set `reading_len`.
- **A control frame does not count.** `read_control` reads a control frame between two fragments
  and does not change the count (RFC 6455 §5.4).
- **Two assertions on the compressed path alone.** The message holds its decoder at the check,
  and the count stays at or under the limit after the addition. A frame of a message that is not
  compressed runs the check that it ran before.
- **No public name changes.** The doc comments of `Options.message_len_max`, of
  `Failure.MessageTooBig` and of `constants.limits.message_len_default` name both bounds, and so
  does docs/usage.md.

## The tests

In `src/websocket/connection/connection_deflate_test.zig`, over the frames of RFC 7692
§7.2.3.1, whose payload holds 7 bytes and decompresses to the 5 of "Hello":

- A payload of 7 bytes under a limit of 7 is read, and so is a second such message on the same
  connection. Under a limit of 6, the header alone fails the connection with `MessageTooBig` and
  1009, and the pool has each decoder back. `receive_into` refuses the same header.
- The message in two frames, of 3 and 4 payload bytes, is read under a limit of 7. Under a limit
  of 6, the second frame's header fails the connection, and the pool has each decoder back.
- A Ping of one byte between the two frames does not count: the message is read under a limit of
  7.
- The test of the bound after decompression read "Hello" under a limit of 5, which its payload
  of 7 bytes passes. It now sends a text of 2,160 bytes that DEFLATE shortens. The text is read
  under a limit of 2,160, and fails with `MessageTooBig` and 1009 under a limit of 2,159.

## The hostile check

`zig build sim -- --websocket-hostile-check` failed at seed 0 with `HonestPeerRefused` once the
check was in. The honest peer of `src/sim/websocket_hostile_peer.zig` compressed messages of up to
the limit's length, and a payload of DEFLATE may be longer than its bytes: an empty message takes
1 byte, and the binary pattern does not shorten. The check's rule is that `receive` refuses
nothing of an honest peer, so the honest peer now sends uncompressed a message whose payload
passes the limit, as RFC 7692 §6 lets a sender choose. The draws of a seed do not change at that
point.

The false peer reaches the new refusal. Its compressed message past the limit has a payload past
the limit where DEFLATE does not shorten the pattern, and its compressed text that is not UTF-8
can have one past a limit of 0 or 5. With a probe that printed each refusal, the 256 seeds made 29
refusals at a header and 8 of compressed messages after decompression. Each refusal at a header
was at the first frame of its message: no false value sends a compressed message past the limit
in two frames. The unit tests above hold that branch.

| Census | `census_crc32_expected` | `compressed_read` | Failures | `MessageTooBig` |
|---|---|---|---|---|
| Before, at origin/main 2891902c | `0xbb038f69` | 10,378 | 1,306 | 141 |
| After, Debug and ReleaseSafe | `0xd96686aa` | 7,613 | 1,329 | 142 |

The honest peer's uncompressed messages draw for a control frame between their fragments, so
the seeds take other paths from that unit on, and the other counts move with them.

The golden corpus holds no websocket file, and `zig build golden-check` passes.

## Instructions

The gate of `zig build instructions` refused to compare on this machine, whose valgrind is
cachegrind 3.22.0: `bench/instructions.zon` names 3.26.0. `zig build instructions-rewrite`
counted each case on origin/main and on this step into a scratch copy, and the committed file did
not change:

| Case | Before | After |
|---|---|---|
| `echo-64` | 973 | 974 |
| `echo-16k` | 13,767 | 13,768 |
| `echo-text-1k` | 2,163 | 2,164 |
| `echo-deflate-1k` | 104,458 | 104,477 |
| `echo-into-64` | 682 | 673 |
| `echo-into-16k` | 4,298 | 4,289 |
| `echo-whole-64` | 239 | 239 |
| `echo-whole-16k` | 3,990 | 3,990 |
| `client-64` | 968 | 969 |
| `handshake` | 3,908 | 3,909 |

Each case moves less than 2%. A first form asserted that a message was being read before the
branch, and cost `echo-64` 6 instructions. The assertions now run on the compressed path alone.

## Mutations

Each mutation ran against `zig build test-websocket`:

| Mutation | Result |
|---|---|
| The check of a compressed frame is gone | CAUGHT, at the assertion and by both tests; without the assertion, both tests fail |
| The check runs at a message's first frame alone | CAUGHT, by the test of two frames; also without the assertion |
| `read_control` adds a control frame's payload to the count | CAUGHT, by the Ping between two frames |
| `start_message` does not set the count to 0 | CAUGHT, by the second message under the limit, and by a test of `receive_into` |
| The count does not grow at a header | CAUGHT, by the test of two frames |
| `>=` for `>` | CAUGHT, by the payload of the limit, in one frame and in two |
| The limit takes one byte more | CAUGHT, by the payload of one byte more; also without the assertion |
| The refusal does not give the decoder back | CAUGHT, by the pool's count in both tests |

The honest peer's rule undone failed `zig build sim -- --websocket-hostile-check` at seed 0 with
`HonestPeerRefused`, as the check did before the peer had the rule.

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0.

- `zig build test-websocket --summary all`: 51 of 51 steps succeed, and 114 of 114 tests pass.
- `zig build sim -- --websocket-hostile-check` and the same with `-Drelease`, ReleaseSafe: no
  violation, and both print `crc32=0xd96686aa`.
- `zig build test --summary all`: 495 of 495 steps succeed, and 4,882 of 4,884 tests pass, with
  2 skipped. The two tests more than step 136's are the new ones of the payload.
- `tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.

## zlib's margin, after CI failed

CI failed on f3ce6186 in `tools/websocket_interop.sh`. Python's websockets library compresses
each message, and its 64 KiB of random bytes came out of DEFLATE past the limit, so the
connection failed the message with 1009. The owner ruled on 2026-12-20 that the payload's bound
adds zlib's margin (decision 191 as amended again that day).

- **The measure.** zlib under Python 3.13, over 64 KiB of `os.urandom`, flushed as RFC 7692 §7.2.1
  writes a message: 21 bytes past at zlib's default settings, 161 bytes past at the memory level
  5 that Python's websockets sets, and 3,739 bytes past at the worst of a memory level of 1 to 9
  and a window of 9 to 15 bits. zlib's `compressBound`, 33 bytes past at 64 KiB, which the owner
  ruled first, holds at the default settings alone. The interop failed under it too.
- **The bound.** `compressed_len_max` in `connection_receive.zig` gives zlib's `deflateBound` for
  a raw stream under any settings: the limit, `(limit + 7) >> 3`, `(limit + 63) >> 6`, and 5
  bytes, each sum saturated. `check_payload_len` holds a compressed message's payload to it at
  each frame's header. `constants_policy.zig` names the terms, `compressed_margin_terms` and
  `compressed_margin_len`.
- **The tests.** A test pins the bound at 0, 1, 4,096, 65,536, `message_len_default` and the
  largest `u64`. The payload tests send "Hello" after three DEFLATE blocks of no bytes (RFC 1951
  §3.2.4), 22 payload bytes that decompress to 5: one frame, two frames, and two frames with a
  Ping between. The limit 14 reads them, since its bound is 22, and the limit 13 fails each at the
  header that passes 21.
- **The hostile check's census moves to `0x261238a6`.** A false peer's compressed payload between
  the limit and the bound is now read, where it was refused. Debug and ReleaseSafe give the same
  census, and seeds still reach `MessageTooBig` on 130 connections. The honest peer sends a
  message uncompressed when its payload passes the limit, which stays honest under the bound.

Mutations, each against `zig build test-websocket`:

| Mutation | Result |
| --- | --- |
| The bound is the limit, with no margin | CAUGHT |
| No `(limit + 7) >> 3` term | CAUGHT |
| No `(limit + 63) >> 6` term | CAUGHT |
| The first term not rounded up | CAUGHT |
| The second term not rounded up | CAUGHT |
| A shift of 4 for 3 | CAUGHT |
| A margin of 4 bytes for 5 | CAUGHT |
| `>=` for `>` at the bound | CAUGHT |
| A sum that wraps | CAUGHT |

Checks met on 2026-12-20, on the same machine:

- `zig build test-websocket`: every test passes.
- `tools/websocket_interop.sh`: every WebSocket check passed, in cleartext and over TLS, with
  64 KiB of random bytes from Python's websockets compressed.
- `zig build sim -- --websocket-hostile-check`, and the same with `-Drelease`: no violation, and
  both print `crc32=0x261238a6`.
- `zig build test --summary new`: 492 of 495 steps succeed, and 4,883 of 4,887 tests pass, with 2
  skipped, before the census was pinned anew. One failure is the census. The other is
  `udp_h3_files`, which writes its file into `./.zig-cache`, and the worktree that ran it kept its
  cache elsewhere. Then `zig build test-sim-run` and `zig build test-testing-udp` pass.

## What it does not cover

- **A hostile seed past the limit in two frames.** The false peer sends its compressed message
  past the limit in one frame. The unit tests hold a refusal at a later frame.
- **A sender that keeps to the limit.** `write_data` compresses what a program gives it, and does
  not compare the payload with the peer's limit, which it does not know. A program that sends an
  incompressible message near its peer's limit sends it uncompressed.
