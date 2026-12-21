# Design §8 step 122: the `websocket` module and its hostile check, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

The owner ruled on 2026-12-19 that RFC 6455 is a module of its own, with its hostile check first,
and that its first version holds the server, the client and permessage-deflate
([decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md), rulings 2 and 3). This
step builds that module. Step 121 gave h11 the upgrade. The upgrade calls of `server` and
`client` are a later step.

## Goal

A module `websocket` that holds what RFC 6455 states after the 101 (Switching Protocols), the
fields of the opening handshake, and permessage-deflate (RFC 7692) with no context takeover. It
does no I/O, holds no clock and allocates nothing. A hostile check drives its connection in both
roles.

## Public names

The list came before the code: the tests of `src/websocket/websocket.zig` hold it.

- **The root** exports `core`, `http`, `constants`, `Connection`, `Role`, `Kind`, `Close`,
  `CloseCode`, and three namespaces: `frame`, `handshake` and `deflate`.
- **`Connection`**, one side of one WebSocket connection:
  - its types `Options`, `Error`, `Failure`, `Event`, `Received`, `SendError`, `Data`, `Sent` and
    `Closed`;
  - `init`, `receive`, `write_data`, `write_ping`, `write_pong`, `write_close`, `has_unsent_frames`,
    `write_pending`, `closed` and `transport_closed`.
- **`CloseCode`** has `is_sendable`.
- **`frame`**, for a program that frames bytes itself: `Header`, `MaskKey`, `Opcode`, `Read`,
  `ReadError`, `header_len`, `mask`, `read_header` and `write_header`.
- **`handshake`**, the fields that h11 does not read: `Accept`, `Key`, `Nonce`, `Protocols`,
  `Request`, `RequestError`, `ResponseError`, `accept_of`, `check_accept`, `key_of`, `names`,
  `protocols`, `read_request`, `response_protocol`, `status_of` and `version`. Each call that
  reads fields takes any lines whose `iterator()` gives an `http.Field` for each line: an
  `http.FieldSection`, the `server.Headers` of a route, the `client.Headers` of a response, or a
  program's own. `Protocols` is a type function over the type of those lines, and
  `deflate.accept` and `deflate.read_response` take the same lines. The server's route and the
  client's program hold no `http.FieldSection`, so a call that took one alone served neither.
- **`deflate`**, permessage-deflate: `Agreed`, `CpuFeatures`, `Encoder`, `Error`, `Header`,
  `Pool`, `PoolOptions`, `ResponseError`, `Slot`, `Storage`, `accept`, `name`, `offer`,
  `read_response`, `response_len_max` and `write_response`. A `Pool` has `init` and `storage`,
  and a `Storage` has `free_count`.
- **`colibri.websocket`** names the module, as the root of `colibri` names each other one
  (decision 170).

The programs that need them are a server that answers a browser's WebSocket, a client that opens
one, and the `server` and `client` modules of the later step. A dependent asked for both roles:
Connect carries streaming calls from a browser over WebSocket (decision 191).

## What the module holds

- **`frame/frame.zig`** reads and writes a frame's header (RFC 6455 §5.2) and applies a mask
  (§5.3). `read_header` refuses an opcode that the RFC reserves, a control frame that is
  fragmented or longer than 125 bytes (§5.5), a 64-bit length with its top bit set, and a length
  in more bytes than it needs. `mask` takes the payload's offset, so a payload is unmasked in
  pieces, a machine word at a time.
- **`handshake.zig`** holds the fields of the upgrade that h11 leaves alone. A server reads the
  key and the version of a request, and `status_of` gives 400 or 426 for a request it refuses
  (§4.2.1, §4.2.2). `accept_of` answers a key (§4.2.2 item 5.4). A client checks the accept value
  and the subprotocol of a 101 (§4.1). `protocols` walks the subprotocols that a request offers.
- **`deflate_offer.zig`** reads and writes the extension in Sec-WebSocket-Extensions (RFC 7692
  §5 and §7.1). A server takes the first offer that it supports, and its answer names both
  context takeover parameters. A client's offer names both, and it fails a response that names
  another extension, the extension twice, `client_max_window_bits`, or no
  `server_no_context_takeover`.
- **`deflate.zig`** holds the payload of a compressed message (RFC 7692 §7.2). A sender removes
  the four bytes `00 00 ff ff` from the end, and a receiver appends them. A decoder comes from a
  pool that the caller places, for the time of one message. An encoder is the caller's.
- **`connection/`** holds `Connection`.
  - `receive` reads at most one event from the caller's bytes: `message`, `data`, `end`, `ping`,
    `pong` or `close`. It unmasks a payload in place, and gives a compressed message's bytes in a
    buffer that the caller passes. It holds each frame to the rules that need the connection:
    the reserved bits (§5.2, RFC 7692 §6.1), the mask of each role (§5.1), the order of the
    frames of a message (§5.4), UTF-8 in a text message and in a Close frame's reason (§5.6,
    §8.1), and the limit of a message's size (§10.4).
  - A rule that the peer breaks fails the connection (§7.1.7). `failure` names the rule, and the
    connection has to send the Close frame with its status code: 1002, 1007, 1009 or 1011.
  - `write_data` writes one frame of a message into the caller's buffer, and fragments a
    payload that the buffer does not hold. A client passes a masking key for each frame. A
    compressed message whose payload already left ends with a frame of no payload.
  - The connection has to send the Pong of the last Ping (§5.5.3) and the Close that answers the
    peer's (§5.5.1). `write_pending` writes one of them a call.
  - After this side's Close frame it writes no frame. After the peer's, it reads none (§1.4).

## The hostile check

`src/sim/websocket_hostile_check.zig` calls one `websocket.Connection` as its peer and as its
program at once, in an order a seed draws (decision 187). Each seed's plan runs twice, and the
two runs must do the same (invariant 6). A seed is a server's connection or a client's and takes
1,024 steps. A connection that failed or closed takes 8 more steps, and then a new one starts.
So does one that took 128 steps. A seed has one of three shapes: **busy**, **deaf**, where the program seldom calls `receive`, and
**honest**, where the peer sends no false value.

- **The peer** (`websocket_hostile_peer.zig`, `websocket_hostile_peer_false.zig`) writes one
  unit a step: a message, whole or in fragments, with control frames between them; a Ping, a
  Pong or a Close; bytes after a Close; or the close of the transport. On a connection that
  agreed the extension, one message in two is compressed. One payload in 32 holds 66,000 bytes,
  so its length takes 64 bits. One unit in 24 holds one of 20 false
  values: a reserved bit, a reserved opcode, a wrong mask, a control frame that is fragmented or
  too long, a length in the long form, a frame out of order, a Close body that breaks a rule,
  text that is not UTF-8, a message past the limit, and bytes that are no DEFLATE.
- **The program** (`websocket_hostile_program.zig`) keeps the contract that each call's doc
  comment states, and chooses the order and the values. It gives `receive` the peer's bytes in
  pieces of any length, with rooms of any length for decompressed bytes. It writes messages in
  pieces, compressed or not, into rooms from 0 bytes up, with Pings, Pongs and Closes between
  the pieces. It makes each call on a connection that failed or closed.
- **The mirror** (`websocket_hostile_mirror.zig`) is a second colibri connection of the other
  role. It reads each frame that the subject writes. So the check holds the two roles to each
  other.

The check requires more than a return of each call. `websocket_hostile_world.zig` names each
violation:

- `receive` consumes no more than it was given, its data lies in a buffer it was given, and an
  error names its failure in the connection.
- A write passes no room.
- `receive` refuses nothing of an honest peer (`HonestPeerRefused`).
- Each event is the frame that the peer wrote, byte for byte, until the peer's first false value
  (`EventDiffers`).
- The mirror reads each frame that the subject writes (`WrittenUnreadable`), and its events are
  what the program's calls gave (`WrittenDiffers`).
- The subject writes no frame after its Close frame (`WrittenAfterClose`).
- `closed` and `transport_closed` agree with the frames that passed (`StateDiffers`).

`src/sim/hostile_calls_test.zig` requires the driver to call each public function of
`websocket.Connection`, and leaves none out.

## What it found

One halt of the connection, at seed 0x181 of the run over 4,096 seeds. Seeds 0 to 255 did not
reach it.

- The program wrote a compressed message with `last` in a room of 16 bytes, which held a part
  of the payload. It then called with no payload and no `last`, and the encoder wrote the rest
  of the block that the first call asked for. It then called with no payload and `last`.
- The message's payload was already sent, and the four bytes that RFC 7692 §7.2.1 removes were
  the bytes held back. So the last call had no payload byte to write, and `write_compressed`
  asserted that such a call does not end a message.
- The call now writes the final fragment with no payload (RFC 6455 §5.2), which ends the
  message at the peer. A unit test makes the three calls for each role, and the mutation that
  restores the old branch is CAUGHT.

No violation was the connection's. The first run of seed 0 stopped with `WrittenDiffers`, and
the fault was the driver's: an encoder holds bytes of a compressed message back, so a control
frame that the program writes after them may leave first (RFC 6455 §5.4). The driver now keeps
the records of control frames and of messages apart.

One fault came from a probe of the encoder, before the check ran: `end_payload` asserted on the
bytes that it held back after it had cleared them. The assertion now comes first.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build test-websocket`: 85 tests pass. They hold the examples of RFC 6455 §5.7 and of
  RFC 7692 §7.2.3, byte for byte.
- `zig build sim -- --websocket-hostile-check`, in Debug and with `-Drelease`, over seeds 0 to
  255: no halt and no violation. The census CRC-32 is `0xcaf7a2a2` in both modes, and
  `zig build test-sim-run` pins it. The seeds are 176 busy, 55 honest and 25 deaf:
  - 4,806 connections: 1,353 failed, 1,449 closed, and 94 of those closed cleanly.
  - The peer wrote 82,022 units, and 156 more waited for room.
  - `receive` ran 197,344 times, consumed 21,947,657 bytes and returned 127,045 events. The
    check compared 126,435 of them with the peer's frames. 10,655 compressed messages and 109
    payloads with a 64-bit length were read.
  - The program made 109,340 calls that can refuse, and 52,647 returned an error value.
  - The subject wrote 27,629 frames and ended 1,072 compressed messages. The mirror read
    40,300 events from them.
  - Each failure but `DecodersExhausted` occurred: `ReservedBitSet` 181, `TextInvalid` 172,
    `OpcodeUnknown` 147, `MessageTooBig` 139, `ControlFragmented` 95, `LengthNotMinimal` 69,
    `CloseBodyInvalid` 65, `ContinuationUnexpected` 63, `ControlTooLong` 62,
    `CloseCodeInvalid` 61, `CompressedBitMisplaced` 59, `LengthInvalid` 58,
    `MessageInterleaved` 56, `FrameUnmasked` 50, `DeflateCorrupt` 43 and `FrameMasked` 33.
- `zig build sim -Drelease -- --websocket-hostile-check 4096`: the first run halted at seed
  0x181 (above). With the fault mended, no halt and no violation: 76,891 connections, 2,046,809
  events and 440,716 frames written, census CRC-32 `0x8b66933e`.
- `zig build sim -Drelease -- --websocket-hostile-check 65536`: no halt and no violation in
  3 min 58 s: 1,232,086 connections, 32,547,116 events and 7,029,097 frames written, census
  CRC-32 `0x371cb1e0`.
- `zig build test` passes: the lint, each module's tests and each `-check` step.
  `zig build graph-check` now compiles `tools/fixtures/quic_imports_websocket.zig`, which must
  fail.
- Not run: `tools/ci.sh`, the interop scripts, and `zig build sim -- --hostile-from` over the
  other checks. No script runs another implementation against the module yet.

### Mutations against the unit tests

168 mutations of the module, each measured against `zig build test-websocket`, and each CAUGHT.

| File | Mutations | What they break |
| --- | ---: | --- |
| `frame/frame.zig` | 21 | each refusal of `read_header`, each boundary of the three length forms, the reserved bits, FIN, the mask bit, and the offset and the last bytes of `mask` |
| `handshake.zig` | 18 | the key that is missing, repeated or invalid, the version, the accept value and its name's case, a subprotocol that is repeated or was not offered, the status of each refusal, and the list's members |
| `deflate_offer.zig` | 20 | each parameter's rule, the bounds of a window, the offer a server takes, the answer it writes, and each response a client fails |
| `deflate.zig` | 11 | the agreed window, a block with BFINAL, the four bytes at each end, the empty window of a message, and the pool's free list |
| `connection/connection_receive.zig` | 49 | each rule of a header, the closing handshake, the status code of each failure, the limit, UTF-8, the mask of a payload read in pieces, and the decoder's release |
| `connection/connection_send.zig` | 35 | each refusal of a write, the opcode and RSV1 of each frame, a frame that fills its room, a message that ends with no payload left, the masks, and the frames the connection has to send |
| `connection/connection.zig` | 14 | the status codes a Close frame may carry, `closed`, `has_unsent_frames`, and the transport's close |

12 of them were NOT CAUGHT at first, and each has its test now:

- a window that the server named, in `deflate.zig` and through a client's connection: two
  payloads with a match at distance 256 and at distance 257;
- a compressed message whose block stays open, so the four appended bytes decode to 2,079 bytes
  of matches: a room that does not hold them, and the limit that counts them;
- a Ping after this side's Close frame, which gets no Pong;
- a failed connection, and one that read the peer's Close frame, which write no data;
- the peer's Close frame, which gives a message's decoder back;
- the transport's close, which ends what the connection has to send and writes;
- a frame that fills a room of 125, 129 and 200 bytes.

### Mutations against the hostile check

36 of those mutations were also measured against `zig build sim -- --websocket-hostile-check`,
the ones whose fault a peer or a program can reach with the values that the driver draws. A
mutation is CAUGHT when the run halts, stops with a violation, or prints another census CRC-32.
35 are CAUGHT:

| How the run stops | Mutations |
| --- | ---: |
| a halt: an assertion or a safety check | 10 |
| `HonestPeerRefused` | 4 |
| `EventDiffers` | 2 |
| `WrittenUnreadable` | 3 |
| `WrittenDiffers` | 2 |
| `WrittenAfterClose` | 4 |
| `StateDiffers` | 3 |
| the census CRC-32 alone | 7 |

One is NOT CAUGHT there: `read_header` takes a 16-bit length of exactly 125. The driver's false
length in the long form is 5 or 300 bytes, and never 125. The unit test of the boundary catches
it, so the driver draws no third length.

Seven mutations change the census alone, and no violation names them:

- a fragmented control frame that is taken;
- a frame with the wrong mask bit that is taken, in each role;
- a message past the limit that is not refused at its header, and one whose bytes are not
  counted;
- data that the program writes after the peer's Close frame;
- a Pong that stays unsent after it was written.

The census counts each failure and each refusal, so the pinned CRC-32 holds them.

## What it does not cover

- A WebSocket connection through `server.Engine`, `server.Router` or `client.ConnectionPool`,
  and over TLS. The later step adds the calls, the example and the section of docs/usage.md.
- Context takeover, and a compressor's window under 32,768 bytes (decision 191).
- The text that a program writes, which `write_data` does not hold to UTF-8.
- A pool with no free decoder. The subject has a pool of its own, which always holds a free
  decoder, so `DecodersExhausted` does not occur there. A unit test holds it.
- The hostile check draws no DEFLATE block by hand. The unit tests hold the two that matter: a
  match past the agreed window, and a block that stays open.
- The time: the module holds no clock, so a Ping's interval and the wait for a Close frame are
  the caller's.
