# Design §8 step 109: the h11 hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 105 to 108 gave the h2, QUIC and h3 connections and `server.Engine` a check whose driver
is the peer and the program at once
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). This step adds
the same check for the h11 connection.

## Goal

A check that calls one h11 connection as its peer and as its program at once, in an order a seed
draws, and requires each call to return.

## What the check is

`src/sim/h11_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). A seed is a server's connection or a client's, in cleartext, and takes 1,024
steps. A connection that failed or closed takes 8 more steps, and then a new one starts. A seed
has one of three shapes:

- **busy**: peer and program as below.
- **deaf**: the same, and the program seldom calls `receive`.
- **honest**: the peer sends no false value. A `receive` that refuses its bytes is the violation
  `HonestPeerRefused`.

- **The peer** (`h11_hostile_peer.zig`, `h11_hostile_peer_body.zig`) writes one unit of bytes a
  step: a message, several messages, bytes that are no message, or the close of the transport.
  A body has a Content-Length, is chunked, is coded in `gzip` or `deflate`, or runs until the
  close. One value in 32 is false: a start line of another shape, a line end that is no CRLF, no
  Host or two, a head past a limit, a chunk size that is false, and a response that no request
  asked for.
- **The program** (`h11_hostile_program.zig`) keeps the contract that each call's doc comment
  states, and chooses the order and the values. It gives `receive` the peer's bytes in pieces of
  any length. It writes a response before the request ended, a second response, a body piece
  with no body or after its end, and a piece of no bytes. It writes into rooms of 0, 1, 8, 64
  and 4,096 bytes, and makes each call on a connection that failed or closed.

The check (`h11_hostile_world.zig`) requires more than a return of each call. `receive` consumes
no more than it was given, and its data lies in a buffer it was given. A `receive` that returns
an error names the failure in the connection. No write passes its room.

## Public names

None. The check calls `h11.Connection`'s public functions and reads its fields.

## What it found

Three halts, each from an order or a value of the program's calls that no doc comment forbade.
All three are fixed in this step.

- **A body piece of no bytes.** `write_body` with no bytes and `count_body` of 0 halted on an
  assertion in `connection_body.zig`, seed `0x0`. Each now does nothing.
- **`write_end` after `transport_closed`.** A server's response had its body open when the
  transport closed. `write_end` halted at `assert(target.phase == .waiting)` in
  `finish_response`, seed `0x2f`. It now returns `error.ConnectionClosed`, as `write_body` does.
- **A `discard` bound under a searched line.** The program read a chunked request body, and the
  search for a chunk-size line's end had read more bytes than `discard_len_max`. The program
  then ended its response. The `discard` phase gave the search fewer bytes than it had read, and
  `Search.find` halted on its assertion, seed `0x6b`. The body cannot end within the bound, so
  the connection now closes (RFC 9112 §9.3).

## What it does not cover

- TLS, whose records `src/tls` reads, and a tunnel after CONNECT.
- The bytes the connection writes, which the driver does not parse.
- A `receive` that gets fewer bytes than the call before it did not consume, which its doc
  comment forbids.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --h11-hostile-check` over seeds 0 to 255: no halt and no violation. 176
  seeds were busy, 55 honest and 25 deaf. 4,344 connections started, 470 failed and 1,333 were
  closed by the peer. `receive` ran 62,563 times, consumed 1,032,935 bytes and reported 14,714
  events. The program made 101,201 calls that can refuse, and 81,322 refused. The census CRC-32
  is `0x9fca1acb`. Step 112 changed three rules of the server connection, and the census
  CRC-32 over the same seeds is `0x9446e53b` since then.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.

Mutations, each against `zig build test-h11`:

| Mutation | Result |
| --- | --- |
| Delete the return for a piece of no bytes in `write` | CAUGHT |
| Put the assertion back in place of the return in `count` | CAUGHT |
| Delete the return for a count of 0 in `count` | CAUGHT: a chunk then starts with a CRLF |
| Delete the refusal of a closed connection in `write_end` | CAUGHT |
| Set the searched-line condition of `discard_body` to false | CAUGHT |

Before each fix, the check halted at the seed named above with that order in the program.
