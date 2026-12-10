# Design §8 step 105: the h2 hostile check, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

A review of 2026-12-09 found six ways to halt a process that runs colibri, and two of them were in
`h2`. No check ran the order of calls that five of the six needed
([decision 187](../../decisions/0187-a-baseline-holds-each-files-halt-sites.md)). This step adds
the check for `h2`. The other connections follow, each in a step of its own.

## Goal

A check that calls one `h2.Connection` as its peer and as its program at once, in an order a seed
draws, and requires each call to return.

## What the check is

`src/sim/h2_hostile_check.zig` runs each seed's plan twice, and the two runs must do the same
(invariant 6). A plan is a role, client or server, and one of three shapes:

- **busy**: the program writes what colibri owes at some of its steps.
- **stalled**, one seed in 4: the program writes its preface and then nothing, as when the peer
  reads nothing.
- **flood**, one seed in 16: the program writes nothing, and at one step the peer sends full DATA
  frames that carry more than 2^31-1 bytes (RFC 9113 §6.9.1).

A seed takes 1,024 steps. Each is one frame of the peer or one call of the program, or a burst of
one. One burst in 4 is longer than the stream table.

- **The peer** (`h2_hostile_peer.zig`) sends well-formed frames: colibri's header writer writes
  each header, and each payload has its type's length. Most values are an honest peer's. One in
  32 is false: stream 0, a stream that never opened, an END_HEADERS flag on a block that goes on,
  an increment of 0, a setting past its bound. A field block may end in a later CONTINUATION
  frame, or in none.
- **The program** (`h2_hostile_program.zig`) keeps each call's contract, and chooses only the
  order: a call between any two frames, on any stream but 0, and on a connection that failed.
- **A connection that failed** takes 8 more steps. Then the driver starts a new one in the same
  run.

The check requires five things of each call (`h2_hostile_world.zig`). `receive` takes a whole
frame or none. Its error means `has_failed`. It reads no frame once the connection failed. A write
returns no more than its room. A new connection writes its whole preface. A halt inside colibri
stops the run, so `zig build sim -- --h2-hostile-check` prints each seed before it runs it.

## Public names

None. The check calls `h2.Connection`'s public functions and `h2.frame.write_header`. It reads
one field, `Connection.failure`, to count the error code of each failure.

## What it does not cover

- `release_stream` and `write_data_header`. Each has a contract over what the program read
  before, which the driver does not track.
- A program that names stream 0. `Streams.lookup` asserts that a caller names none, and
  `write_trailers`, `reset_stream` and `widen_stream_window` reach that assertion. Their doc
  comments do not state the rule. The owner decides whether the calls state it or return
  `error.StreamNotSendable`.
- Bytes that are not well-formed frames, which `h2_input_check.zig` draws.
- h2 over TLS, `server.Engine` and `client.ConnectionPool`, which hold state of their own above
  the connection.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build sim -- --h2-hostile-check` over seeds 0 to 255: no halt and no violation. 6,377
  connections started and 6,162 failed. `receive` took 742,702 frames of 806,166 and returned
  81,073 events. The program made 1,118,715 calls that can refuse, and 619,738 refused. The census
  CRC-32 is `0x9ac4ea00` in Debug and with `-Drelease`.
- `zig build test-sim-run` runs the same seeds and pins that CRC-32.
- `zig build sim -Drelease -- --h2-hostile-check 16384`: no halt and no violation over 397,263
  connections and 55,575,399 frames.

Mutations, each against `zig build sim -- --h2-hostile-check`:

| Mutation | Result |
| --- | --- |
| Delete the refusal in `count_connection_window` (the fix `b7f5b59`) | CAUGHT, seed `0xd1`: the assertion in `add_connection_increment` |
| Delete the skip in `drop_oldest_closed` (the fix `2a7a9df`) | CAUGHT, seed `0x79`: the access of `.live` in `finish` |
