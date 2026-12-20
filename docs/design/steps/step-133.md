# Design §8 step 133: a request that waits keeps a piece that holds no byte, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

The nightly run of step 114 failed on main on 2026-12-20. Its seed is a seed of the pool hostile
check (step 110), and it names a fault of the client, which step 124 let an honest server reach.
No public name changes.

- **What the nightly run found.** `--pool-hostile-seed 0x6b27c11e` ended with
  `HonestExchangeFailed`. The seed's first life is honest: one h11 connection, whose servers
  answer each request and close nothing.
  - The program asks a websocket upgrade, and then a streamed PUT, which waits behind it on the
    one connection (decision 88).
  - The program hands the PUT a piece of no bytes that does not end the body. The pool reports
    `body_taken` at once.
  - The 101 arrives. The connection is then the tunnel's, and it refuses the PUT (step 124).
  - The pool does not move the PUT, and reports `finished` with the result `closed`. No server
    read a byte of it.
- **The cause.** `slots.hand` gave up a piece of no bytes at once, whatever the stage of its
  request: such a piece has nothing to write. The pool takes each `body_taken` as the end of its
  moves, because after it the pool holds no copy of the request (decision 153 ruling 3). So one
  piece of no bytes ended the moves of a request that no connection had written.
  - A piece that holds bytes never did so. A connection gives it up after its bytes went out,
    and the bytes follow the head.
  - The fault is older than the upgrade. Over h2 and h3 a GOAWAY refuses a request not yet
    written the same way (RFC 9113 §6.8, RFC 9114 §5.2). No honest server of the check sends
    one, so no seed showed it. Step 124 gave an honest life a refusal of its own: the 101.
- **The fix.** A request that waits keeps a piece of no bytes until its head goes out.
  - `slots.hand` gives such a piece up at once for a slot that is `sent` alone.
  - `Slot.head_written` sets a slot `sent`, and then gives up a held piece of no bytes that does
    not end the content. h11's `write_head`, h2's `open` and h3's `open` call it where each set
    the stage before.
  - A piece of no bytes that ends the content stays as it was: the content's end writes it.
  - The model allows both orders. `TakeBody` of `spec/tla/client_exchanges` takes a piece of a
    `queued` exchange or of a `sent` one, so the client now runs a part of what the model
    allows.
- **What a program sees.** The `body_taken` event of such a piece comes once the request's
  head went out, and not at the call. `PieceHeld` answers `write_body` until then, as it does
  for a piece that holds bytes. A request refused before its head goes on another connection
  with its piece, and does not end `closed`.
- **What the fix leaves open.** A request whose head went out, and that a server then refuses,
  still ends `closed` after any `body_taken`, a piece of no bytes included. Decision 153 ruling
  3 rules it so.
- **The checks.** Run on x86-64 Linux, Zig 0.16.0.
  - `slots_test.zig` holds the tests of `slots.zig`, split out for length, and two new ones: a
    request that waits keeps the piece until its head, and the head takes no piece that holds
    bytes or ends the content.
  - `connection_streamed_test.zig` holds the rule over h11 and over h2, and
    `quic_connection_test.zig` over h3: no `body_taken` before the head, and one with it.
  - `pool_tunnel_test.zig` holds the seed's case: the PUT behind the upgrade reports no piece
    taken, stays the pool's at the 101, and goes out on the connection that the pool opens
    after the tunnel's end.
  - `pool_hostile_check.zig` holds a test that runs the seed, which must end with no
    violation. `zig build sim -Drelease -- --pool-hostile-seed 0x6b27c11e` passes.
  - The moment of a `body_taken` event changes the draws after it, so the census of seeds 0 to
    255 changes in the pool hostile check, to `0xfd1939b3`, and in the pool secure hostile
    check, to `0x8602e9a1`. `zig build test-sim-run` gives both in Debug and in ReleaseSafe.
  - `zig build sim -Drelease -- --hostile-from 0x6b27b929`, the nightly run's first seed,
    passes: 4,096 seeds of each of the nine hostile checks.
  - `tools/client_trace.sh` and `tools/pool_trace.sh` pass: 72 of 72 and 64 of 64 traces are
    behaviors of `spec/tla/client_exchanges`.
  - `zig build test` passes.
  - 7 mutations, each **CAUGHT** by `zig build test-client`:

    | Mutation | Result |
    | --- | --- |
    | `hand` gives up a piece of no bytes at once, whatever the stage, as before | CAUGHT: 6 tests, and the seed ends with `HonestExchangeFailed` |
    | `head_written` gives up no piece | CAUGHT: 6 tests |
    | `head_written` gives up a piece of no bytes that ends the content too | CAUGHT: 1 test |
    | h11 sets the stage and does not call `head_written` | CAUGHT: 3 tests |
    | h2 sets the stage and does not call `head_written` | CAUGHT: 1 test |
    | h3 sets the stage and does not call `head_written` | CAUGHT: 1 test |
    | `hand` gives the piece up for a `queued` slot, and not for a `sent` one | CAUGHT: 7 tests |
