# Design §8 step 144: a program wakes a request that waits, 2026-12-22

[Design §8, the build plan](../../design.md#8-build-plan)

[Issue 130](https://github.com/c4milo/colibri/issues/130): a route that needs something of the
program, such as a row of a database, could wait only by its timer. This step adopts
[decision 199](../../decisions/0199-a-program-wakes-a-request-that-waits.md), which the owner has
not ruled.

## Goal

A route keeps a name for its request and returns. The program later wakes the request by that
name, on the server's thread, and the route's `next` runs again.

## The change

The names a program reaches:

| Name | What it does |
| --- | --- |
| `server.RequestHandle` | names a request: 64 bits, with `none`, `token` and `from_token` |
| `RequestContext.handle` | returns the handle of the request |
| `RequestContext.now_ns` | returns the instant of the event that the callback handles |
| `server.Router.wake`, `colibri.Server.wake` | asks for the route's `next`, and returns whether the request is open |
| `server.Engine.wake`, `server.Event.wake` | the engine's part: a mark on the request, which a later `receive` reports |

The router's part is in `router_pool_resume.zig`, beside the timer of decision 192. No limit
changes, and no module takes a new dependency.

## Tests

- The engine's tests cover h11, h2 and h3 in `engine_wake_test.zig`.
- The router's tests are in `router_wake_test.zig`: a stale handle, a word that no request gave, a
  generation that wraps, and a wake from inside a route.
- `fake_host_wake_test.zig` wakes a request of a hosted server between turns.
- The hostile simulation takes a `wake` step, with stale handles, and each of its checks needs at
  least one wake. The new step changes two recorded digests.
- `examples/colibri_hosted` answers `/report` after a wake.

## Mutations

Each mutation ran `zig build test-server`, and the last one `zig build test-colibri`.

| Mutation | Result |
| --- | --- |
| `Engine.wake` does not touch the slot | CAUGHT, the engine's and the router's wake tests |
| A reported wake stays set | CAUGHT, the engine's wake tests |
| A TCP poll reports no wake | CAUGHT, the engine's h11 and h2 wake tests |
| A QUIC poll reports no wake | CAUGHT, the h3 wake test |
| A request that ends keeps its wake counted | NOT CAUGHT, then CAUGHT by a new test of the table's count |
| Each call of `wake` counts | NOT CAUGHT, then CAUGHT by the same new test |
| The generation stays when a request ends | CAUGHT, the stale handle's test and the wrap's |
| The handle check skips the generation | CAUGHT, the stale handle's test |
| The handle check skips `used` | NOT CAUGHT, as below |
| The handle check skips the bound | CAUGHT, the test of a word that no request gave |
| No wake after `next` used its calls | CAUGHT, the router's timer test |
| `now_ns` returns 0 | CAUGHT, the test of a wake from inside a route |
| A hosted server's `wake` asks for no drain | NOT CAUGHT, then CAUGHT once the test let the pair settle first |

The guard on `used` has no test that fails without it. The generation advances when a request
ends, so no handle that a route kept names an entry with no request. The guard stays for a word
that a program makes up.

## Checks met

Run in a Linux container, on main's 2b7a9ec8 with the change:

- `zig build test --summary line`: 495 of 495 steps, 4,916 of 4,918 tests passed, 2 skipped.
- `zig build lint` and `zig build fmt`: both pass.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build examples`: each example passes.
- `tools/examples_fetch_check.sh`: it failed in CI on the first commit, since the examples name
  `wake` and pinned 1e30346d, which lacks it. A second commit moved each pin to 94725eaa, which
  holds it, and each project then fetched it and passed.

`zig build verify` was not run.

## A wake that a send hid, fixed on 2026-12-24

The nightly run of `tools/hostile_seeds.sh` failed at seed 0x6b2bc2e2 of the engine hostile check,
with `WakeWrong`: the engine reported nothing more while a request still waited for its `wake`.

- **The cause.** Step 140 lets `output_stream` note that a poll at its instant would report
  nothing, and the engine skips that poll. The test of that note, `poll_finds_nothing`, read the
  timers and the responses that wait for room. This step added the wakes, and did not add them to
  that test. So a program that woke a request and then began a send, both at one instant, got no
  `wake` until something else queued the connection.
- **What it reached.** Only h11 in cleartext skips the poll. The request went on at its next event,
  or at its timer, which decision 199 requires of a route that waits. v0.30.0 has no `wake`, so no
  release held the fault.
- **The fix.** `poll_finds_nothing` returns false while the connection's table counts a wake.
- **The tests.** `engine_empty_poll_test.zig` wakes a request before a send begins and after it.
- **The digest.** Some wakes of seeds 0 to 255 come sooner, so the engine hostile check records
  0x10aac18b, which the Debug and the ReleaseSafe build both give. No other digest moved.

| Mutation, against `zig build test-server` | Result |
| --- | --- |
| No test of the wakes in `poll_finds_nothing` | CAUGHT, the wake before the send, and seed 0x6b2bc2e2 |
| `wake` leaves the note of an empty poll | CAUGHT, the wake after the send |
