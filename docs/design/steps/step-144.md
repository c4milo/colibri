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
