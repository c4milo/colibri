# Design §8 step 123: the server opens a tunnel at the websocket upgrade, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

Step 121 gave an h11 connection the upgrade, and step 122 built the `websocket` module. This
step builds the server's half of ruling 2 of
[decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md): `server` gains the
upgrade. The client's half and the example are later steps.

## Goal

A program answers a request that asks the WebSocket upgrade with the status 101, through
`server.Engine` or through a route of `server.Router`. The connection is then a tunnel. The
program reads the peer's bytes and writes its own, and holds a `websocket.Connection` over them.

## The public names

No root gains a name, and `server` imports no `websocket`.

- `server.Request` gains the field `websocket`: whether the request asks the upgrade. The
  program reads it before it answers with a 101.
- `server.Engine.respond` takes the status 101 for such a request. The server writes the lines
  `upgrade: websocket` and `connection: Upgrade` itself. The program adds the lines of the
  handshake, such as Sec-WebSocket-Accept, which `websocket.handshake` gives it.
- The peer's bytes of the tunnel are `body` events of the request, each with `end` false. The
  program's bytes are the response's body, through `write_body`.
- A stream route of `server.Router` sets `response.status` to 101 in `on_request`. Its `on_data`
  then runs with each piece of the tunnel's bytes, and `response.body()` writes the route's.

## The change

- `src/server/connection/connection_h11.zig`: `start_request` copies h11's `websocket` to the
  request's event. `respond` no longer refuses a 101 to a request that asked the upgrade, and
  `complete` adds the two lines of a 101 (RFC 9110 §15.2.2, RFC 6455 §4.2.2). h11 refuses each
  other 101, which `respond` returns as `StatusInvalid`, and the refusal changes nothing.
- The end of the program's bytes closes the connection. `end_tunnel` runs after each call that
  ends the response, `respond`, `write_body` and `write_trailers` with no line. It sets
  `stopped`, so the connection reads no more and closes once its output is sent (RFC 9112 §9.6).
  The request ends first with `done`, as a response that is whole. This holds for the tunnel of a
  2xx to CONNECT too, which before stayed open after its response's end.
- No deadline of decision 110 runs on a tunnel that waits: `wait_h11` gives `request` for each
  phase that is not `head`. The send deadline holds bytes that the peer does not read, and the
  drain deadline of a shutdown cuts a tunnel that the program does not end.
- `src/server/connection/connection_h2.zig`: `respond` refuses a 101 with `StatusInvalid` (RFC
  9113 §8.6). It took one before, which h2 then wrote as an interim response. h3 refused it
  already.
- `src/server/response/response_internal.zig`: `push` sends the head of a 101 with no body
  byte. Before, a head waited for the first run of the body or for the end.
- `src/server/router/router_pool_stream.zig`: after `on_request`, a response whose status is
  101 opens the tunnel. `open_tunnel` closes the headers and sends the head. It does not call
  `on_data` for the request's end, since the body of the tunnel has none. A function route ends
  its response when it returns, so its 101 opens the tunnel and closes it.

## What the hostile checks reach

The engine hostile check of step 108 and the secure one of step 113 drew no upgrade. Their
driver now draws it (`src/sim/engine_hostile_*.zig`):

- an honest h11 peer sends the GET that asks the upgrade, with a key and a version, beside its
  other requests;
- the program answers a request that asked the upgrade with a 101 at one draw in two, and with a
  101 at its odd draws for each other request;
- the driver holds a 101 that the engine took to a request that asked the upgrade, as the
  violation `SwitchTaken`, and it reopens the body of that request, since the tunnel's bytes
  follow.

`Counts.tunnels` counts the tunnels that opened and `Counts.tunnel_bodies` the `body` events
that came through one. Each check's test requires both above 0.

| Check | Seeds | Tunnels | Tunnel `body` events | Census CRC-32 |
| --- | --- | --- | --- | --- |
| `--engine-hostile-check` | 256 | 87 | 36 | `0xd6ae03e5` to `0x0cceafba` |
| `--engine-secure-hostile-check` | 256 | 15 | 11 | `0xd7cb1516` to `0xfe80f632` |
| `--engine-hostile-check 4096` | 4,096 | 1,237 | 669 | `0xdda2933d` |
| `--engine-secure-hostile-check 4096` | 4,096 | 190 | 123 | `0x55d7263c` |

Each census is the same in Debug and in ReleaseSafe, and no run reported a violation. The
census of the first two moved for three reasons: the peer's new request, the 101 that h2 now
refuses, and the tunnel's end. No other census moves.

## The cost of one request

`bench/call/run_time.sh` counts the instructions of one h11 request through `server.Engine` and
`server.Router` under callgrind (step 104). The counts below are from its `inside` half, run with
no container on the x86-64 Linux machine of this step, with valgrind 3.22.0, on the commit before
this step and on this step. They are a filter's numbers and no document publishes them (decision
32).

| Input | Before | This step |
| --- | --- | --- |
| `wrk` | 9,806 | 9,807 |
| `get` | 11,976 | 11,977 |
| `post` | 18,045 | 18,049 |

A response now compares its status with 101 where the server completes its lines, and the end of
a response's body compares the connection's phase with `tunnel`. The judge has not measured it.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build test` passes: the lint, each module's tests and each `-check` step.
- `zig build sim -- --engine-hostile-check` and `--engine-secure-hostile-check`, in Debug and
  with `-Drelease`: the census above.
- `bench/call/run_time.sh`, its `inside` half with no container, as step 121 ran it: see below.
- Not run: `tools/ci.sh`, the interop scripts, and `zig build sim -- --hostile-from`. No peer of
  another implementation spoke to the tunnel yet: the interop check comes with the example.

Mutations, each measured against `zig build test-server`, and each CAUGHT:

| Mutation | The test that fails |
| --- | --- |
| The request's event drops `websocket` | `connection_upgrade_test.zig`, "a request's head says whether it asks the websocket upgrade" |
| A 101 carries no Upgrade and Connection lines | `connection_upgrade_test.zig`, "a 101 names the upgrade, and the bytes after it are the tunnel's" |
| The end of a tunnel's bytes leaves the connection open | `connection_upgrade_test.zig`, "the end of the program's bytes closes the tunnel's connection" |
| `write_body`, `respond` or `write_trailers` does not end the tunnel, each alone | `connection_upgrade_test.zig`, the three tests of RFC 9112 §9.6 |
| The end of each response stops its connection | 21 tests of `server`, the keep-alive ones among them |
| An h2 connection takes a 101 | `connection_upgrade_test.zig`, "a 101 to a request that asked no upgrade is refused" |
| A route's 101 opens no tunnel | `router_tunnel_test.zig`, "a stream route answers the upgrade with a 101" |
| Each status opens a tunnel in a route | `router_struct_test.zig`, "a head that ends the request still runs on_data once" |
| The head of a 101 waits for a body byte | `router_tunnel_test.zig`, "a stream route answers the upgrade with a 101" |
| A tunnel leaves the headers open | `router_tunnel_test.zig`, the same test, which counts the headers `on_data` adds |
| A 101 that the engine refuses is not cancelled | `router_tunnel_test.zig`, "a stream route's 101 to a request that asked no upgrade cancels it too" |

Four of them ran against `zig build sim -Drelease -- --engine-hostile-check` too, and each is
CAUGHT. The dropped field and the 101 over h2 end the run with the violation `SwitchTaken`. The
tunnel that stays open and the end that stops each connection change the census.

Two more mutations changed no behaviour, so the code that they removed went: a condition that
kept a route's ended 101 from the tunnel's path, and a return that skipped a second push of a
head that was out.
