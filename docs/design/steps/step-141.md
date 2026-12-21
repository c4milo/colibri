# Design §8 step 141: no request waits behind the upgrade in a pool, 2026-12-21

[Design §8, the build plan](../../design.md#8-build-plan)

Main's nightly run of 2026-12-21,
[50791652356](https://github.com/c4milo/colibri/actions/runs/50791652356) at 07d509fa, failed the
pool hostile check at seed 0x6b292f6a with `HonestExchangeFailed`. The seed fails at v0.29.0 and
passes at v0.28.4. `git bisect` names d6356367, which took the websocket upgrade through a pool
(design §8 step 124). On 2026-12-21 the owner chose "Queue nothing behind", and a fix before
v0.29.1. Decision 191 records the amendment.

## Goal

- A request after a websocket upgrade, in a pool of one TCP connection, ends as its honest
  server answered it.
- Each honest life of the pool hostile check ends each exchange with a response again.

## What the seed did

The life is honest, over h11, with one TCP connection. Prints at each place where the client
ends an exchange `refused` gave the path.

- The pool gave the connection an upgrade and then exchange 6, a GET with a streamed response.
  h11 pipelines in a pool of one TCP connection (decision 88), so exchange 6 waited on the
  connection behind the upgrade.
- The 101 refused exchange 6 and four others (`connection_h11_tunnel.on_final_head`). The pool
  moved each, and each move counted (decision 124).
- On the next connection exchange 6 waited behind another upgrade, and that 101 refused it
  again. `moves_max` is 1, so at 1.000794 simulated seconds the pool gave it to the program
  `refused`.

## The change

- **`pool_connection.takes`.** A TCP connection that holds a request asking the upgrade, queued
  or sent, takes no exchange. The pool holds each later request back until that exchange ends,
  as it does for a connection whose slots are full. `assign_waiting` runs at each `finished`, so
  the requests then go on.
- **Only a pool of one TCP connection changes.** A pool of more gives an h11 connection one
  exchange at a time, and a pool that may speak h2 or h3 takes no upgrade.
- **After a 101 the request goes on the next connection.** The connection drains at the 101, as
  before, and the pool opens the next one at the tunnel's end. After any other status the
  request goes on the same connection.
- **The connection still refuses what waited at a 101.** No program reaches that through the
  pool, since `client` exports the pool and no connection. The connection's own tests keep it.

## Tests

- **`pool_tunnel_test.zig`.** Three new tests, each over both pools: "a request behind two
  upgrades is answered", "a request behind a queued upgrade waits in the pool", and "a request
  behind a refused upgrade waits for its end". The test "a request behind the upgrade waits for
  the tunnel's end" now reads that the request is not on the connection.
- **`pool_hostile_check.zig`.** A test runs the seed that found the fault,
  `seed_request_behind_two_upgrades`.
- **The digests.** The pool hostile check's census moved from 0xfd1939b3 to 0x09280643, and the
  pool secure hostile check's from 0x8602e9a1 to 0x0705c237, in Debug and in ReleaseSafe. Every
  other census of the simulator kept its value.
- **The nightly's range.** `zig build sim -Drelease -- --hostile-from 0x6b2922db` printed "10
  checks, 4096 seeds of each from 0x6b2922db, no halt and no violation".

## Mutations

Each mutation ran `zig build test-client`. The first ran `zig build test-sim-run` too.

| Mutation | Result |
| --- | --- |
| `takes` reads no upgrade | CAUGHT, the three new tests and the test of the tunnel's end in both pools; the seed's test and both census tests |
| A queued upgrade does not count | CAUGHT, 8 tests in both pools, the queued upgrade's among them |
| A sent upgrade does not count | CAUGHT, the refused upgrade's test in both pools |
| Any live request counts, an upgrade or not | CAUGHT, 20 tests of pipelining and of h2 |

## Checks met

On 9a6c4edc, which is c2918077 with this step's fix, on x86-64 Linux:

- `zig build test --summary all`: 495 of 495 steps succeeded, and 4,900 of 4,902 tests passed,
  with 2 skipped.
- `zig build test-sim-run` and `zig build test-sim-run -Drelease`: every test passed, with the
  new digests.
- `zig build examples`: every example passed.
- `zig build lint`: every rule passed, and 15,529 functions scored at most 15.
- `bash tools/doc_snippets.sh`: "every Zig block is an excerpt of code that runs".
- `tools/websocket_interop.sh`: "every WebSocket check passed", Python's client against the
  server and colibri's client against Python's server, in cleartext and over TLS.

## What it does not cover

- **A request after a refused upgrade waits longer.** It goes out once the program has read the
  body of the response that refused the upgrade, and not at that response's head.
- **The TLA+ model of the client's exchanges holds no upgrade,** so it does not state the rule.
