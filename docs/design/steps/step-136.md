# Design §8 step 136: the tunnel flood check and a model of the hold, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

The judge's latency run of step 135 failed where a client kept 64 messages on their way: the
engine read a tunnel while its response waited for room, and the echoes that waited filled the
router's memory. [Decision 196](../../decisions/0196-a-tunnel-whose-response-waits-reads-no-byte.md)
ended it. No test or check had found it first: the throughput loads keep 4 messages on their way,
the engine hostile check writes no echo, and the flood test of step 135 runs one sequence of
sizes. The owner asked on 2026-12-20 for a simulator check that floods tunnels while sends take
random lengths, and for a TLA+ model of a tunnel's reads, sends and `writable`. This step adds
both.

## Goal

A check that runs the engine's code under any order of a peer's writes, the engine's reads, the
program's echoes and the sends of random lengths. It fails when the engine reads a tunnel whose
response waits, as it failed before decision 196, and it runs in `zig build test`. A model that
states the rule apart from the sizes, so a later change of a read or an output size cannot hide
it again.

## The check

`src/sim/tunnel_flood_check.zig` and `src/sim/tunnel_flood_world.zig`, with the limits of
`src/sim/constants_tunnel_flood.zig`:

- **One engine of two TCP slots in cleartext.** Each slot holds a peer that asks the websocket
  upgrade. The program answers 101 and keeps reading, so each peer's later bytes are its
  tunnel's.
- **The peers write as fast as their sockets take.** A write is a byte, 7, 512, 4,096, 16,392
  or 65,536 bytes, when it fits the socket's 65,536 bytes, the test server's read.
- **The program echoes each byte.** It writes each `body` with `write_body`, and holds what the
  engine did not take until the response's `writable`, in a memory of 65,536 bytes for each
  tunnel, as the router holds a route's bytes. A run that fills it is the violation
  `MemoryFull`.
- **Sends take random lengths.** A send copies into a room of 0 to 65,536 bytes, or takes that
  many bytes where the engine holds them (decision 176). A seed's plan sends at one in 1, 4 or
  16 of the sends it draws: as fast as the peers write, or as a slow client reads.
- **The bytes are a pattern.** Byte `n` of a tunnel is `n % 251`. The driver checks each byte
  the engine reports, and each byte it sends, against its place.
- **A drain ends each seed.** After 1,024 steps the peers write no more, and each step sends
  everything and delivers each socket's bytes, until every byte written came back.

The check requires that no request and no connection ends, that the engine reports each byte
once and in its order, and sends each echo once and in its order. It requires the drain to end
within 256 steps. Each seed runs twice and must do the same, and the census of its 256 seeds is
pinned. `zig build sim -- --tunnel-flood-seed <hex>` runs one seed, `--tunnel-flood-check
[seeds]` runs a range, and `--hostile-from` runs 4,096 seeds of it each night with the hostile
checks.

## What it found

On the tree of step 135 with the hold, no violation. On 4 x86-64 cores, Zig 0.16.0:

- `zig build sim -- --tunnel-flood-check` and the same with `-Drelease`, ReleaseSafe, print the
  same census: `crc32=0x9ebcb609`. The 256 seeds made 79,417 deliveries, of which 67,723 consumed
  no byte while the connection's response waited. Responses waited 9,304 times, and 9,304
  `writable` events came. The peers wrote 279,037,029 bytes, and each came back. The program
  held at most 65,536 bytes of one tunnel.
- `zig build sim -Drelease -- --tunnel-flood-check 4096`: no violation in 1 minute 55 seconds,
  build included. The seeds made 1,254,459 deliveries, of which 1,050,704 were held, and
  155,993 responses waited. The peers wrote 4,741,120,184 bytes, and each came back.

## The model

`spec/tla/tunnel_backpressure/TunnelBackpressure.tla` counts a tunnel's bytes: in the peer's
socket, in the program's memory, in the connection's output, and sent. The peer writes when its
socket has room, the engine reads at most `ReadLen` bytes at once, the program writes each echo
into the output's room and holds the rest, and a send takes any part of the output. A send may
take nothing for as long as it likes, but a read, a send and a `writable` that stay possible take
place.

- **`MemoryBound`**: the program holds at most `MemoryLen` echoes, the echo of one read.
- **`HeldWhileWaiting`**: the program holds echoes only while its response waits.
- **`Conserved`**: no byte is lost or made.
- **`Drains`**: once the peer writes no more, every byte it wrote comes back.

`zig build tla -- <configuration>`, with TLC v1.7.4:

| Configuration | Sizes | Expected | Found |
|---|---|---|---|
| `TunnelBackpressure_colibri.cfg` | a read of 4, an output of 3, as the read of 64 KiB | holds | holds, 246 distinct states |
| `TunnelBackpressure_small_reads.cfg` | a read of 2, an output of 3, as the read of 16,393 bytes | holds | holds, 210 distinct states |
| `mutants/no_hold.cfg` | a read of 4, no hold | violated | `MemoryBound`, 115 distinct states |
| `mutants/no_hold_small_reads.cfg` | a read of 2, no hold | violated | `MemoryBound`, 108 distinct states |
| `mutants/hold_always.cfg` | the engine reads no tunnel | violated | `Drains`, 5 distinct states |

The second mutant says that the read of 64 KiB found the fault and did not make it. Without the
hold, a send that takes nothing for a while lets small reads fill any memory too. With the read
of 16,393 bytes, no ladder and no judge run found the fault: the sizes hid it, and did not rule
it out.

## Mutations

The model's mutants are in the table above. Each mutation below ran against `zig build sim --
--tunnel-flood-check`, on `holds_tunnel` in `src/server/engine/engine_state_tcp.zig`:

| Mutation | Result |
|---|---|
| The engine holds no tunnel: decision 196 undone | CAUGHT, `MemoryFull` at seed 0 |
| The engine holds a tunnel only while two responses wait | CAUGHT, `MemoryFull` at seed 0 |
| The engine holds every tunnel, whether a response waits or not | CAUGHT, `DrainIncomplete` at seed 0 |

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0.

- `zig build test-sim-run --summary all`: 51 of 51 steps succeed, and 129 of 129 tests pass.
- `zig build lint` and `zig fmt --check src`: pass. The lint refused the first form of
  `World.start` at cognitive complexity 16, and the opening of a tunnel now has a function of
  its own.
- `zig build test --summary all`: 495 of 495 steps succeed, and 4,880 of 4,882 tests pass, with
  2 skipped. The one test more than step 135's is the flood check's.
- `tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build tla -- <configuration>`, for each configuration of the model: as the table above
  says.

## What it does not cover

- **TLS, h2 and h3.** The check speaks h11 in cleartext. Over h2 and h3 a response's room comes
  in the peer's input, and their windows bound a request's bytes (decision 196).
- **The router and a route.** The program stands in for them with a memory of the same rule.
  The flood test of step 135 runs the test server's router and echo route, in one sequence.
- **WebSocket frames.** The engine reads a tunnel's bytes as bytes, so the check writes no
  frame.
