# Design §8 step 101: a client's walks read the slots up to the last one held, 2026-12-04

[Design §8, the build plan](../../design.md#8-build-plan)

Each event that a client gives read each slot of its connection ([issue
175](https://github.com/c4milo/colibri/issues/175)). `UnreportedEvents.next` calls
`Slots.first_unreported` three times and `Slots.oldest_reportable` once, and `Connection.over`
calls `Slots.idle` and `Slots.count`. So a connection of 100 slots read about 800 slots at each
event, whatever it held. paila 0.2.0 held clients of 100 slots. At 80,000 req/s over h11, six
functions of the client took about half of its samples, and the judge's latency run of step
13f.11 named paila the limit there.

- **The end of the slots held.** `Slots.used_end` is the index past the last slot that holds an
  exchange, and each slot from it on is free. `take` takes the first free slot, so the exchanges
  stay at the start of the table. `release`, `settle_drop` and `end_all` move the end down past
  the free slots below it. Each walk of the table reads `used()`, the slots below the end, and
  `count(.free)` adds the slots from the end on.
- **The pool's exchanges.** `ConnectionPool.entries_used_end` does the same for the pool's table
  of exchanges. `request` takes the first free entry, and `cancel` and `deliver` move the end
  down. `oldest`, `count`, `carried`, `any_entry`, `give_up`, `entry_of` and `retrying` read the
  entries below the end.
- **No public name changes.** The root exports neither `Slots` nor the pool's files. The free
  functions `release` and `settle_drop` of `slots.zig` became the methods `Slots.release` and
  `Slots.settle_drop`, which move the end. So no file of the client frees a slot and leaves the
  end where it was. A loop that bounds its passes by the slots, such as `read_protocol`'s, still
  runs to `slots.len`.
- **Memory.** `@FieldType(client.ConnectionPool(.{}), "quic")` grows from 556,976 to 556,984
  bytes, and `client.ConnectionPool(.{})` from 575,448 to 575,456. A TCP connection and a pool
  with no QUIC state keep their sizes: the new `u32` takes bytes that were padding.
- **Why not counts.** The issue proposed a count for each stage, and the slots that have each
  event to report. A count changes at each change of stage and of each flag, which the files of
  each protocol make. The end changes at each take and each free, which `slots.zig` alone makes,
  and the walks keep their code. The cost: an exchange in a high slot holds the end there, and
  each walk reads up to it. A connection that holds its most requests reads them all at each
  event, as before.

## Instructions

callgrind counted paila at 1,000 req/s for 4 s against its test server, on epoll, on a container
of 4 x86-64 cores. Each build is paila 0.3.1, `086f26b`, built for `x86_64_v3` against colibri
`40e831e8` and against this step. The clients of 100 slots come from a tree of paila 0.3.1 changed
to hold them at 16 streams. Over h11 paila held 16 connections, and over h2 one connection of 16
streams. The table gives the instructions of the whole program for each request answered.

| Client | Protocol | Before | After |
| --- | --- | ---: | ---: |
| 100 slots | h11 | 132,022 | 43,463 |
| 100 slots | h2 | 124,265 | 46,163 |
| 16 slots | h11 | 64,707 | 42,376 |
| 16 slots | h2 | 67,663 | 45,743 |

A client of 100 slots now takes within 3% of one of 16, and one of 16 takes about a third less
than before. The machine is a virtual machine, so these counts order the builds and no more. No
judge run measures this step: paila builds colibri v0.26.2, so it reaches the latency run through a
colibri release and a paila bump.

## Checks

- `slots.zig`: three exchanges move the end to 3. Freeing the last moves it to 2, and freeing the
  first leaves it there. The next exchange takes the first slot. A cancelled exchange whose drop
  settles moves the end to 0, and `end_all` moves it past a drop it settles as free.
- `pool_memory_test.zig`: the same walk through `ConnectionPool.request` and
  `ConnectionPool.cancel`.
- `pool_limits_test.zig`: once a pool reports each exchange it gave up, its end is 0.
- `zig build test` passed on x86-64 Linux.

## Mutations

12, each `CAUGHT` against `zig build test-client`:

- `take` does not raise the end;
- `take` skips a free slot below the end;
- `release` does not move the end;
- `settle_drop` does not move the end;
- `end_all` does not move the end;
- the end moves down by one slot at most;
- `count(.free)` leaves out the slots from the end on;
- `request` does not raise the pool's end;
- `request` skips a free entry below the end;
- `cancel` does not move the pool's end;
- `deliver` does not move the pool's end;
- the pool's end moves down by one entry at most.
