# Design §8 step 88: a receive pool's reset writes no block, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

([#171](https://github.com/c4milo/colibri/issues/171)). A QUIC connection's start resets its
receive pool, `quic.ReceivePool` ([decision 61](../../decisions/0061-colibri-reassembles-received-stream-bytes-into.md)).
The reset linked every block into the free list, so its cost grew with the pool. The engine's
default pool of 1 MiB holds 1,280 blocks: 1,024 for its bytes, and two for each of the 128
streams a connection may hold. No public name changes.

- **What the judge measured.** Run
  [46531926214](https://github.com/c4milo/colibri/actions/runs/46531926214) measured main against
  v0.23.0. The h3 test server gave each connection the engine's default pool, where v0.23.0's gave
  64 KiB, 320 blocks. h3-one and h3-bbr-one counted 1.2% to 1.7% more instructions a connection
  in both jobs. In the run before it,
  [46513177374](https://github.com/c4milo/colibri/actions/runs/46513177374), h3-one counted 4,700
  and 5,600 more user instructions a connection. 960 more blocks at about 5 instructions each
  account for that.
- **The change.**
  - `Header` gains `handed_out`: how many blocks the pool has handed out since its reset.
  - A block taken comes from the free list first. Else it is the block at `handed_out`, and the
    count passes it. Each block from `handed_out` on is free, and nothing links it.
  - So `reset` writes the header and the buckets alone. It still writes each bucket, two bytes a
    block, since a program may place the pool with undefined bytes, as
    `examples/client_exchange/main.zig` does.
- **What it costs.** `Header` grows from 2 bytes to 4, which the alignment of the pool's blocks
  absorbs, so no struct of the memory table grows. A block taken from past the free list costs one
  more comparison than before.
- **What the judge measured after it.** Run
  [46584517319](https://github.com/c4milo/colibri/actions/runs/46584517319) measured `59e3e615`
  against `b5ea4045`, the tree before this step, in two jobs, with the h3 inputs:

  | Input | Instructions a connection, change / base, job 1 | Job 2 | Connections a second, base and change, job 1 | Job 2 |
  | --- | ---: | ---: | ---: | ---: |
  | h3-one | 0.9790 | 0.9823 | 3,734.4 and 3,897.2 | 3,512.2 and 3,736.4 |
  | h3-bbr-one | 0.9806 | 0.9805 | 3,679.4 and 3,888.5 | 3,504.7 and 3,716.8 |

  - A connection of h3-one counts 4,900 to 8,800 fewer instructions in user space, and 18,600 to
    19,100 fewer in the kernel. The kernel's share fits the pages of the blocks, which the reset no
    longer writes. No count of page faults was taken.
  - h3-many and h3-bbr-many win in job 1 and stay within the noise in job 2. Every h2 input stays
    within the noise in both jobs.
- **Check:** `zig build test-quic`. Two tests are new: a reset writes no block, and a reset after
  use hands out each block once more, and finds none of the bytes the streams held before it.
  The tests that count free blocks count those past `handed_out` too. Each test that walks a
  chain stops one block past the pool, so a chain with a cycle fails the test and does not hang
  it. `zig build bench-memory` prints every row of the memory table as before.
- **Mutations**, each against `zig build test-quic`, each CAUGHT:
  - the reset walks every block again;
  - the reset keeps the free list;
  - the reset keeps the count of blocks handed out;
  - the reset leaves the buckets;
  - the pool hands out one block fewer;
  - the count is not raised when a block is handed out. It first hung a test whose chain walk had
    no bound. With the bound it fails in 13 s;
  - a block given back is never taken again.
