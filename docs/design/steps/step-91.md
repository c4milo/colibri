# Design §8 step 91: the TLS room asks its provider once for each length of the records, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

Step 89 has the server's h2 and h11 write over TLS into `Connection.output`, where their room is
the plaintext whose records still fit. `connection_internal.room` asked the provider's
`writable_len` on every write, and in cleartext it looked up the protocol's provider on every
write too. The judge's run
[46587345712](https://github.com/c4milo/colibri/actions/runs/46587345712) of main `5a90aee9`
against `v0.24.0` found `h2-tls-many` 2.2% and 2.9% slower by instructions,
`h11-tls-many` 1.7% and 2.0%, and `h2-many` 0.9% and 0.8%. `h2-tls-large-many` was 9.6%
faster in the first job, and within the second job's noise. No public name changes.

- **The room's end over TLS is kept.** `Connection.room_end` holds it for the records of
  `room_end_records_len` bytes. The provider's answer moves as the records do, so `room` asks
  again only when they change length. The KeyUpdate's room of step 89 covers the one change that
  a record read before the seal can make (RFC 9846 §4.7.3).
- **Cleartext returns first.** `room` and `wrote` return on `tls_session == null` before they
  read the protocol.
- **Memory.** The slot of a TCP connection holds 16 bytes more, 154,368. docs/performance.md holds
  the table that `zig build bench-memory` prints.
- **Instructions.** callgrind counted the test-only server, built ReleaseSafe for `x86_64_v3`,
  since valgrind 3.22 reads no AVX-512. It ran on x86-64 Linux under h2load: 16 connections, 10
  streams each, TLS_AES_256_GCM_SHA384. Each figure is a request's share of the difference
  between 4,000 requests and 2,000:

  | Load | `59e3e615`, before step 89 | `52aee2d9`, main | This step |
  | --- | ---: | ---: | ---: |
  | h2 over TLS | 12,026 | 12,432 | 12,070 |
  | h11 over TLS (`h2load --h1`) | 22,202 | 22,836 | 22,136 |

  Before the fix, `room`, the provider's `writable_len` and chapulin's `tls_writable_len` took
  about 465 instructions a request more than at `59e3e615`. The copies that step 89 removed
  saved the rest. The poll after a send that took every record shows no cost of its own.
- **Not measured here.** Under callgrind the server's io_uring loop stalls in cleartext, so the
  judge measures `h2-many`.
- **Mutations, 5, each `CAUGHT`** against `zig build test-server`: the end never taken from the
  cache; the cache that never notes its records' length; the cache that keeps its first end;
  cleartext taking the TLS room; and cleartext writing a record's header before its bytes. The
  first three fail the new test of `connection_records_test.zig`, which counts the provider's
  answers.
