# Design §8 step 114: each driver makes each public call, and new seeds each night, 2026-12-10

[Design §8, the build plan](../../design.md#8-build-plan)

Steps 105 to 113 gave six types a hostile check
([decision 187](../../decisions/0187-a-hostile-check-drives-each-connection.md)). The driver of a
hostile check is the test code that makes the calls: it is the type's peer and its program at
once. Two things let a halt come back after those steps:

- A hostile check finds a halt only behind a call that its driver makes. Nothing required the
  driver to make a public function that a later commit adds to the type.
- `zig build test` runs seeds 0 to 255 of each check, the same on each run. They find a halt
  once, and no later run reads a new order of calls.

## Goal

A test that fails while a driver does not call a public function of its type, and a nightly run
of each hostile check from seeds that no run read before.

## Each driver makes each public call

`src/sim/hostile_calls.zig` holds `expect(T, sources, left_out)`. It reads the public
declarations of the type `T`, and requires each function among them to be called in one of the
driver's source files, or to be named in `left_out` with the reason. A function that returns a
type names a type, and is not counted. The test also fails for an entry of `left_out` that the
driver calls, or that is no public function, so the list does not go stale.

The test reads the source files as text, which `@embedFile` gives it, and takes `.name(` as a
call of `name`. So it shows that a call is written. Each check's census shows that the seeds
reach it. A short name, such as `init`, matches a call of another type too.

`src/sim/hostile_calls_test.zig` holds the lists of `h2.Connection`, `h3.Connection`,
`h11.Connection`, `server.Engine` and `client.ConnectionPool`.
`src/sim/quic_hostile_calls_test.zig` holds the list of `quic.Connection`, in the module that has
no HTTP module (decision 5). The engine and the pool each have two checks, and their sources are
those of both.

### What the test found

| Type | Public functions no driver called | What this step does |
| --- | --- | --- |
| `h2.Connection` | `write_data_header` | The driver writes one DATA frame in 4 with it |
| `h2.Connection` | `attach_tls`, `decrypt`, `encrypt`, `encrypt_parts`, `writable_len`, `close_notify` | Left out: the h2 check runs with no TLS provider. The engine and the pool make them over TLS in their secure checks |
| `h11.Connection` | `attach_tls`, `decrypt`, `encrypt`, `close_notify` | Left out, for the same reason |
| `quic.Connection` | `send_credit`, `resets_acknowledged`, `resume_state`, `addressed_by` | The driver's `query` step makes each one |
| `quic.Connection` | `write_stream_frame`, `write_stream_endings` | Removed from the type on 2026-12-10, by the owner's ruling: no program calls them. The tests of `h3` call them as `quic.connection_stream_send.write` and `write_endings` |
| `quic.Connection` | `attach_log` | Left out: the check runs with no qlog |
| `h3.Connection`, `server.Engine`, `client.ConnectionPool` | None | |

No new call halted. The censuses of the h2 and the QUIC hostile checks changed, because their
drivers draw more.

## New seeds each night

`zig build sim -- --hostile-from <hex>` (`src/sim/run_main_hostile_from.zig`) runs 4,096 seeds
of each of the eight hostile checks from the seed it is given. It prints each check and seed
before it runs it, so the last such line names a seed that halted.

`tools/hostile_seeds.sh [first seed]` runs that command in ReleaseSafe. With no seed, the first
seed is the clock in seconds, so the seeds of two nights do not overlap. The nightly job of
`.github/workflows/ci.yml` runs it, and `tools/ci.sh` runs it with `CI_TLA=all`, beside the
replay of step 112. It needs no Java.

## Public names

The test reads public declarations, and adds none. The owner ruled on 2026-12-10 that a function
no program calls is not public:

- `quic.Connection` loses `write_stream_frame` and `write_stream_endings`. A program calls `send`.
- The root of `quic` gains the namespace `connection_stream_send`, with `write` and
  `write_endings`, for the tests of `h3`, which move frames between two connections with no keys.

## What it does not cover

- The TLS calls of `h2.Connection` and `h11.Connection` in an order of the driver's own. The
  engine and the pool make them in the order those two fix.
- Whether a seed reaches a call: the census of each check counts its steps by kind, and not by
  function.
- A halt that a seed of the nightly run finds is found the next morning, and not at its commit.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-10.

- `zig build test-sim-run` and `zig build test-sim-run-quic`: the six tests of the lists pass.
  Before this step's changes to the drivers, they named the functions of the table above.
- `zig build sim -- --h2-hostile-check`: seeds 0 to 255 with no halt and no violation, and the
  program wrote 234 headers with `write_data_header`. The census CRC-32 is `0xb275b794`, and
  `-Drelease` gives the same. 4,096 seeds in release: no halt and no violation.
- `zig build sim -- --quic-hostile-check`: the census CRC-32 is `0xd96b5625` in both build
  modes. 4,096 seeds in release: no halt and no violation.
- `tools/hostile_seeds.sh`, at 1,024 seeds of each check from `0x6b1af259`: no halt and no
  violation, in 2 minutes 46 seconds. The count is 4,096 since.

Mutations:

| Mutation | Against | Result |
| --- | --- | --- |
| `called` takes a name with no `.` before it and no `(` after it | `zig build test-sim-run` | CAUGHT |
| Delete the refusal of an entry that the driver calls | `zig build test-sim-run` | CAUGHT |
| Delete the refusal of an entry that is no public function | `zig build test-sim-run` | CAUGHT |
| Delete the refusal of a function that no source calls | `zig build test-sim-run` | CAUGHT |
| Delete the QUIC driver's call of `send_credit` | `zig build test-sim-run-quic` | CAUGHT: the test of the list names `send_credit` |
| Delete the h2 driver's call of `data_header` | `zig build test-sim-run` | CAUGHT: the census differs |
| Delete `may_meter.unset` in `forget` of `quic_sends.zig`, a halt of step 113 | `tools/hostile_seeds.sh 0` | CAUGHT: the script exits 1 and names `engine-secure seed 0x57b` |
