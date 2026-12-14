# Design §8 step 117: the pool hostile check takes a status under 100 as final, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

The nightly run of step 114 failed on main for three nights. Two of its seeds are seeds of the
pool hostile check (step 110), and both name one fault of the check. The library is right. No
public name changes.

- **What the nightly run found.**
  - On 2026-12-11, `--pool-hostile-seed 0x6b1c9411` ended with `FinishedWrong`.
  - On 2026-12-12, `--pool-hostile-seed 0x6b1dc3fa` ended with `HeadersUnexpected`.
  - A run of the 4,096 seeds around the second one found `0x6b1dc759`, with the same result.
- **The cause.** A server of the check writes `HTTP/1.1 200 Reason`, and the false value of
  its write flips one bit of the first digit. The pool reads `000`, or `004` in the third seed.
  The check held a final status to be 200 or more, in `pool_hostile_events.zig`. So it refused
  the `finished` event of the first seed and the `headers` event of the other two.
- **Why the library is right.** Decision 158 ruling 17 rules that the client takes each code of
  three digits, 000 to 999, and that such a code is a final response, never an interim one. RFC
  9110 §15 has a client read a code outside 100 to 599 as a 5xx. The tests of
  `connection_status_test.zig` hold `000` and `099` to that rule over h11 and h2. A program
  gets the event with the code as it arrived, and `status.class()` gives `.server_error`.
- **The fix.** `status_final` in `pool_hostile_events.zig` holds each code outside 100 to 199
  to be final (RFC 9110 §15.2), by the numbers and not by `status.class()`. The checks of
  `headers` and of `finished` call it. The pool secure hostile check of step 111 calls the same
  two functions.
- **What the fix leaves open.**
  - No server of the check sends a code outside 100 to 599 on purpose. Only a flipped bit of
    the first digit gives one, which no seed from 0 to 4,095 draws. A false value that sends
    `000`, `099`, `600` or `999` would change the draws and both pinned census values.
  - The check takes the value of no status, 65,535, as final too, as it did before. The seeds
    of the honest shape compare each status with the one the server sent.
- **The checks.** Run on x86-64 Linux, Zig 0.16.0.
  - `pool_hostile_check.zig` holds a test that runs the three seeds. Each must end with no
    violation.
  - `zig build sim -Drelease -- --pool-hostile-seed <seed>` passes for each of the three.
  - `zig build test-sim-run` passes: 48 of 48 steps, and 120 of 120 tests. The census of seeds
    0 to 255 keeps its pinned CRC-32, `0x534d2aad`, and so does the pool secure hostile check's.
  - 3 mutations, each **CAUGHT** by `zig build test-sim-run`:

    | Mutation | Result |
    | --- | --- |
    | `status_final` holds a code under 100 to be no final status, as before | CAUGHT: seed `0x6b1c9411`, `FinishedWrong` |
    | The check of `headers` alone holds the rule as before | CAUGHT: seed `0x6b1dc3fa`, `HeadersUnexpected` |
    | The h11 client gives a 1xx response as the final one | CAUGHT |
