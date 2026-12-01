# Design §8 step 92: a seal asks chapulin for its room once and counts its records by their length, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

Step 91's judge found `h11-tls-many` 1.32% slower than `v0.24.0` by user instructions in one job,
and 0.97% slower in the other. Step 87's judge found the same before step 89. callgrind counted
where a request's seal spends its instructions in `tls.record`'s provider. No public name changes.

- **The room is asked once.** `seal` and `seal_parts` asked chapulin's `writable_len` for the
  room, and `seal_in_place` asked again inside its assertion, at about 110 instructions a call.
  `seal_in_place` now takes the answer of the first call.
- **chapulin gets the whole output.** `seal_in_place` gave chapulin the output less the
  KeyUpdate's record when a seal may write one. chapulin uses that length only to refuse what
  `writable_len` of it does not count, and `seal` already refused that. The records take the same
  bytes either way, so no test could tell the two apart, and the narrower length is gone.
- **The records are counted by their length.** `record_count` read each record's header with
  `ch_tcp_whole_len`, a C call, to count the records under the write key (RFC 9846 §5.5).
  chapulin seals `n` bytes of plaintext into `n` bytes and `REC_OVERHEAD` bytes for each record,
  and pads none (`ch_seal_in_place`). So the count is the bytes past the plaintext over
  `REC_OVERHEAD`.
- **Instructions.** callgrind counted the test-only server, built ReleaseSafe for `x86_64_v3`, on
  x86-64 Linux under h2load, as step 91 did. Each figure is a request's share of the difference
  between 4,000 requests and 2,000. The h11 load ran twice on each server:

  | Load | `v0.24.0` | `2b6ef3c5`, main | This step |
  | --- | ---: | ---: | ---: |
  | h11 over TLS (`h2load --h1`) | 22,002 and 22,056 | 22,165 and 22,168 | 21,889 and 21,926 |
  | h2 over TLS | 12,001 | 12,072 | 12,041 |

  The second call of `writable_len` cost about 110 instructions a request, and the walk of the
  records about 95. h2 gains less, since one seal there carries the frames of several streams.
- **The judge.** It ran `bench/run.sh --h11 --h3` on 2026-12-01, `139ba6e6`, main with this step,
  against `v0.24.0`, in both jobs of run
  [46657413797](https://github.com/c4milo/colibri/actions/runs/46657413797) on the
  `ubuntu-24.04-arm` runner. No input lost. `h11-tls-many` took 1.0015 and 1.0029 of the base's
  user instructions, within the noise, where step 91's run measured 1.0132 and 1.0097. That is
  19,198 and 19,210 a request, against the base's 19,169 and 19,154. By instructions it took
  1.0005 and 1.0008. `h11-tls-one` won by user instructions in both jobs, at 0.9938 and 0.9936,
  and `h2-tls-large-many` won by instructions, at 0.8988 and 0.9422. Each h3 input stayed within
  the noise or won.
- **Mutations, 6, each `CAUGHT`** against `zig build test-tls test-tls-keylog`: the count one
  record more; one record fewer; the count with a record's header as its whole overhead; no
  KeyUpdate's room; a seal one byte past the room; and two parts one byte past the room. The first
  version of this step gave chapulin the narrower length, and its two mutants of that length were
  `NOT CAUGHT`, which is why the step drops it.
