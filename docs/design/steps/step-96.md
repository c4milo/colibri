# Design §8 step 96: the deadline heap moves a slot in place, 2026-12-02

[Design §8, the build plan](../../design.md#8-build-plan)

The heap of decision 119 holds each slot's deadline. When a call may move a slot's deadline, the
slot is marked stale, and `flush` gives it the instant that `deadline_of` computes. `set` took
the slot out of the heap and put it back. A removal walks the heap twice and an insertion once.
No public name changes, and the order of decision 119 stays.

- **A slot moves in place.** A slot that stays in the heap keeps its position and takes its new
  instant there. It then walks toward the root for a sooner instant, and toward the leaves for
  a later one. A slot that gets a deadline is inserted, and one that loses it is removed, as
  before.
- **The order stays.** The order (instant, slot) has one soonest slot, so `soonest` and
  `take_due` return what they returned before. The simulator's pinned counts hold.
- **Instructions.** callgrind counted the test-only server on h11 under wrk's request, as step
  95 did. The heap's functions took about 120 instructions fewer a request, in two pairs of
  runs: `remove` and one walk toward the root went, and one walk toward the leaves came.
- **The judge.** It ran `bench/run.sh --h11 --h3` on 2026-12-02, `45bd8468`, main with this step,
  against `d7de0bf0`, in both jobs of run
  [46811348936](https://github.com/c4milo/colibri/actions/runs/46811348936) on the
  `ubuntu-24.04-arm` runner. No input lost. Two inputs won in both jobs:

  | Input | Job 1 | Job 2 |
  | --- | ---: | ---: |
  | `h3-one`, a connection | 1,307,572 to 1,267,474, 0.9693 | 1,300,821 to 1,262,439, 0.9705 |
  | `h3-bbr-one`, a connection | 1,314,713 to 1,274,563, 0.9695 | 1,306,489 to 1,264,582, 0.9679 |

  Each h11 and h2 input stayed within the noise, and `h11-tls-many` won by user instructions in
  one job. callgrind counted h11 alone, so it does not say how often a QUIC connection moved its
  deadline.
- **What the profile found beside the heap.** Two other costs of an h11 request stay as they are.
  - The response head takes about 1,870 instructions. Most of it checks the program's fields, as
    RFC 9110 §5.1 and §5.5 require, and copies them. No step repeats work.
  - 3 of the 5 engine calls of a request find no event. Each one polls a connection that the
    ready ring kept after it gave an event. Step 57 cut one such poll, and the judge measured
    every input within the noise.
- **Mutations, 5, each `CAUGHT`** against `zig build test-server`: a moved slot only ever goes
  toward the root; only toward the leaves; the wrong way; it keeps its old instant; and a slot
  that loses its deadline stays in the heap. Two tests check the heap's order after each move:
  every slot comes before its children, holds its source's instant and knows its position.
