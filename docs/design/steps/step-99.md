# Design §8 step 99: each radix node holds the mask of its first lanes, 2026-12-03

[Design §8, the build plan](../../design.md#8-build-plan)

Step 98's walk compares 16 first bytes of a node's static children at once. Before it keeps a
hit, it builds the mask of the lanes that hold the node's children from their count: a branch and
a shift for each node it passes. Callgrind put that mask at about 2% of a match on the GitHub and
Kubernetes tables. The owner asked to try a mask that each node holds. The judge put the change
within the noise, and the owner ruled to take it back.

The owner also ruled out a compare of 16 bytes of a prefix at once. Over the Kubernetes probe,
the walk's compares of a prefix past its first 8 bytes took about 49 instructions a match. A
compare of 16 bytes saves at most about 30 instructions a request. That is under 0.2%
of h2-k8s-routes-many's 13,754 user instructions, and under the judge's floor of 0.5%.

## What changed, and was taken back

- **`router_radix_build.zig`** wrote `lanes_mask` into each node: the low bits of the count of
  its first 16 static children.
- **`router_radix.zig`** kept a hit of the first compare under the node's `lanes_mask`. A node of
  more than 16 static children read the rest in a function of its own, which built the mask of
  each later compare from the count left.
- `d14adc9b` made the change, and `4a71c32c` took it back. The router's code is step 98's again.

## The cost

Callgrind counted one match over each route of a table, in `bench/router/competitors/`'s probe
built for x86-64-v3, on the cloud machine of step 98. The counts are instructions a match:

| Table | Step 98 | Mask in each node | Change |
| --- | ---: | ---: | ---: |
| GitHub | 1,331 | 1,212 | −8.9% |
| Stripe | 1,262 | 1,173 | −7.1% |
| Kubernetes | 1,891 | 1,705 | −9.8% |
| static | 922 | 809 | −12.3% |

## The judge

[Run 47039287279](https://github.com/c4milo/colibri/actions/runs/47039287279) measured `d14adc9b`
against `ae89071d`, in 5 rounds. The ratios are of instructions a request, change over base, and
each input stayed within the noise in both jobs:

| Input | Job 1 | Job 2 |
| --- | --- | --- |
| h2-k8s-routes-many | 0.9966 in a noise of 0.50% | 0.9963 in a noise of 0.50% |
| h2-routes-many | 0.9982 in a noise of 0.50% | 0.9981 in a noise of 0.50% |
| h2-routes-post-many | 0.9993 in a noise of 0.50% | 0.9995 in a noise of 0.50% |
| h2-routes-post-late-many | 0.9988 in a noise of 0.53% | 0.9971 in a noise of 0.50% |

- A request to the Kubernetes sample took 57 fewer user instructions in each job, 13,754 against
  13,697. A request to the GitHub table took 25 fewer, 12,824 against 12,799. Each spread was
  0.04% or less.
- The probe counted 186 fewer instructions a match on the Kubernetes table, on x86-64. The judge
  runs on arm64, and this step did not count the probe there.
- By the admission rule of docs/performance.md the change does not stay: no input won past the
  noise. The owner ruled on 2026-12-03 to take it back.

## Check

- `zig build test-server` passed on `d14adc9b`.
- Mutations of `d14adc9b`, each against `zig build test-server`:
  - The walk reads the lanes past the node's first children: CAUGHT.
  - A node of more than 16 children reads no child past the first 16: CAUGHT.
  - A later compare reads the lanes past the node's last child: NOT CAUGHT.
  - A later compare starts at the node's first child: CAUGHT.
  - The mask covers every lane: CAUGHT.
  - The mask leaves out the last child: CAUGHT.
- The mutation NOT CAUGHT showed that no test walked a byte that a later compare reads past a
  node's last child. Step 98's walk reads those lanes too. The test "a node of more than 16
  children takes no lane past its last child" now walks them, on a table whose root holds 17
  static children. A later compare there reads the first bytes of the children of "/0/", which no
  child of the root holds.
  - `zig build test-server` passed with the test on `9ba9276c`, whose walk is step 98's.
  - On that walk, a later compare that keeps every lane, against `zig build test-server`:
    CAUGHT, by the new test alone.
