# Design §8 step 99: the router walks a byte-level radix tree, 2026-12-03

[Design §8, the build plan](../../design.md#8-build-plan)

The owner asked whether a tree of bytes matches a route in fewer instructions than the segment
trie of decision 122. Step 13h measured smaller frames, a hash of each node's literal edges and a
vector pass over the path, and none of them saved instructions. It did not measure a tree of
bytes.

## What changes

- **`router_radix_build.zig`** builds the tree at compile time from the trie's layout, in two
  passes:
  1. Drafts. Each literal edge of a trie node becomes a run of bytes under a draft node. That
     draft node follows the "/" after the trie node's bytes. Runs that start with the same bytes
     share draft nodes, and an edge splits where two runs differ. The trie node's parameter and
     wildcard hang on the draft node after its "/".
  2. Nodes. A draft node with no leaf, no parameter, no wildcard and one edge joins the edge
     before it, so the prefix of a node holds the bytes of a chain of drafts. The static
     children of a node take consecutive indices.
- **`router_radix.zig`** walks the tree:
  - At each node, one vector compare of 16 first bytes finds the static child for the path's
    next byte.
  - Compares of 8 bytes at a time check the child's prefix: its first 8 bytes under a mask, the
    words between, and its last 8 bytes.
  - The walk keeps a frame only for a node that holds a parameter child or a wildcard child.
    When no static child matches, it backs up to the last frame. It tries the parameter, then
    the wildcard, in the order of decision 122.
- **`router_match.match`** walks the radix tree for a path that holds no "%". A path that holds
  one keeps the segment walk, which compares each literal against the decoded segment (decision
  127). The check of hidden routes, `router_hidden.zig`, keeps the segment walk too.
- No name on a list of `core.public_names.expect` changes.

## Check

- `router_radix_test.zig` compares the two walks: the node where each stops, the count of
  parameters, and each parameter's bytes. The paths are made from every route of five tables.
  The test also uses each prefix of each path, each path with each byte replaced by "a", "/" or
  ".", and each path with a "/" added. It runs each path under GET, POST, PUT, PATCH and DELETE.
  The tables:
  - 40 literals, each with a first byte of its own, beside a parameter and a wildcard. A second
    test requires a node with more than 16 static children.
  - A few literals of 1 to 40 bytes that share their first bytes, so the tree holds prefixes
    past 8 and 16 bytes.
  - Parameters, wildcards and literals at one level, with methods that differ, so a walk backs
    up past a leaf that does not serve its method (decision 128).
  - The GitHub API's 203 routes and 463 of the Kubernetes API's, from
    `bench/router/competitors/`. The server's test root embeds both files
    (`build/modules_test_roots.zig`).
- `zig build test-server`: 831 pass, 1 skip.
- `zig build test` passed on `ae89071d`, whose code is `4e8d451f`'s. The lint scored 13,633
  functions, the highest at 15, and the vectors and the graph check passed.
- Mutations of `2cbffed3`'s radix code, each against `zig build test-server`, and each
  CAUGHT. Of `router_radix.zig`, the walk:
  - a frame that never tries its parameter;
  - a parameter that takes the rest of the path;
  - a wildcard that takes a path that ends in "/";
  - a wildcard that serves every method;
  - a node with a parameter or a wildcard that keeps no frame;
  - a leaf that does not serve the method, which ends the walk;
  - a scan of the first bytes that reads past the node's last child;
  - a short path whose word is read one byte off;
  - a prefix of 8 bytes or fewer whose mask is ignored;
  - a long prefix whose middle words are skipped;
  - a long prefix whose last word is ignored.

  Of `router_radix_build.zig`, the build:
  - a chain of drafts joined past a leaf;
  - a split that keeps the whole label;
  - a parameter whose binding starts at the next segment;
  - the root's leaf placed before its "/";
  - each mask set to cover 8 bytes;
  - each node's first byte written as 0;
  - a leaf lost from a trie node that has children.

  Four walk mutants did not compile at first, since Zig refuses an unused parameter. Each was
  written again so that it compiled: the frame that never tries its parameter, the node that
  keeps no frame, the leaf that ends the walk, and the wildcard that serves every method.

## The cost

Callgrind counted one match over each route of a table, in `bench/router/competitors/`'s probe
built for x86-64-v3, on a cloud machine's Intel Xeon at 2.10 GHz. Valgrind 3.22 reads no AVX-512,
so the probe holds none. The counts are instructions a match:

| Table | Routes | Segment trie | Radix tree |
| --- | --- | --- | --- |
| GitHub | 203 | 1,414 | 1,331 |
| Stripe | 612 | 1,574 | 1,262 |
| Kubernetes | 1,172 | 2,249 | 1,891 |
| static | 157 | 891 | 922 |

- A walk in one function counted 1,272, 1,270, 1,828 and 892. The limit of cognitive
  complexity 15 splits it into a descent, a back-up and a try of each child kind. The compiler
  kept the back-up out of line until it was marked `inline`, and the split still costs about 60
  instructions a match on GitHub.
- On GitHub the walk now takes about half of a match's instructions. The path pass,
  `router_path.read`, takes about a quarter. The router pool's calls of `std.mem.eql` take 4%.

## The judge

[Run 47025364746](https://github.com/c4milo/colibri/actions/runs/47025364746) measured `2cbffed3`
against `42204b71`, in 5 rounds. The ratios are of instructions a request, change over base:

| Input | Job 1 | Job 2 |
| --- | --- | --- |
| h2-k8s-routes-many | 0.9748, wins | 0.9748, wins |
| h2-routes-many | 0.9935, wins | 0.9934, wins |
| h2-routes-post-many | 0.9989, within the noise | 0.9936, wins |
| h2-tls-large-many | 1.0095 past a noise of 0.68%, loses | 0.9812 in a noise of 5.62% |

- A request to the GitHub table takes about 100 fewer user instructions, 12,924 against 12,824
  in job 1. A request to the Kubernetes sample takes about 417 fewer, 14,170 against 13,754.
- Each other input stayed within the noise in both jobs.
- h2-tls-large-many runs no route table. Its user instructions were 949,046 and 949,045 in job 1,
  so the loss is in the kernel's instructions, and the same input moved the other way in job 2.
  The admission rule of docs/performance.md counts it as a loss.
- The owner admitted the change on 2026-12-03, and docs/performance.md records the ruling beside
  the rule.

## The judge on main's tree, 2026-12-04

[Run 47238526281](https://github.com/c4milo/colibri/actions/runs/47238526281) measured `4b4ad7e4`,
the branch merged into main at `fa9381a1`, against `fa9381a1`. It ran 5 rounds with `--h11` and
`--h3`. The ratios are of instructions a request, change over base:

| Input | Job 1 | Job 2 |
| --- | --- | --- |
| h2-k8s-routes-many | 0.9746, wins | 0.9752, wins |
| h2-routes-many | 0.9931, wins | 0.9933, wins |
| h2-routes-post-many | 0.9923, wins | 0.9921, wins |

- No input lost in either job. Each other input stayed within the noise, and each h11 input
  stayed within the noise by both counts.
- In job 1, a request to the GitHub table took 12,825 user instructions against 12,925. A request
  to the Kubernetes sample took 13,754 against 14,171, and a POST took 16,632 against 16,768.
- h2-tls-large-many gave 0.9940 in a noise of 2.30% and 0.9394 in a noise of 7.55%.
- The merge that main took holds the same code at a later stdx commit, `237b5a21`. That commit
  moves stdx's module root and its writer of fuzz seeds, and changes no codec and no TLS code.

## The compile time, 2026-12-04

On main, the job `zig build test (arm64 Linux)` of CI passed its limit of 45 minutes on `bf34708c`
and on `0e7f1bea`. Before the merge it took 7 to 15 minutes. `zig build test (arm64 macOS)` went
from 15 to 20 minutes to 40 and 43.

Each `server.Router` builds its radix tree at compile time. `zig build test-server` with an empty
cache, on a container of 4 x86-64 cores, Linux 6.18 and Zig 0.16.0:

| Tree | Seconds |
| --- | ---: |
| `85d326c2`, main before the merge | 74 |
| `bf34708c`, main after the merge | 1,108 |
| The fix | 96 |

- The test "a table of 256 routes of four segments each" in `router_test.zig` took about 770 of
  those seconds. The build of its tree took 3 s at 32 of its routes, 12 s at 64 and 92 s at 128.
- In Zig 0.16, a read through a pointer to a comptime constant as large as the drafts took time
  that grows with the whole value. The second pass read the drafts that way, and its sort read
  them in each compare.
- The fix keeps the drafts in a comptime var. A sort's context may not refer to a comptime var,
  so the sort takes keys that hold an edge's first byte above the edge's index, with no context.
- With the fix, the build of the table of 256 routes takes about 9 s.
- A test of `router_radix_test.zig` now requires the static children of each node of each table
  to take strictly increasing first bytes, as `Node` states.

Mutations of the fix's sort, each against `zig build test-server`:

- the keys hold the edge alone: CAUGHT, the build reaches `unreachable`;
- the keys hold the first byte alone: CAUGHT, the build writes past the text;
- the sort runs in descending order: NOT CAUGHT at first, since no test read the order. The test
  of the order catches it now: CAUGHT.
