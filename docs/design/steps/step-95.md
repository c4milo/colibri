# Design §8 step 95: h11 reads a request's method and field values without a search for each byte, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

[Issue 133](https://github.com/c4milo/colibri/issues/133) found the engine's receive repeated on
each h11 request. Steps 79 and 80 removed those calls, and the issue closed with the counts of
`627c527d`. callgrind then counted where cleartext h11 spends a request: reading wrk's head takes
about 3,300 instructions. This step removes two searches from that read. No public name changes.

- **A method is compared with the tokens of its length.** `http.method.standard` compared a method
  with each of RFC 9110 §9.1's eight tokens through `std.mem.eql`. h11 asks it three times for each
  request, and the test-only server once more. Now each token is compared only with a method of
  its own length, as one integer of its bytes.
- **OWS is trimmed byte by byte.** h11's field reader trimmed each value with `std.mem.trim`, which
  searches the set of whitespace bytes for each byte it reads. It checked a name's last byte with
  `std.mem.trimEnd` the same way. Now it compares each end byte with SP and HTAB (RFC 9110
  §5.6.3).
- **Instructions.** callgrind counted the test-only server, built ReleaseSafe for `x86_64_v3`, on
  x86-64 Linux. A seccomp filter refused `io_uring_setup`, so the server ran on epoll, which
  valgrind follows. The load sent wrk's request, `GET /` with one `Host` field, one at a time on 16
  connections, as the judge's `h11-many` does. Each figure is a request's share of the difference
  between 4,000 requests and 2,000:

  | Function | `627c527d`, main | This step |
  | --- | ---: | ---: |
  | `mem.eql` | 187 | 55 |
  | `mem.findScalarPos` | 421 | 291 |
  | `method.standard` | 116 | 0, inlined into its callers |
  | `mem.trim` | 73 | 0 |
  | `message_fields.trim_whitespace` | 0 | 44 |
  | `connection_internal.read_protocol`, its own | 1,079 | 1,119 |

  Each row is the same in two runs of each tree, and the rows add up to 365 instructions fewer. A
  whole request took 11,703 and 11,697 at main, and 11,336 and 11,542 with this step. The events
  that one turn of the loop holds change between runs, and they move the other rows.
- **The judge.** It ran `bench/run.sh --h11 --h3` on 2026-12-01, `49b04759`, main with this step,
  against `627c527d`, in both jobs of run
  [46747945706](https://github.com/c4milo/colibri/actions/runs/46747945706) on the
  `ubuntu-24.04-arm` runner. No input lost. The h11 inputs won by user instructions in both
  jobs:

  | Input | Job 1 | Job 2 |
  | --- | ---: | ---: |
  | `h11-many`, a request | 11,012 to 10,653, 0.9674 | 10,903 to 10,613, 0.9733 |
  | `h11-one`, a connection | 18,286 to 17,835, 0.9753 | 18,264 to 17,854, 0.9776 |
  | `h11-tls-many`, a request | 19,112 to 18,840, 0.9857 | 19,064 to 18,800, 0.9861 |

  h2 reads a request's method through `http.method.standard` too. `h2-many`, `h2-routes-many`,
  `h2-k8s-routes-many`, `h2-routes-post-many` and `h2-routes-post-late-many` won by instructions
  in both jobs, `h2-many` at 0.9908 and 0.9894. Each h3 input stayed within the noise.
- **What remains.** The rest of the read is spread over many lines, and none costs more than about
  100 instructions a request: the checks of the name's tokens, the target's characters and the
  host. Writing the response head takes about 1,600 instructions, and the engine's own steps about
  2,500.
- **Mutations, 8, each `CAUGHT`** against `zig build test-http` or `zig build test-h11`: a
  method longer than its token taken as that token; a shorter one taken; one byte of the
  token compared; a value's leading OWS kept; its trailing OWS kept; HTAB not trimmed; whitespace
  before the colon let through; and a folded line's OWS kept. A new test catches the first: a
  token that a standard method begins or ends is not that method.
