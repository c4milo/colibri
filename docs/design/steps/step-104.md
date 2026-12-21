# Design §8 step 104: the instructions of an h11 call through the engine, 2026-12-08

[Design §8, the build plan](../../design.md#8-build-plan)

connect-zig's design §8 step 65 counted three calls of its transcoding benchmark under
callgrind. Its server runs colibri v0.26.5's `colibri.Server` on Rotor, over h11. colibri and Rotor
ran 68% to 80% of each call's user instructions, and connect-zig ran 10% to 17%. The owner ruled
on 2026-12-08 to count an h11 call through colibri's engine, and to cut there. connect-zig takes
the cuts with a later colibri release.

## Goal

Fewer user instructions for each h11 request that `server.Engine` and `server.Router` serve. A
probe with no socket counts each cut first, and the judge's h11 inputs decide.

## The evidence

connect-zig's server was built ReleaseSafe for aarch64 Linux and a Neoverse-N1, at colibri
`38871322` (v0.26.5) and Rotor 0.11.0 on epoll. callgrind 3.26 counted it in an arm64 container on
an Apple M-series Mac. h2load sent each call 4,000 times over h11 on 64 connections, after 500
calls that warmed the server. The calls:

- **get**: `GET /v1/shelves/1/books/dune`.
- **list**: `GET /v1/shelves/1/books?pageSize=5&genre=GENRE_SCIENCE`.
- **create**: `POST /v1/shelves/2/books?bookId=emma`, with `content-type: application/json` and
  a body of 75 bytes.

The instructions of each address count for the innermost colibri or Rotor frame of its inline
stack. So each part holds the std code that it inlines.

| Part, instructions a request | get | list | create |
| --- | ---: | ---: | ---: |
| The whole server | 19,332 | 21,823 | 31,132 |
| `h11`: the read of the request head and the write of the response head | 3,302 | 3,837 | 4,745 |
| `http`: the field section and the Content-Length | 1,230 | 1,230 | 2,245 |
| `http`: the target and the URI | 533 | 695 | 605 |
| `server`'s engine: the ready set, the deadline heap, the slots and the state | 2,671 | 2,667 | 3,743 |
| `server`'s connection: its deadlines, its events and its h11 calls | 2,003 | 1,996 | 3,337 |
| `server`'s router | 1,675 | 1,381 | 1,723 |
| `server`'s response, its coding and its check of `Expect` | 477 | 475 | 511 |
| `colibri`: the loop and the pump | 1,463 | 1,455 | 1,891 |
| `core` and the rest of colibri | 781 | 778 | 1,006 |
| Rotor | 1,455 | 1,423 | 1,451 |

The functions with the most instructions in a create call:

- `message_fields.parse`, 1,497, and `message.read_request`, 633;
- `field.names_equal`, 409, and `field.validate_name`, 322;
- `FieldSection.Slice.field_at`, 287, and `FieldSection.append`, 276;
- `Ready.touch`, 368, and `Ready.take`, 241;
- `DeadlineHeap.before` and `DeadlineHeap.swap`, 310 together;
- `uri.matches`, 270.

The h11 head and its fields take 22% to 24% of each request. The engine and the connection take
21% to 24%. The machine is a virtual machine, and the build is not the judge's. So these counts
order the parts and no more.

## 104a, the probe

- **`bench/call/`** is a project of its own, as `bench/router/` is. It depends on the tree two
  levels up as a path package. Its script builds from a copy in that tree's `.zig-cache`, so the
  packages that Zig fetches stay out of `bench/`.
- **`call.zig`** holds one `server.Engine` with one TCP slot, and one `server.Router` with the
  routes of the inputs. It accepts one connection in cleartext h11, with no socket, no clock and no
  Rotor.
  - It passes the bytes of each request to `receive`, one request at a time, as the judge's
    h11-many sends them.
  - A route answers each request with `header`, `body().writeAll` and `end`.
  - `output_stream` gives the bytes that the connection has for its socket (decision 176). The probe
    copies them into a buffer and calls `sent_stream`, as a socket's send takes all of them.
  - Each request gets an instant 1 µs after the one before it, so each deadline moves as it does
    under a load.
- **The inputs.** Each input sends one request again and again:
  - `wrk`: `GET /` with one `Host` field, the request of the judge's h11-many.
  - `get`: a GET of a path with two parameters, with `Host` and `user-agent`, as h2load sends
    connect-zig's get call.
  - `post`: a POST with `Host`, `user-agent`, `content-type` and `Content-Length`, and a body of
    75 bytes that the route reads whole, as h2load sends connect-zig's create call.

  Each route answers 200 with `content-type: application/json` and a body of 107 bytes.
- **The check of the probe.** Before the counted requests, the probe compares the first response
  of each input with its expected bytes. It exits with an error when they differ. So a count never
  measures a request that failed.
- **`bench/call/run_time.sh [--tree <tree>] [count]`** builds `call.zig` in ReleaseSafe for Linux
  on the host's architecture. It runs the probe under callgrind, in the container of
  `bench/router/valgrind.Dockerfile`. For each input it prints the instructions of one request:
  callgrind's count for `<count>` requests less its count for none, divided by `<count>`. It keeps
  callgrind's output of each input in the copy, for `callgrind_annotate`.
- **Not in `tools/ci.sh`**, as the router's probes are not. Its numbers are a laptop's and are
  never published (decision 32). A step record gives them with the machine, as steps 95 and 103
  did.

## 104b, the cuts

The probe's first profile orders the cuts. Each cut is a commit of its own, with the probe's
counts before and after it, and its mutations. The evidence names three places:

1. **The walks of the field section.** h11 and `server` read the request's fields in one walk for
   each name that they need, and each walk compares each name with `names_equal`. The walks read
   `Content-Length` (`http/content_length.zig`), `Transfer-Encoding`
   (`h11/message/message_body.zig`), `Host` (`h11/message/message_target.zig`), `Expect`
   (`server/expect.zig`) and `Accept-Encoding` (`server/coding/coding_rules.zig`). A candidate:
   the parse of the head notes the lines whose name colibri reads, and each later read visits those
   lines alone. A name can occur on more than one line (RFC 9110 §5.3), so the note keeps each
   line.
2. **The engine's ready set and deadline heap.** `Ready.touch`, `Ready.take` and the moves of the
   heap cost about 800 to 1,000 instructions a request. The probe's profile shows each move that a
   request makes, and which moves change no deadline that the heap orders.
3. **The target.** `uri.matches` reads each byte of the target through a table of its class
   (RFC 3986 §3.3 and §3.4), and `router_path.read` reads the path again. Together they cost 450
   to 550 instructions a request.

Each check that an RFC demands stays. A change that removes one is not a cut.

## Public names

No name on a list of `core.public_names.expect` changes. A cut that needs a new public name stops
until the owner rules on it (decision 115).

## Check

- The probe's check of each response, and `bench/call/run_time.sh` on the cuts.
- `zig build test` after each cut.
- The mutations of each cut, each `CAUGHT` against `zig build test-<module>`.
- The judge: `bench.yml` runs `bench/run.sh --h11 --base <main>` in its two jobs. A cut stays when
  the user instructions of the h11 inputs win past the noise in both jobs, and no input's total
  loses past the noise. That is the admission rule as the owner amended it on 2026-10-21. A cut
  that wins in the probe and loses at the judge is taken back, as step 100 was.
- connect-zig takes the cuts with a colibri release. Its transcoding benchmark then counts its
  server again, as its step 65 did.

## Result

The step is closed. 104a is done. In 104b the judge admitted cut 1, and the probe refused cut 2.
The owner ruled on 2026-12-08 to release cut 1 as v0.26.6 and to close the step. connect-zig takes
the cut with that release.

The probe's profile leaves no spot like cut 1's. In a wrk request, the engine and the connection
take 3,585 of 9,014 instructions, in many small calls: `Ready.touch` runs about 14 times. Each
other spot takes less than 2%. A cut of the engine's calls changes its design, so no step plans
one yet.

### 104a, the probe

callgrind 3.22 counted the probe in a Linux arm64 container on an Apple M1 Pro. The probe was
built ReleaseSafe for aarch64 Linux. Each count is callgrind's count for 20,000 requests less its
count for none, divided by 20,000.

The check of the probe compares the first response of each input with its expected bytes.
Mutations of it, 4, each `CAUGHT`: a body one byte short; no byte of a response kept; a POST one
byte past its Content-Length; a route that wants another body length.

The files with the most instructions of a POST at colibri `c6dca418`, by the innermost colibri
frame of each instruction:

| File | Instructions a request |
| --- | ---: |
| `src/h11/message/message_fields.zig` | 1,636 |
| `src/http/field.zig` | 1,002 |
| `src/server/engine/engine_state_tcp.zig` | 852 |
| `src/http/field_section.zig` | 791 |
| `src/server/engine/engine_state.zig` | 777 |
| `src/h11/message/message_scan.zig` | 715 |

`std.mem.cut` found each CRLF of the head with a two-byte search, which has no vector path. In a
POST it cost 1,216 instructions in `message_fields.parse` and 513 in `message.read_request`.

### 104b, cut 1: each line end found at its LF

`message_fields.cut_line` finds the first LF with `std.mem.findScalar`, and a CR before that LF
ends the line. `message_fields.parse` and `message.read_request` call it in place of
`std.mem.cut`. A lone LF still takes `std.mem.cut`'s search, so a section that no scan read gets
the same lines and the same errors as before.

| Build | wrk | get | post |
| --- | ---: | ---: | ---: |
| Base, colibri `c6dca418` | 9,138 | 11,557 | 17,456 |
| Cut 1 | 9,014 | 10,925 | 16,378 |
| Change | -1.4% | -5.5% | -6.2% |

- In a POST, `message_fields.zig` fell from 1,636 to 758 instructions, and std's `mem.zig` rose
  from 588 to 875.
- Under valgrind, `std.mem.findScalar` reads one byte a pass (docs/performance.md, "std's scalar
  search under valgrind"). The judge's build takes the vector path, so it can save more than the
  probe shows.
- Mutations of the cut, 6, each `CAUGHT` against `zig build test-h11`: an LF with no CR before it
  loses the byte before it; the line keeps its CR; the rest keeps the LF; a lone LF ends its line;
  a lone LF gives no line; an LF at the first byte reads the byte before it.
- `zig build test` passed on macOS arm64.
- The judge, [48055354966](https://github.com/c4milo/colibri/actions/runs/48055354966), measured
  the cut against colibri `dbcc8906` in two jobs. h11-one's user instructions a connection fell
  from 17,847 to 17,614 and from 17,872 to 17,651, past noises of 0.65% and 0.50%.
- h11-many's user instructions a request fell from 10,463 to 10,357 and from 10,379 to 10,277,
  within noises of 1.62% and 2.63%. No input lost past the noise in either job.
- So the cut stays, by the admission rule as the owner amended it on 2026-10-21.

### 104b, cut 2, dropped: field names compared a word at a time

`names_equal` compared two names of eight bytes or more eight bytes a step, with the letters of
each word lowered at once. Ten mutations of it were each `CAUGHT`. The probe counted it against
cut 1:

| Build | wrk | get | post |
| --- | ---: | ---: | ---: |
| Cut 1 | 9,014 | 10,925 | 16,378 |
| Cut 2 | 9,113 | 11,075 | 16,575 |
| Cut 2, with `names_equal` an `inline fn` | 8,970 | 10,918 | 16,295 |

- In a wrk request, the compares took 23 fewer instructions. `names_equal` no longer inlined into
  its callers, and the callers took about 100 more.
- With `names_equal` inline, the cut saved 0.06% to 0.51%. The judge's count also holds the loop
  and the pump, so a gain of this size stays under its floor of 0.5%.
- The cut needed a fourth file whose name starts with `field_`, so it also moved three files into
  a subdirectory. The byte compare stays, and the move was dropped with the cut.
