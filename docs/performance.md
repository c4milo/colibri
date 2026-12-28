# Performance work in colibri

The method every performance change follows is pepegrillo's `docs/performance/`, starting at
`performance.md`. `zig build guide` installs it, at the commit `build.zig.zon` pins, to
`zig-out/docs/performance/`; read it first. This appendix is what that method leaves to the project:
colibri's instruments, its admission rule, its baselines and the pitfalls it has paid for. CLAUDE.md's
Performance section states the rules, and design §11 holds the method's numbers for this tree.

## The instruments

- The judge is `bench/run.sh` on the `ubuntu-24.04-arm` runner, a Neoverse N2, which
  `.github/workflows/bench.yml` runs when a person starts it (decision 33 as amended on
  2026-09-30, design §8 step 13a). macOS publishes no number (decision 32). The script builds the
  test-only h2 server in ReleaseSafe, pins it to one core and h2load to two others, and counts the
  server's instructions, cycles, CPU time and system calls with `perf stat`, run as root. It has
  eleven inputs, four more with `--h11`, and four more with `--h3`:
  - `h2-many` and `h2-tls-many`: many requests on each of a few connections, counted per request,
    in cleartext and over TLS.
  - `h2-one` and `h2-tls-one`: one request on each connection, counted per connection.
  - `h2-routes-many`: h2-many against the server with `--routes github`, whose router answers
    the GitHub API's 131 GET routes, which h2load sends in turn. It is the one input that counts
    `server.Router`'s cost, which the owner asked for on 2026-10-28 (design §8 step 13h).
  - `h2-k8s-routes-many`: h2-routes-many over 463 of the Kubernetes API's routes with `--routes
    kubernetes`, which h2load sends 228 GET routes of. Its segments are longer than the GitHub
    API's: 220 of its 352 literal edges have more than 8 bytes (design §8 step 13l).
  - `h2-routes-post-many` and `h2-routes-post-late-many`: h2-many as a POST to a route of that
    route table, whose route reads its whole body (design §8 step 50b). The first body has 128
    bytes, and arrives with its header. The second has 8,192 bytes. The streams of a connection
    pass h2's first window of 65,535 bytes together (RFC 9113 §6.9.2), so that body arrives in a
    later receive than its header. Only colibri's servers answer them.
  - `h2-large-many` and `h2-tls-large-many`: h2-many against the server with `--body 262144`, so
    each answer carries 256 KiB, past the server's output several times, and goes out over many
    `send` calls. h2load sends 2,000 requests a round, a tenth of h2-many's. They count what a
    large response costs, which the owner asked for on 2026-11-19 (design §8 step 13n). Only
    colibri's servers answer them.
  - `h2-coded-many`: h2-many against the server with `--coded`, and each request accepts gzip, so
    each answer goes out coded in gzip. It counts what a coded response costs, which the owner
    asked for on 2026-11-19 (design §8 step 13t). Only colibri's servers answer it.
  - `h11-many`, `h11-tls-many`, `h11-one` and `h11-tls-one`: the same four loads over h11, which
    wrk sends, as the baselines below describe (design §8 step 13g).
  - `h3-many` and `h3-one`: the same two loads over h3, against the test-only UDP server in its
    `h3` mode (design §8 step 13d). Each request asks for a file of the same eight bytes, which
    the server reads from its directory: the h3 servers design §11.3 names answer from files
    alone, so colibri's does the same work. The h2load that sends them is the one
    `tools/h3load/Dockerfile` builds with HTTP/3, run from its image on the load generator's
    cores.
  - `h3-bbr-many` and `h3-bbr-one`: the same two h3 loads with the server's `bbr` option, so each
    connection runs BBRv3 in place of CUBIC (design §8 step 29d).
- With `--websocket` the judge runs three inputs in place of those: `websocket-small-many`,
  `websocket-large-many` and `websocket-deflate-many` (design §8 step 128). Each counts the
  server for one message that it echoed. `bench/websocket/load` sends them, and "The charts of
  the README" below describes each load.
- Each input runs one warm-up round, which the report discards, and then five rounds. With
  `--base`, the base and the change take turns in each round, and the order alternates. The report
  gives each input's median and spread, and the ratio of the change to the base with the losses
  first. The run fails when an input loses past the noise: the larger of the two spreads and the
  floor.
- The report has one block for each protocol of the run, in the order h11, h2, h3 and websocket.
  The heading of a block names its protocol and the client that sends its load: wrk, h2load,
  h2load with HTTP/3, or `bench/websocket/load`. Each table of a block has rows for the inputs of that protocol alone. A protocol with no
  input in the run has no block.
- For each input counted per connection, the report also gives the connections one core of the
  server completes a second: the reciprocal of the median CPU time per connection. That is design
  §11.2's handshakes per second for a server whose CPU is the limit. It is a time, so it is
  compared within one job and never across jobs.
- The programs the judge and `tools/h3load.sh` time, `http-server` and `quic-udp`, export stdx's
  vector `memset` on Linux under Zig 0.16, as each program of the tree does (decision 198). The
  `memset` of compiler_rt writes one byte at a time, for Zig's fills and chapulin's C code alike.
  The report names the `memset` each build links.
- The report writes the machine beside the numbers, as decision 33 requires: the CPU, the kernel,
  the core count, the path, the socket buffer sizes, the certificate type, and the cipher suite
  each build ran.
- The workflow runs two jobs, each on a runner of its own, and a change stays only when it wins
  past the noise in both. A number from one job is never compared with a number from another.
- The floor is 0.5% for a judge run's instructions per unit, which the owner set on 2026-09-30,
  and decision 33's 5% for a filter run's CPU time, which moves by more on a laptop. In five jobs
  of a tree against itself on the runner, no ratio of instructions per unit moved from 1 by more
  than 0.13%. Every spread stayed at or under 0.20%, except h2-one's once the programs had their
  own `memset`, which reached 0.80%: a cleartext connection then costs about 305,000 instructions,
  and how the server's loop groups connections from tick to tick moves some of them. That input's
  own spread then sets its noise. The runs are
  [36686649022](https://github.com/c4milo/colibri/actions/runs/36686649022) (its one job that
  passed), [36717711394](https://github.com/c4milo/colibri/actions/runs/36717711394), and, with
  the `memset` override, [36727047216](https://github.com/c4milo/colibri/actions/runs/36727047216).
- A profile shows where the time goes, and is never a measurement. `bench/run.sh --profile`, and
  `bench.yml`'s `profile` input, sample the server at 1,999 Hz with `perf record`, through ten loads of each input after the
  warm-up. They walk each stack by its frame pointers (design §8 step 13h). The report names the functions with the most samples, and the artifact holds the
  folded stacks for a flame graph. A change takes its price from the counts above, never from a
  profile. With `--websocket`, the profile samples the WebSocket inputs, and with `--competitors`
  each alternative under them too. Each section gives the share of its samples that the kernel
  took (design §8 step 135).
- The workflow's `events` input, `BENCH_EVENTS` of `bench/run.sh`, names hardware events that a
  judge run counts beside its own, such as `l1d_cache_refill,stall_backend:u`
  (`bench/run_events.sh`, design §8 step 139). The report gives each per unit. Such a count says
  why the cycles moved, and a change still takes its price from the instructions. The judge's
  virtual machine counts `l1d_cache_refill` and `stall_backend`, and 0 for the refills of L2 and
  of the last level, so the report names the sizes of the server core's caches.
- A laptop run is a filter: it orders candidates and never lands in a document.
  `bench/run.sh --filter` needs neither perf nor taskset, and reads the server's CPU time from
  each thread's `/proc` schedstat.
- A probe counts the instructions of one call under callgrind, with no socket, in a Linux
  container. `bench/router/run_time.sh` counts one `match` of `server.Router` (design §8 step
  21e). `bench/call/run_time.sh` counts one h11 request through `server.Engine` and
  `server.Router` (design §8 step 104). A probe is a filter too: it orders the cuts, and the judge
  decides each one.
- `tools/h3load.sh [requests] [port]` runs `h2load --h3` from an image built from pinned tags; the
  QUIC Interop Runner (`tools/interop.sh`) and Go's h2 server over TLS are peers for conformance,
  and a load's peer where a number says so.
- The units of work are a frame, a request and a connection; a claim is priced against the four
  orders of magnitude CLAUDE.md names: a cache reference, a main-memory read, a syscall and a
  network round trip. No cost of the four is measured on the judge yet; the first change that
  needs a price measures it and records the run here.

## The admission rule

The shared rule until design §11 states one in numbers: a change stays when it wins past the noise
in `bench/run.sh`'s numbers and no input loses past the noise; the losses come first in the report,
with the request's or frame's size beside every speed.

The owner amended the rule for the h11 inputs on 2026-10-21. wrk's load moves the kernel's
instructions so much that a change of about 1% in colibri's own code hides in the total. So on
those inputs a change wins when its user instructions win past their noise in both jobs. No
input's total instructions may lose past the noise in either job. The report compares both counts
on the h11 inputs, and a loss by either count fails the run.

Three runs show the case:
[39549115441](https://github.com/c4milo/colibri/actions/runs/39549115441),
[39549122678](https://github.com/c4milo/colibri/actions/runs/39549122678) and
[39549129900](https://github.com/c4milo/colibri/actions/runs/39549129900). Each change saved 747
to 957 user instructions a connection on h11-one, with spreads of 0.31% or less. The totals'
spreads on that input were 1.75% to 9.04%, so each total stayed within the noise.

The owner extended the amendment to the WebSocket inputs on 2026-12-21. The kernel's count is
most of a small message's: about 1,500 of the 2,160 instructions of a 64-byte echo. So on those
inputs too a change wins when its user instructions win past their noise in both jobs, no input's
total instructions may lose past the noise, and the report compares both counts.
[50691210139](https://github.com/c4milo/colibri/actions/runs/50691210139) shows the case (design
§8 step 139). websocket-small-many's user instructions fell from 655.4 to 614.0 and from 654.0 to
615.0 per message, with spreads of 1.50% or less. Its totals fell by 1.45% and 1.29%, against a
noise of 1.52% and 0.93%, so one job's total stayed within the noise.

The owner admitted one change that loses by the rule, on 2026-10-26: `TCP_NODELAY` on each socket
the test-only server accepts. The rule counts instructions, and this change trades instructions
for latency, which `bench/run.sh --latency` measures (design §8 step 13f).

- **The cost.** One `setsockopt` for each connection: h2-one lost 1.38% and 1.49% of its
  instructions per connection, past the noise, in the two jobs of
  [40374474584](https://github.com/c4milo/colibri/actions/runs/40374474584). Every other input
  stayed within the noise, and the system calls per connection rose by one.
- **The gain.** Over h2 at 2,000 req/s, colibri's p50 went from 3.40 ms to 0.06 ms and its p99 from
  11.1 ms to 0.10 ms, in [40370739729](https://github.com/c4milo/colibri/actions/runs/40370739729)
  without it and [40374461009](https://github.com/c4milo/colibri/actions/runs/40374461009) with
  it. A small write had waited for the peer to acknowledge the one before it (Nagle's algorithm).

The owner admitted a second batch on 2026-10-28, for the goal of no copy on a request's path,
which the owner set on 2026-10-27 (design §8 step 13h). Its changes:

- the varint encoder writes its bytes in place;
- h2 encodes a response's block in its frame;
- the test-only server swaps its receive buffers.

The rule's verdict and the gain:

- **The rule's verdict.** In [40749185281](https://github.com/c4milo/colibri/actions/runs/40749185281),
  h2-many lost 0.47% of its instructions per request in both jobs, inside the floor of 0.5%. No
  input lost past the noise in either job.
- **The gain.** h2-many's user instructions fell from 11,485 to 11,421 per request in both jobs,
  with spreads of 0.04% or less.

The owner admitted a second change that loses by the rule, on 2026-12-03: the byte-level radix
tree of routes (design §8 step 99).

- **The rule's verdict.** In [47025364746](https://github.com/c4milo/colibri/actions/runs/47025364746),
  h2-tls-large-many lost 0.95% of its instructions per request in one job, past a noise of 0.68%.
  That input runs no route table, and its user instructions were 949,046 and 949,045. So the
  loss is in the kernel's instructions. In the other job the same input won by 1.9%, within its
  noise.
- **The gain.** Each routed input won in both jobs but one. h2-k8s-routes-many's user
  instructions fell from 14,170 to 13,754 per request, and h2-routes-many's from 12,924 to 12,824.
  h2-routes-post-many won in one job and stayed within the noise in the other.

## The baselines

Only the `.private` kind of `colibri.Server` and `colibri.Client` has numbers (decision 159). A
`.hosted` object runs on the program's loop, so its cost depends on that loop, and no baseline
measures it (decision 32).

The servers and clients `bench/` and `tools/` run against are peers and numbers, never designs: a
baseline's binary is sampled by function names to split its time, and its source is not read.

`bench/run.sh --competitors` measures nginx, h2o, hyper, http.zig, Go's net/http, fasthttp and
Fastify in turns with colibri's server, over the same inputs (design §8 steps 13c, 13g, 13o and
13p), and
`bench.yml` does so when its
`competitors` input is set. With `--h11`, and `bench.yml`'s `h11` input, four h11 inputs join the
four h2 ones. Each competitor is set up so that all of them do the same work:

- nginx comes from nginx.org's mainline packages, and h2o is built from the commit of its master
  that `bench.yml`'s `H2O_COMMIT` names, with mruby, since h2o publishes no releases now (design §8
  step 13p). The report names the version each binary gives and the OpenSSL it was built with.
  hyper is a program of
  `bench/competitors/hyper/`, built with `cargo build --release --locked`: hyper 1 on tokio's
  single-thread runtime, with rustls over aws-lc-rs for TLS. http.zig is a program of
  `bench/competitors/httpz/`, built in ReleaseFast with Zig 0.17.1, the release its master
  targets. The report names each crate's version, the Rust release and http.zig's commit.
  net/http and fasthttp are the programs of `bench/competitors/nethttp/` and
  `bench/competitors/fasthttp/`, built with `go build` and the runner's stable Go: net/http serves
  h11 and h2, in cleartext and over TLS, and fasthttp serves h11 alone. Each runs with
  `GOMAXPROCS=1`. The report names the Go release and the fasthttp version that `go.mod` pins.
  Fastify is the program of `bench/competitors/fastify/`, which the latency run starts too, on
  Node's latest LTS release: it serves h11 or h2 alone, so an h2 input starts one with `--h2`.
- Each answers every request as colibri's test-only server does, from memory: status 200,
  `text/plain; charset=utf-8` and the eight bytes `colibri\n`. nginx answers with `return`, and
  h2o 2.2 through its mruby handler. `bench/competitors/` holds every configuration and program.
- Each runs one worker on the core the judge pins servers to, and presents the same P-256
  identity. h2load offers TLS_AES_256_GCM_SHA384 alone, so that all of them run one cipher.
  http.zig runs one thread that reads connections and one that answers, both on that core.
- http.zig has no TLS, so it serves the two cleartext h11 inputs, and the report compares
  colibri with it on those alone.
- nginx 1.24 speaks no h11 on a cleartext port that has `http2`, so run.sh starts it without
  `http2` for the cleartext h11 inputs. Over TLS it offers both by ALPN.
- wrk sends the h11 inputs for a time and counts the requests it finished, which are the units.
  On the `-one` inputs each request asks for `Connection: close`. wrk counts a close as a socket
  read error when the answer did not announce it, as http.zig's does not, so the report allows
  those errors there, one for each request at most. load.sh writes the wrk command first, and the
  report requires the close on each `-one` input and on no other. wrk sets no ALPN, so each server
  speaks h11 to it over TLS too.
- Each keeps its own TLS ticket behavior, and each issues tickets. colibri's server issues them
  since design §8 step 48, because the judge passes it `--seconds`. wrk resumes its sessions on
  the h11 `-one` inputs, and h2load never does. So a ticket saves colibri 16% of the instructions
  of a connection on h11-tls-one, and costs it 2.5% on h2-tls-one, which the owner accepted on
  2026-11-11 (design §8 step 13, "Main against v0.15.0").
- The report gives the change's ratio to each competitor, losses first, and a competitor's numbers
  never fail the run. Decision 31 reports where colibri wins, matches and loses.

With `--h3` as well, `--competitors` measures quic-go's h3 server and axum on quinn in turns with
colibri's UDP server over the two h3 inputs (design §8 steps 13d and 13r), and `bench.yml` does so
when both of its inputs are set:

- quic-go's server comes from the image its project publishes for the QUIC Interop Runner, pinned
  by digest, the one `tools/pool_interop.sh` runs. The report names the quic-go commit the
  image holds.
- It runs in a container on the machine's network, on the core the judge pins servers to, which
  leaves Go one processor. `perf stat` counts the server's process from outside the container.
- The image's own start script turns debug logging on. The judge starts the server without that
  script, so that no server writes a log line for a request.
- axum is the program of `bench/competitors/axum/` that the latency run starts too, built with
  `cargo build --release --locked`. With `--www` and `--h3`, it sends each request through axum's
  router, over the h3 crate on quinn, with rustls over ring, on tokio's single-thread runtime. The
  report names the versions of axum, h3 and quinn, and the Rust release.
- Each server reads the same file of eight bytes from its directory on each request, and
  presents the same P-256 identity. h2load offers TLS_AES_256_GCM_SHA384 alone.
- Each answers with the fields its own code adds, which h2load counts before QPACK: colibri's
  server sends 25 bytes of field lines, `content-length` alone, and quic-go's sends 155.

### Throughput at full load

`bench/run.sh --throughput` loads each server at full speed for 10 s, from the two load cores:
h2load with 32 connections of 100 streams each for h2 and h3, and wrk with 32 connections for h11
(design §8 step 13q). colibri's test-only server holds 32 connections on its one worker. The
report gives the requests a second each load tool counted, the median of the counted rounds, and
the share of the load's time the server's threads ran. A server whose core ran under 0.95 of the
time waited for requests: the load tool was the limit, and the server serves at least that rate.
The latency run's paila holds its plan up to about 120,000 requests a second over h2 on the judge
(paila's design §13 step 10), so it does not measure throughput.

### Latency at fixed rates

`bench/run.sh --latency` measures servers that route, under paila at fixed rates (design §8 steps
13f and 13f.10). The README's latency chart comes from the latest release's run, which
[The charts of the README](#the-charts-of-the-readme) describes. Until step 13f.10, oha loaded the
servers. The table below and the list under it are the earlier baseline under oha, kept for the
comparison they record, and the list says what oha could not measure. Run [42532331627](https://github.com/c4milo/colibri/actions/runs/42532331627) is the
baseline. It measured main at `29c407a4` on the judge, `ubuntu-24.04-arm` with Linux
7.0.0-1017-azure, in two jobs on 2026-11-08. The baseline before it, run
[40526708637](https://github.com/c4milo/colibri/actions/runs/40526708637) of 2026-10-27, ran on
Linux 6.17.0-1022-azure. Every server reached a lower rate at 80,000 req/s on Linux 7.0, so
compare servers inside one run alone.

Since design §8 step 13s, the report also gives the share of each load that the server's threads
ran, from 1 s after it starts to 1 s before it ends. For the whole load it gives the UDP datagrams
the kernel took in and sent for each answered request, and those it dropped. Those count every
socket, so the server's and the load tool's together, and a send of segments counts once. paila
names the limit of each load itself: the tool when its own sends left late, and the server when
requests waited for a stream or a connection (paila's design §9). The report counts a rate where
paila named itself in most rounds as paila's, and gives paila's own figures in a section of their
own (design §8 step 13f.10).

This table gives each server's highest rate whose median p99 stays under 10 ms. At that rate,
every request got 200, and every round reached 95% of the rate. Both jobs gave the same table.

| Server | h11 | h2 | h2-tls | h3 |
|---|---|---|---|---|
| colibri | 80,000 | 80,000 | 40,000 | 20,000 |
| axum | 80,000 | 40,000 | 40,000 | 20,000 |
| chi | 40,000 | 20,000 | 10,000 | 10,000 |
| http.zig | 40,000 | — | — | — |
| Fastify | 10,000 | 10,000 | none | — |

The rates step by a factor of two, so the table hides a difference smaller than that. Compare the
p99 at one rate inside one job (§11.4). Each pair gives job 1, then job 2:

- **h2-tls at 40,000 req/s.** colibri's p99 was 4.93 ms and 5.20 ms, and axum's 4.18 ms and
  4.08 ms. At 20,000 req/s the two match, about 1.3 ms each.
- **A 5 s load over TLS measures oha's start.** oha waits about 33 ms after each TCP connect
  before it sends its ClientHello (design §8 step 13j). At 40,000 req/s the requests of those
  33 ms fill the p99 of a 5 s load. In loads of 10 s and longer, colibri and axum match at
  1.4 ms to 1.9 ms. So the p99 over h2-tls at 40,000 req/s does not compare the servers.
- **The p99.9 measures oha's stops.** oha sends nothing for 2 ms to 4 ms at its 65,536th
  request, and the stop doubles each time its count doubles: 54 ms to 58 ms at 1,048,576
  (design §8 step 13j). Each server has the same stops, and under h2load neither server stops
  at those counts. So a p99.9 of 13f rises with the requests of a load, and does not compare
  the servers.
- **h3 at 40,000 req/s.** colibri's p99 was 15.51 ms and 15.30 ms, and axum's 22.86 ms and
  18.61 ms. Neither stays under 10 ms.
- **h3 at 80,000 offered.** colibri reached 54,651 and 57,855 req/s, and axum 50,752 and 54,597.
- **h3 is the servers' cost, not oha's.** The busy shares of step 13s
  ([run 44598317114](https://github.com/c4milo/colibri/actions/runs/44598317114)) show oha's
  busiest thread at 0.79 of the time at most. At 40,000 req/s colibri's core was busy 0.62 over
  h3, 15.5 µs a request, against 0.18 over h2. axum's core runs full near 55,000 req/s. With 160
  requests in flight, colibri's h3 costs 4.0 µs a request
  (https://github.com/c4milo/colibri/issues/139).
- **h2-tls at 80,000 req/s and past it measures oha.** A capture of both directions timed each
  round trip there (design §8 step 13j). oha's side takes 81% to 92% of it, and colibri's
  server uses about half of its core. So a p99 at such a rate does not compare the servers.

## The charts of the README

The README shows six charts of the latest release. This section says how each is measured and
how to read it, and gives the version of each server. It quotes no number of a chart, so a new
release's charts leave no text here stale (decision 185).

Each release tag runs the six runs of `bench.yml` that draw the charts, on GitHub's
`ubuntu-24.04-arm` runner, an Arm Neoverse-N2, each on two runners. The job `charts` draws them with
`bench/chart_release.py` (design §8 step 94). It attaches each chart and its file of values to the
tag's GitHub release, and writes them to the branch `charts`, which the README shows them from. The
release's notes name each run, and say which values of colibri moved 5% or more since the previous
release. The first line under each chart's title names the version and the commit it measured, as
`colibri v0.26.3, commit 5e94ced4`. A run past a tag names the tag and the count of commits after
it, as `v0.26.3+4` (design §8 step 102).

Each bar chart gives the first of its run's two jobs. Each latency chart gives each server's row
from the job where its p99 is the higher. Each server runs on a core of its own, and the load generator runs on two other cores. colibri's numbers
come from its test-only servers ([design §9](design.md)), which serve through the `server` module
on Rotor's loop. The sections above say how each number is measured and what limits it. Each bar
chart draws a dashed line at colibri's value in the previous release. A chart compares nothing with
a release that ran on another CPU model or was measured another way (design §8 step 13u).

Each chart marks a value of colibri that moved 5% or more since the previous release, ▲ when it is
better and ▼ when it is worse. Each latency chart marks the share of its core that colibri's server
ran in each panel. Two runs of `bench.yml` run on different runners, and one value can differ by 9% between the
two jobs of one run. So a mark follows these rules (decision 185, rule 5):

- A bar chart's file of values keeps colibri's value in each job. A value gets a mark only when
  every job of the release moved 5% or more against every job of the previous one, in one
  direction. The mark gives the least of those changes.
- A throughput bar marked ≥ in a job is the load tool's value, and gets no mark.
- A latency chart's mark compares colibri's busy share at the highest rate that every job of both
  releases held, where each share is under 0.95. Its file keeps colibri's highest sustained rate
  too, which gets no mark: near a limit that rate measures the runner (decision 190).
- A latency chart's method names its load tool, its rates and its count of jobs. A release
  measured another way marks no change: the first one under paila marked none against a release
  under oha (design §8 step 13f.10).

Each other server is at its latest release, or at its latest commit where the project has no
recent release:

- nginx 1.31.10, from nginx.org's mainline packages, and h2o at commit `d3e43fc`.
- hyper 1.12.0 on tokio 1.54.1, with rustls 0.23.46 on aws-lc-rs.
- axum 0.8.9 on hyper, and over h3 on the h3 crate 0.0.8 and quinn 0.11.12.
- http.zig at commit `1bb71ff`, which serves h11 alone.
- Go 1.27.4's net/http, and fasthttp 1.79.0, which serves h11 alone.
- chi 5.5.0, a router on net/http, and over h3 on quic-go 0.65.0.
- Fastify 5.12.8 on Node 26.13.1.
- quic-go's h3 server, from its QUIC Interop Runner image.

The three WebSocket charts have servers of their own, each an echo server on its library:

- uWebSockets v20.81.0 with its uSockets, built with no TLS.
- gorilla/websocket 1.5.3, on one thread of Go's runtime.
- tokio-tungstenite 0.30.0 on tokio 1.54.2, on one thread. It implements no
  permessage-deflate.
- ws 8.23.4 on Node.

**CPU time a request.** The time the server's threads ran, in user space and in the kernel, for
each request of a load of many requests: `bench/run.sh --competitors --h11 --h3`. Shorter is
better. Each panel gives each other server's time as a multiple of colibri's, and its title says
where colibri is best, where another server ties it, and where another server is better. Two
servers tie when their times differ by no more than the larger of their two spreads. The report
beside the chart also gives the instructions and the system calls of each request.

**Throughput.** `bench/run.sh --throughput --competitors --h11 --h3`: h2load, or wrk for h11,
loads each server at full speed for 10 s, with 32 connections and 100 streams on each h2 or h3
connection. The chart gives the requests a second the load tool counted. Longer is better. A bar
marked ≥ is one where the server's core was not full, so the load tool and not the server was the
limit, and the server serves at least that rate.

**Latency.** `bench/run.sh --latency`: paila sends GET requests over the GitHub API's routes at
fixed rates, from 2,000 to 320,000 a second. It plans each request at an instant, and times each
from that instant. It runs a worker on each of its 2 cores, and keeps 512 requests in flight over
h2, h2 with TLS and h3, 32 connections of 16 streams, and 128 connections over h11.

- **The chart draws latency distributions,** as the WebSocket latency chart below does (design §8
  step 134). Each protocol has one row for each server. The row counts the server's responses by
  their time over the counted rounds, in bins that are each 1/20 of a decade wide.
- **paila counts each time in a counter of its histogram,** 1 µs wide up to 2,047 µs and 0.1% of
  its time wide at most above. The report counts each counter in the bin that holds it. A counter
  that lies across two bins counts in each by the part of its width there.
- **Each protocol draws one rate.** It is the highest that every server sustained in every job:
  every request answered 200, 95% of the rate reached in every round, and p99 under 10 ms. Where
  no rate held for every server, the chart draws the lowest rate and says so.
- **A rate where paila was the limit is never the rate drawn.** paila names itself the limit of a
  rate where its own sends left late in most rounds (design §8 step 13f.10). Such a rate that the
  server held still counts as held in the chart's file of values.
- **The marks of a row are the WebSocket chart's:** the row of the job with the higher p99, the
  band of the rounds' p99 of both jobs, the share of its core that the server ran, and a triangle
  at the p99.9 of paila's own send lateness.

The report names each status other than 200 and each of paila's errors of a round that was not all
200 (https://github.com/c4milo/colibri/issues/172).

**WebSocket.** `bench/run.sh --websocket --competitors`: each server echoes each binary message
on `GET /echo`, in cleartext (decision 193, design §8 step 128). The chart gives the time the
server's threads ran for each message that it echoed, as the first chart gives a request's.
Shorter is better. Its three panels are three loads:

- messages of 64 bytes, 16 on their way on each connection;
- messages of 16 KiB, 4 on their way on each connection;
- messages of 1 KiB that compress, under permessage-deflate with no context takeover, where the
  server inflates each message and compresses its echo.

`bench/websocket/load`, a program of this tree, sends them from two other cores on 8
connections, and compares each echo with what it sent. A run where one message has no echo gives
no report. A panel has no bar for a server whose library lacks the extension, and the chart's
subtitle names it. A bar's words end inside its panel: where they are longer than the space right
of the bar, every bar of the panel draws shorter. colibri's echo goes through its test-only route, the `server` module and
`websocket.Connection`.

That chart gives a cost and no rate. The two charts below give the rate and the latency, by the
owner's ruling of 2026-12-20 (decision 193 as amended, design §8 step 131).

**WebSocket throughput.** `bench/run.sh --websocket --competitors --throughput`:
`bench/websocket/load` keeps each load's messages on their way for 10 s, on the 8 connections of
the chart above and with as many messages on their way. The chart gives the messages a second
whose echoes the load read inside that time. Longer is better. One load tool on two cores loads
each server, so a server that echoes faster than the tool sends leaves the tool as the limit. A
bar marked ≥ is one where the server's core ran under 0.95 of the time: the server echoes at least
that rate, and the bar gets no mark.

**WebSocket latency.** `bench/run.sh --websocket --competitors --latency`: `bench/websocket/load`
sends each load's messages at fixed rates, as one ladder on 8 connections, 5 s a rate. It plans
each message at an instant, and times it from that instant to the end of its echo. A connection
keeps 64 messages on their way at most, and a message that finds no space waits, with its time
still counted from its instant. So a server that falls behind shows the wait. The rates rise from
10,000 to 1,280,000 a second for the 64-byte messages, from 2,000 to 80,000 for the 16 KiB ones,
and from 2,000 to 60,000 for the compressed ones.

- **The chart draws latency distributions.** Each load has one row for each server. The row
  counts the server's echoes by their time over the counted rounds, in bins that are each 1/20 of
  a decade wide. A bin is as high as its share of the row's echoes. A row further left is better,
  and a narrower one is steadier.
- **A row shows how far its echoes reach.** 1% of a row's echoes lie past its p99, over bins that
  would each draw under a pixel. So a bin that holds an echo draws a thin line at least, and the
  line ends at the row's longest time.
- **The lines are medians, and a band holds every round.** A row draws a line at the median of
  its rounds' p50 and a dotted one at the median of their p99. The band behind them runs from
  the lowest p99 of a round to the highest. Two rows whose bands meet do not differ in p99.
- **Each row names the share of its core that the server ran.** The rate follows the slowest
  server of the load, so each other server answers it with a part of its core. The share says how
  far a row is from its server's limit.
- **Each load draws one rate.** It is the highest that every server of the load sustained in
  every job: every message echoed, 95% of the rate reached in every round, and the median p99
  under 10 ms. So each row of a load answers the same messages. Where no rate held for every
  server, the chart draws the lowest rate and says so.
- **Each row is of one job.** With two jobs, the row is of the job where the server's p99 is the
  higher, with that job's lines and share. The band holds the rounds of both jobs. The chart
  calls a job's measurement a run: "Each row is the higher p99 of 2 runs".
- **A triangle marks the load's own delay.** It is the p99.9 of the load's own lateness at the
  row's rate, the median of the rounds: how late the load found a message at the turn that first
  found it due. Each time holds that lateness. So a p99 that lies near the triangle is the
  load's as much as the server's.
- **The chart's words are few.** The lines under each chart's title say what a row or a bar is,
  and the legend names each mark. This section holds the method.
- **The load names the side that was the limit of each rate.** Each of its two threads sends
  what is due and reads what arrived, in turns. The turn that first finds a message due finds it
  late by the load's own work. Where a tenth of the messages were 100 µs late or more then, the
  load was the limit, and the chart draws no such rate. Where a tenth had no space then, the
  server was.

The report gives each rate's distribution, and each server's highest sustained rate, which the
chart's file of values keeps for colibri.

What the chart cannot say:

- **The load's own time is in each time.** A time holds the loopback and the turn of the load
  that reads the echo. So the short times of a row are the judge's as much as the server's, and
  two rows within a bin of each other do not differ. The report's last section gives the load's
  own lateness at each rate, and the triangle draws its p99.9.
- **Two jobs may run on two CPU models.** The row of one server may be of one job, and the row
  under it of the other. The band holds both jobs, and it is what compares two rows.
- **The rate is one step of a ladder.** The rates of a ladder double, so the rate drawn may lie
  as far as half under the limit of the load's slowest server. When that limit moves a step
  between two releases, each row moves with the rate.
- **A row is no bound.** It is what one runner measured in a few seconds a round, under one load.

### The gate of a WebSocket echo

The judge runs at a release and when a person starts it. CI holds each commit with a count
(decision 193, design §8 step 129). `zig build instructions` counts the instructions of ten cases
of `websocket.Connection` under cachegrind, with no socket: an echo of 64 bytes, of 16 KiB, of a
text of 1 KiB and of a compressed 1 KiB, a client's round, and a handshake. Four more echo 64
bytes and 16 KiB through `receive_into`, and through `peek_message` and `take_message`
(decision 194, design §8 step 132). A case that moves more than 2% from
`bench/instructions.zon` fails `tools/ci.sh`.

- A count is the same on a busy runner as on a quiet one, so the bound can be 2%. A time on a
  hosted runner moves by more than that between two jobs of one run.
- A count that falls past the bound fails too. The commit that makes a case cheaper writes the
  baseline anew with `zig build instructions-rewrite`, so the gain stays held.
- The count holds the `websocket` module alone. The engine's part of a tunnel is the judge's:
  run `bench/run.sh --websocket --base <tree>` before a change to it.
- An instruction is not a cycle. A change that trades instructions for cache misses passes the
  gate, and the judge's cycles decide it.

## Memory per connection

The table gives the size in bytes of each struct a program places, and of the connection in each
slot of an endpoint and in each transport of a client's pool. An endpoint holds a server's connections
(design §8 step 21b.6). Each size comes from the code that the build compiles (design §8 step 13b,
§11.2).

`zig build bench-memory` prints the table for the objects the build targets, and `zig build test`
fails when the table here differs from it. The sizes depend on which object chapulin builds: x86-64
and arm64 build its host objects (decision 97 as amended), so one table serves both. Any other
target builds its device objects, prints another heading, and its test fails until this section
holds its table. An endpoint holds each QUIC connection's receive pool. A QUIC connection listed by
itself holds none: a client's program passes one to `Pool.init`, whose default the table lists.
A client's pool holds its TCP connections and its exchanges in memory that the program supplies:
`Pool.memory_bytes(options)` bytes beside the fixed part that `@sizeOf` gives (decision 35 as
amended), and the table lists both at the default counts. That memory holds each connection's
slots too, and the QUIC connection's request streams, one for each request that a connection
holds at once (decision 186).
The two endpoints of one slot each hold one connection and the endpoint's fixed part, about 19.0 KiB
beside a TCP connection and 18.1 KiB beside a QUIC one, of TLS and connection configuration, which
every endpoint holds once.

With chapulin's host objects:

| Struct | Bytes | What it holds |
| --- | ---: | --- |
| `server.Engine(.{})` | 49789152 | a server's connections at the default capacity: 16 over TCP, and 16 over QUIC with their receive pools |
| `server.Engine(.{ .tcp_connections = 1, .quic_connections = 0 })` | 174032 | an engine that holds one TCP connection |
| `server.Engine(.{ .tcp_connections = 0, .quic_connections = 1 })` | 2965392 | an engine that holds one QUIC connection, with its receive pool |
| `std.meta.Elem(@FieldType(server.Engine(.{}), "tcp"))` | 154368 | the connection each TCP slot of an engine holds: h11 or h2, in cleartext or over TLS, with no TLS session |
| `server.Config.tls_buffer_len(1)` | 72127 | the bytes of `Config.tls_buffer` that hold the TLS session of one TCP connection over TLS (decision 167) |
| `std.meta.Elem(@FieldType(server.Engine(.{}), "quic"))` | 1438752 | the connection each QUIC slot of an engine holds, without its receive pool |
| `server.EncoderPool(.{})` | 1461296 | the encoders a program gives a server's connections, at the default options |
| `std.meta.Elem(@FieldType(client.ConnectionPool(.{}), "tcp"))` | 212128 | each TCP connection of a pool: h11 or h2, in cleartext or over TLS |
| `std.meta.Elem(@FieldType(client.ConnectionPool(.{}), "tcp_links"))` | 56 | what a pool tracks of each TCP slot's connection |
| `std.meta.Elem(@FieldType(client.ConnectionPool(.{}), "entries"))` | 72 | each exchange a pool holds at once |
| `@FieldType(client.ConnectionPool(.{}), "quic")` | 549592 | a pool's QUIC connection, without its receive pool |
| `client.ConnectionPool(.{})` | 581584 | a pool's fixed part: its QUIC connection and link, and its TLS configurations |
| `client.ConnectionPool(.{ .quic = false })` | 16544 | the fixed part of a pool with no QUIC state |
| `client.ConnectionPool(.{}).memory_bytes(.{})` | 484312 | the memory a pool takes at the default counts: one TCP connection, its link, 16 requests, each connection's 16 slots and the QUIC connection's 16 request streams |
| `client.ReceivePool(.{})` | 1507848 | the receive pool a program passes to a pool, at its default capacity |
| `h11.Connection` | 35096 | the h11 state inside a TCP connection |
| `h2.Connection` | 84072 | the h2 state inside a TCP connection |
| `h3.Connection` | 147112 | the h3 state inside a QUIC connection |
| `quic.Connection` | 223392 | the QUIC state inside an h3 connection |
| `tls.record.Client` | 28864 | a TLS client session over TCP |
| `tls.record.Server` | 30880 | a TLS server session over TCP |
| `tls.quic.Client` | 94424 | a TLS client session inside QUIC |
| `tls.quic.Server` | 93960 | a TLS server session inside QUIC |

## Pitfalls this tree has paid for

- **compiler_rt's `memset`.** Symptom: on the judge, a cleartext h2 connection cost 857,000
  instructions against 46,100 for a request on an open one, about 2.8 for each byte of the server's
  TCP connection. Cause: on Linux every `memset` in a Zig 0.16 program is compiler_rt's, which
  writes one byte at a time, and each connection's structs are filled through it. Rule: each
  program whose build links stdx exports stdx's vector `memset` from its root file (decision 198).
  The programs colibri times exported a vector `memset` of their own first (4267c63), which brought
  the connection to 305,000 instructions. A program that links colibri exports stdx's too, as each
  example does.
- **A scratch array as large as its limit.** Symptom: every h2 response cost about 940
  instructions before it wrote a byte, whatever it carried. Cause: ReleaseSafe fills an
  `undefined` local with 0xAA on every call, and `respond` copied the caller's fields into an
  array of `field_count_max` lines, 4,096 bytes. Rule: read the caller's data where it is, and
  size a scratch array to its data, as pepegrillo's guide says under "Copies and fills". Design
  §8 step 17 has the judge's numbers.
- **A union constant stored whole.** Symptom: each accepted connection cost 35,700 instructions
  for a zero fill of 163,392 bytes. Cause: Zig 0.16 stores a union constant such as `.none` over
  every byte of the union, its largest payload's included. Rule: where a payload is large, store
  the tag with `.{ .none = undefined }`, and read the disassembly for the fill again at each Zig
  upgrade, because the language fixes the tag alone. Design §8 step 17 has the judge's numbers.
- **A large payload made `undefined` to change a union's field.** Symptom: each coded response
  wrote 299,768 bytes of 0xAA before its encoder started. Cause: `.{ .gzip = undefined }` names a
  payload of that size, and ReleaseSafe writes 0xAA over all of it. Rule: hold a large payload
  that changes type as bytes beside a tag of its own, and start it in place through a pointer of
  its type. Design §8 step 67 has the numbers, and step 69 removes the same fill from h11's
  decoders.
- **h2load's exit status.** Symptom: one job of the first `bench.yml` run measured a server that
  had not started, and 0 of 20,000 requests succeeded. Cause: h2load exits 0 even when every
  request fails, so a readiness check on its status passes at once. Rule: read the count h2load
  reports, as `bench/run.sh` does.
- **perf's task-clock unit.** Symptom: CPU time a million times too large. Cause: perf 6.17
  writes task-clock in nanoseconds with no unit, where earlier versions wrote milliseconds as
  `msec`. Rule: read the unit perf writes beside each value.
- **A call that asks the engine for nothing.** Symptom: after design §8 step 79 the judge
  counted 13 of 15 inputs slower, h11-one by 10% to 12%. Cause: the server's loop called
  `output_stream` for each socket that a turn touched, and passed each connection a read of no
  bytes after each send. Such a call fires the connection's deadlines, observes them and touches
  its slot, so the next read of the engine's events polls the connection again. Rule: a loop
  passes the engine bytes only when a socket holds unread ones, calls `output_stream` only when its
  entry may have unsent bytes, and reads everything else with `receive(.none)`. Design §8 step 79
  has the counts.
- **An event that comes one turn late.** Symptom: with step 79's fixes h11-one still lost 6.9%
  of its user instructions on the judge, while the counts of the fixes showed a gain. Cause:
  the engine reported `close` only after `sent_stream`, so a socket armed a receive that its
  close then cancelled. wrk asks for the close on that input, and the paced client of the
  counts closed first. Rule: count each input as the judge's client sends it, and give a
  program what its next call depends on before it makes that call. Design §8 step 80 has the
  counts.
- **A count on one connection.** Symptom: step 80's counts showed a gain on every load. On the
  judge h11-tls-many then lost 3% of its user instructions, and h2-tls-large-many 1.9%. Cause:
  each count ran its load on one connection, and the judge runs 16. With 16, the step of one
  connection reads the events of another in the same turn. A TLS connection whose records
  went to its socket inside its step was read once more with no bytes, and the server tried
  to write each 256 KiB response 17 times where 8 tries write it. Rule: count each input on
  16 connections too, as the judge's client sends it. Design §8 step 80 has the counts.
- **A runner core that stdx does not list.** Symptom: in the bench run of `v0.26.4`
  ([run 47671887140](https://github.com/c4milo/colibri/actions/runs/47671887140)), two of four
  jobs failed `h2-tls-many` with "answered no request". Cause: those runners had a core other than
  the Neoverse N2, and the hypervisor hid HWCAP_DIT. stdx states data-independent timing there
  only for a core on its list, which holds the N2 alone. So the server held
  TLS_CHACHA20_POLY1305_SHA256 alone, and the bench offers TLS_AES_256_GCM_SHA384 alone (decision
  175). Rule: `bench/run.sh` starts the server once with TLS before it builds the competitors.
  When the server holds no AES suite, the run stops and prints the core's MIDR_EL1
  (`bench/run_timing.sh`). The core was a Neoverse V3, MIDR_EL1 0x410fd841. stdx 0.6.1 lists it
  beside the N2, after a probe on two V3 runners (stdx decision 40 as amended on 2026-12-06).
- **std's scalar search under valgrind.** Symptom: in the probe of design §8 step 104,
  `std.mem.findScalar` ran its loop of one byte a pass. Cause: Zig 0.16's `std.mem.findScalarPos`
  skips its vector path when `std.debug.inValgrind()` is true
  (https://github.com/ziglang/zig/issues/17717). Rule: a probe counts too many instructions for
  each std search with a vector path, so the judge decides each cut that adds or removes one.

## Commands

```bash
bench/run.sh [--filter] [--base <tree>] [--competitors] [--h11] [--h3] [--rounds <n>] [report.md]
bench/run.sh [--h3] --latency [--network | --waits | --bulk] [--rounds <n>] [report.md]
bench/run.sh --throughput [--competitors] [--h11] [--h3] [--rounds <n>] [report.md]
bench/run.sh --profile [--h11] [--h3] [report.md]
bench/run.sh --websocket --profile [--competitors] [report.md]
bench/run.sh --websocket [--filter] [--base <tree>] [--competitors] [--rounds <n>] [report.md]
bench/run.sh --websocket [--competitors] --throughput [--rounds <n>] [report.md]
bench/run.sh --websocket [--competitors] --latency [--rounds <n>] [report.md]
python3 bench/chart.py cpu|throughput|latency|websocket|websocket-throughput|websocket-latency <report.md> <run> [out.svg] [--release <tag>] [--previous <file>]
zig build bench-memory
zig build instructions
zig build instructions-rewrite
tools/h3load.sh [requests] [port]
tools/interop.sh [peers] [tests]
```

The section "Commands" of [CLAUDE.md](../CLAUDE.md) says what each mode measures, what it needs,
and which of its numbers are published: `--network` runs four tc netem profiles of delay and loss
(design §8 step 13i), `--waits` records the server's core with `perf sched` (step 13j), over h3
alone with `--h3` before `--latency`, and
`--bulk` downloads a file of 2 MiB through a path of 20 Mbit/s (steps 13k, 29c and 35e).
