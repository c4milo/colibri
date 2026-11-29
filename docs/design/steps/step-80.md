# Design §8 step 80: a lend gives the socket its bytes, as a copy did, 2026-11-28

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 176](../../decisions/0176-a-tcp-socket-sends-from-its.md) as amended,
[decision 110](../../decisions/0110-the-servers-defences-against-denial-of.md) as amended a
tenth time, [#169](https://github.com/c4milo/colibri/issues/169),
[#137](https://github.com/c4milo/colibri/issues/137)). The judge failed
[step 79](step-79.md) on h11-one. The owner ruled on 2026-11-28 "Do the redesign now", approved
the rule of the proposal in the issue, and chose the exact heap first.
- **The rule.** Bytes are out once a lend or a copy gave them to the socket. Step 79 made
  "out" mean that the socket's send had ended. So each send's end moved deadlines, and a
  connection's `close` came one turn after its last bytes left the engine.
- **No name changes.** No root gains or loses a name. `server.Engine` keeps `output_stream`,
  `sent_stream` and `send_stream`, and their comments say the rule. docs/usage.md says what a
  program does.
- **The engine.**
  - `connection_output.owes_socket` says whether a connection holds bytes that no lend gave
    the socket: the output's bytes after the lent ones, and over TLS the output's bytes and
    the records that a send left. The idle deadline, the linger, `should_close` and
    `should_half_close` read it. A request body's meter reads `unlent_within` for its
    WINDOW_UPDATE.
  - So the engine reports `half_close` and `close` once the last bytes are lent. `ended` still
    waits for `sent_stream`.
  - `sent_stream` of a whole lend, on an open socket, runs `connection_output.took_whole`. It
    drops the bytes, counts them, and stops the connection's send meter when the output holds
    nothing. It fires and observes no deadline. The call marks the slot's deadline for the
    next `deadline_ns` (INV-31, the exact heap). In cleartext it counts the room that the
    send freed, and asks for a poll only when that room can bring an event: the connection
    reads with no bytes, as h2 does, or a response waits to write. Over TLS the send took
    records of the session's buffer, and the output holds what it held. So the call counts no
    room and asks for no poll. The poll that `output_stream` asked for reads the connection
    as it is, and reports the `send` of bytes that the buffer had no room for.
  - A send that took part of a lend, and a send that ends after the socket closed, do what
    they did.
  - `output_stream` asks for the slot's poll, as before, and the poll reports what the lend
    brought. It moves the slot's count of room only when the lend freed room: it wrote a coded
    response's bytes out, or sealed the output into records. Only then does it let a `receive`
    with no bytes read the connection again at the same instant. A lend of the output in
    place frees no room, and changes nothing that such a `receive` reads. Before, each lend
    did both, so the poll after a lend asked each response that waits whether it could write,
    and passed an h2 connection a read of no bytes.
  - The poll of a connection whose transport closed, and whose table holds no request, asks
    the connection nothing more. Before, it passed the connection a read of no bytes, which
    fired and observed its deadlines, once after its `close` and once before its `ended`.
- **A send that takes part of a lend after a `close`.** The proposal did not name this case.
  The engine lends a connection it closed nothing more. So the program's socket sends the rest
  of what it was lent, from the same bytes, and the program calls `sent_stream` once they are
  all out or the socket failed. `end_send` does it in both loops. Before a `close`, a count of
  part of a lend goes back at once, as before. The rule follows from the proposal's "the
  program lets the send end, and then closes". The owner ruled it so on 2026-11-29: the
  socket sends the rest.
- **The loops**, of `colibri.Server` (`server_pump.zig`, `server_loop.zig`) and of the
  test-only server (`server_session.zig`, `server_worker.zig`):
  - In cleartext a step lends before it reads the engine's events, where `send_stream` was
    before step 79. The engine then reports no `send` for a response that the step wrote, and
    the step reads the `close` that the lend brought. So a socket whose connection closes arms
    no receive.
  - An entry's `send_owed` says that its connection may owe bytes: the engine took bytes of a
    response, the router took the event that ends a request or a `writable`, or the engine
    reported a `send`. An entry that owes nothing asks the engine for nothing. A route that
    answers before its request ends is lent at the engine's `send`.
  - Over TLS no step lends. The loop lends when it arms the socket, once every entry of the
    turn was stepped, as step 79's fixes did (`lend_sealed`). A lend seals records, so the
    responses to the requests of one read leave in one record. It also frees the output's
    room, and no step of the turn reads what the room brings. Its `close` is read in the
    entry's next step, as before this step. So this step changes no count over TLS but what
    the engine's own changes move.
  - A socket takes one lend for each send. One that holds lent bytes, in a send or before it,
    keeps its entry owing, and the turn after the send's end lends. In cleartext no loop
    lends when it arms a socket.
- **The judge's first run stopped at h2-tls-large-many.**
  [Run 46184405519](https://github.com/c4milo/colibri/actions/runs/46184405519) measured
  41762a5, and the new server did not pass that input's warm-up, so the run wrote no report.
  - After a lend the engine reports a `send` at once when it holds bytes that the lend had no
    room for. Over TLS those are records past the session's buffer, which 256 KiB responses
    fill.
  - 41762a5 let a socket take a second lend before its send started. With one connection its
    step lent once. With several, the step of one connection read the `send` of another, which
    was then stepped again, lent again and got its `send` again. The connections woke each
    other until the turn's bound.
  - h2load with 16 connections of 10 streams got 133 requests a second, and 625 of 2,000
    requests failed. 354be44 gave 5,631 a second, and the fix gives 5,212, with none failed.
  - No check before the judge loaded TLS with large responses on more than one connection. The
    counts above ran each load on one connection, and the engine's tests ran one connection.
- **The judge's second run lost two inputs over TLS.**
  [Run 46192118038](https://github.com/c4milo/colibri/actions/runs/46192118038) measured
  ddabd30 against 210c5e08 in two jobs, on a Neoverse-N2 of 4 cores, with 5 rounds.
  - h11-tls-many lost in both jobs. It counted 20,429 and 20,437 user instructions a request
    against 19,831 and 19,791: 3.0% and 3.3% more.
  - h2-tls-large-many counted 1,035,374 user instructions a request against 1,016,481 in both
    jobs: 1.9% more. By all instructions it lost in one job, 2.2% over a noise of 1.47%, and
    stayed within the noise of the other, 1.4% over 1.45%.
  - h11-one, the input that failed step 79, won in both jobs: 2.0% and 1.9% fewer user
    instructions a connection. h11-many, h2-many, h2-one, both GET route inputs and
    h2-large-many won in both jobs, h2-large-many with 81,658 user instructions a request
    against 118,863. Every other input stayed within the noise.
  - The first cause was `sent_stream` of a whole lend. It counted room and asked for a poll of
    every connection that reads with no bytes, which every TLS connection does. Over TLS the
    send takes records of the session's buffer, so no room came. The poll read the connection
    once more with no bytes, and a response that waited for room got a `writable` and found
    none.
  - The second cause was the lend at the end of a TLS entry's step. The lend frees the
    output's room. With 16 connections, the step of another connection then read what the
    room brought, in the same turn and before the socket sent. The entry was stepped once
    more for each send, and the server tried to write each 256 KiB response 17 times, where
    8 tries write it. Step 79 lent when it armed the socket, after every step.
  - The counts above ran each load on one connection, where no other step runs in the turn.
    So they showed neither cause. These are the same loads on 16 connections, in instructions
    a request, each with its share of 16 accepts and handshakes:

    | Load, on 16 connections | 210c5e08 | Step 79 with its fixes | ddabd30 | The fix |
    | --- | ---: | ---: | ---: | ---: |
    | h11 over TLS | 26,869 | 25,603 (-4.7%) | 27,062 (+0.7%) | 25,638 (-4.6%) |
    | h2 over TLS, 10 streams | 15,078 | 15,022 (-0.4%) | 15,146 (+0.5%) | 15,028 (-0.3%) |
    | h2 over TLS, 256 KiB responses | 931,264 | 922,024 (-1.0%) | 948,834 (+1.9%) | 921,081 (-1.1%) |
    | h2, 10 streams | 11,114 | 11,010 (-0.9%) | 10,952 (-1.5%) | 10,951 (-1.5%) |
    | h11 | 15,023 | 14,976 (-0.3%) | 13,786 (-8.2%) | 13,624 (-9.3%) |
    | h2, 256 KiB responses | 103,872 | 81,619 (-21.4%) | 74,081 (-28.7%) | 74,131 (-28.6%) |

    The 1.9% of the third row is the judge's 1.9%. A load on 16 connections does not count
    the same in each run, since its turns hold different events. Between three runs of one
    build, the h11 load moved by 1.7%, and each load over TLS by 0.2% or less.
  - The fix is the engine's rule for a whole send over TLS, and the loops' lend of a TLS
    entry when its socket is armed. Both are above.
- **The judge's third run passed.**
  [Run 46200161389](https://github.com/c4milo/colibri/actions/runs/46200161389) measured
  cccbee3, the tree with both fixes, against 210c5e08 in two jobs, with 5 rounds. No input
  lost in either job.
  - h11-tls-many won in both jobs: 4.1% and 3.9% fewer user instructions a request, 19,113
    and 18,971 against 19,931 and 19,735. The second run counted 3.0% and 3.3% more.
  - h2-tls-large-many counted 1,006,924 user instructions a request against 1,016,485 in job
    1, and 1,006,927 against 1,016,533 in job 2: 0.9% fewer, where the second run counted
    1.9% more. By all instructions it won in job 2, 1.1% under a noise of 0.94%, and stayed
    within the noise of job 1.
  - h11-one won in both jobs, 2.1% and 2.2% fewer user instructions a connection. h11-many
    won with 9.4% and 7.2% fewer user instructions a request. h2-many, h2-one and both GET
    route inputs won in both jobs by all instructions: 0.7% to 0.8%, 1.9% and 0.7% to 0.8%.
  - h2-large-many counted 81,678 user instructions a request against 118,864 in both jobs.
    By all instructions it won in job 1, 15.7% under, and stayed within job 2's noise of
    11.04% at 10.9% under.
  - h11-tls-one, h2-tls-one, h2-tls-many, h2-coded-many and both POST route inputs stayed
    within the noise in both jobs. The largest of their ratios was 1.0033, for h11-tls-one
    by all instructions in job 1, and its user instructions counted 0.2% fewer.
- **The counts**, in instructions a request, or a connection where each request has its own,
  with the change against 210c5e08:

  | Load | 210c5e08 | Step 79 with its fixes | This step |
  | --- | ---: | ---: | ---: |
  | h2, 10 streams | 11,075 | 10,946 (-1.2%) | 10,912 (-1.5%) |
  | h11 | 17,264 | 16,484 (-4.5%) | 15,583 (-9.7%) |
  | h2 over TLS, 10 streams | 12,993 | 12,928 (-0.5%) | 12,940 (-0.4%) |
  | h11 over TLS | 27,663 | 26,188 (-5.3%) | 26,229 (-5.2%) |
  | h2, a connection | 37,874 | 35,873 (-5.3%) | 35,638 (-5.9%) |
  | h11, a connection that the client closes | 25,841 | 24,786 (-4.1%) | 23,808 (-7.9%) |
  | h11, a connection that the server closes | 21,063 | 22,819 (+8.3%) | 20,576 (-2.3%) |
  | h2 over TLS, a connection | 1,480,732 | 1,474,803 (-0.4%) | 1,473,547 (-0.5%) |
  | h2, 256 KiB responses | 105,433 | 74,651 (-29.2%) | 67,641 (-35.8%) |
  | h2, routed GET | 13,492 | 13,304 (-1.4%) | 13,343 (-1.1%) |
  | h2, routed POST of 128 bytes | 18,133 | 17,986 (-0.8%) | 18,050 (-0.5%) |
  | h2, routed POST of 8,192 bytes | 22,144 | 21,708 (-2.0%) | 22,027 (-0.5%) |
  | h2, coded responses | 42,470 | 42,272 (-0.5%) | 42,235 (-0.6%) |

  These are x86-64 instructions in user mode, under callgrind on epoll, with step 79's
  instrument. Its loads gain the judge's three routed inputs and its coded one, each on one
  connection. The last column is the tree with the fix of the judge's second run, and the
  256 KiB load counts within about 1% from run to run. The judge counts arm64 instructions in user and kernel mode, on io_uring, so the
  judge's run decides.
- **What this step gives back.** The two routed POST loads keep less of step 79's gain. Each
  counts 0.5% under 210c5e08, where step 79 with its fixes counted 0.8% and 2.0% under it.
- **What the lend still costs.** A copy of 210c5e08 with step 79's two fixes that do not need
  the lend counts 15,068 for h11, and 20,031 for an h11 connection that the server closes.
  This step counts 3.4% and 2.7% more. That is `sent_stream`: the call itself, and the slot's
  deadline, which the exact heap computes again after each send. The early wake of the
  proposal would remove the second part, at the price of INV-31.
- **Variants that lost.**
  - A TLS entry that reads the engine's events before it lends, to lend in its pass as
    cleartext does. The read of the events costs a read of no bytes over TLS, and h11 over TLS
    counted 27,452, 4.8% over step 79 with its fixes.
  - A lend that asks for a poll only when it can bring an event, as `sent_stream` does. The
    test called `should_send` and `should_close` from a second place, LLVM stopped placing
    them inline in the poll, and h2 counted 0.2% more. The lend asks for its poll as it did.
  - A lend only for a response that the engine took whole. With 256 KiB responses each part
    then waited for the engine's `send`, 77,064 a response.
  - A lend after each event that the router took. A route reads a body before it answers, so
    a POST of 8,192 bytes asked for a lend at each part of its body: 22,410, over 210c5e08.
- **The checks.**
  - `engine_tcp_output_test.zig`: a connection that finished closes once its last byte is
    lent, and ends after the send's count, in cleartext and over TLS with its close_notify. A
    staged close's `half_close` comes with the lend. A send that took a whole lend reports
    nothing and asks for no poll. A lend in place moves no
    room, and one that sealed the output or wrote a coded ring out does. The poll that ends a
    closed connection leaves the instant of its last deadline check as it was, and no linger
    runs over lent bytes. A coded h2 response past the output owes a `send` once a send freed
    its room. Over TLS a pipelined request that a record held is read once no request is
    open. INV-31 holds straight after a lend.
  - `engine_tcp_output_tls_test.zig`: over TLS a send that took a whole lend drops its
    records, counts no room, asks for no poll, and leaves a `receive` with no bytes nothing
    new to read. The `send` of bytes past the session's buffer, and the `writable` of the
    room that the lend freed, come with the lend, and the send's end brings no event more. A
    coded response past the output leaves in several lends, and the engine reports the `send`
    of each before the send before it ends.
  - `connection_output_test.zig` and `connection_bodies_test.zig`: a send that took a whole
    lend counts its bytes, the meter runs while bytes are left and stops with the last, the
    idle deadline runs from the lend, and a body's rate starts again once its WINDOW_UPDATE
    is lent.
  - `server_session_meter_test.zig`, over a stand-in engine that notes the order of its calls:
    a step lends the response it wrote before it reads the events; each part of a response is
    lent in its step; a socket that holds lent bytes takes no lend; over TLS a step lends
    nothing, and the worker's one lend after it takes every response of the step; an entry is
    lent to once a turn though the engine reports a `send` after each lend; and the router may
    write at the end of a request and at a `writable`. Over the real
    engine, a step reads the `close` that its lend brought, and the slot waits for the send.
  - `server_worker_test.zig`: a socket learns of its close with the lend; a closed
    connection's socket sends the rest of a send that took ten bytes, and its slot frees only
    then; one whose send fails frees its slot; an open connection's socket hands back a part
    of a lend, which the engine lends no byte of again; and a socket that holds a lend takes
    no second one before its send ends.
  - `server_worker_sealed_test.zig`: an entry that lends as one over TLS does holds nothing
    after its step, and takes the worker's lend; a socket that holds lent bytes and a stopped
    socket take none; and over a socket on 127.0.0.1, the turn that answers such an entry
    arms its socket with the lend, and the client reads the response.
  - `src/colibri/server_pump_test.zig` and `fake_host_send_test.zig`: the same order of calls
    in `colibri.Server`'s loop; what the router wrote to an event of the engine's is lent in
    the same step, and the events are read again after it; an entry is lent to once a turn
    though the engine reports a `send` after each lend; over TLS a step lends nothing, and the
    driver's lend follows it; the turn that answers an entry over TLS arms its socket with the
    lend; a stopped socket takes no lend, and its entry stays owing; and a closed connection's
    socket arms no receive, sends the rest of its lend from the same bytes, closes only then,
    and frees when its send fails.
  - Mutations, each CAUGHT: 45 of the engine and the connection against `zig build
    test-server`, 35 of the test-only loop against `zig build test-testing`, and 30 of
    `colibri.Server`'s loop against `zig build test-colibri`. All 110 ran on the tree with
    the fix of the judge's second run. Fifteen were NOT CAUGHT until a test was written, or
    until the code they changed was written anew:
    an open connection with no request that is asked nothing; the room after a coded lend;
    sealed records kept after a whole send; the bytes of a whole send not counted, and its
    meter left as it was; the idle deadline, a body's rate and the linger under step 79's
    rule; no poll of h2 after a whole send; a lend that leaves the heap as it was; no read of
    the events after a lend in `colibri.Server`'s loop; and a routed `finished` that owes a
    lend there. Two mutants changed no result, each in a condition that the code then lost:
    the lend after a step's passes read whether its entry runs TLS, and a socket's lend read
    whether its send was in flight beside whether it holds bytes.
  - Of those, 14 are the mutations of the second fix: a whole send over TLS that takes the
    cleartext path, one in cleartext that returns as one over TLS does, and one over TLS that
    leaves the heap as it was; a TLS step that lends in its pass; the worker's lend that
    takes a cleartext entry's bytes, or nothing over TLS; a worker that arms a socket with no
    lend; a stopped socket, and one that holds lent bytes, that takes a lend; a lend that the
    worker asks for and does not give; and in `colibri.Server` the driver's lend that takes a
    cleartext entry's bytes, or nothing over TLS, a driver that arms a socket with no lend,
    and a stopped socket that takes a lend. The last one was NOT CAUGHT until the pump's test
    of a stopped socket was written. The lend after a step's passes left both loops with its
    four mutations: once a TLS entry lends when its socket is armed, no case reaches it.
- **Run on 2026-11-28, on x86-64 Linux in a container with no IPv6 and no Docker,** on the tree
  with the fix of the judge's second run: `zig build test`, 4,353 of 4,355 tests with 2
  skipped; `zig build lint`; `zig fmt --check`; `tools/doc_snippets.sh`; `tools/deadlines.sh`,
  each of its four peers cut at its deadline; and `tools/h11_server_interop.sh --tls go` and
  `tools/h2_server_interop.sh --tls go`, 65 requests in cleartext, over TLS and coded, with
  none failed. TLC found each trace a behavior of its model: 32 of `tools/deadline_trace.sh`,
  64 of `tools/tcp_trace.sh` and 64 of `tools/h2_trace.sh`. h2load with 16 connections got
  every response on io_uring, in nine loads: 2,000 responses of 256 KiB over h2 and over
  h11, each in cleartext and over TLS; 100,000 small responses over h2 and over h11, each in
  cleartext and over TLS; and 100,000 coded responses over h2. `zig build examples` ran each
  example but the one that needs IPv6. Before the fix of the first run, curl read 200 closes
  in a row, 256 KiB responses at a limited rate, and the 405 of a staged close before a body
  of 2 MiB.
- **Not run:** the checks of `tools/ci.sh` that need Docker, a peer from an image or an arm64
  host.
