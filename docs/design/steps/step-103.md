# Design §8 step 103: a pool keeps a receive that found nothing, 2026-12-06

[Design §8, the build plan](../../design.md#8-build-plan)

On an x86-64 runner of paila's comparison, wrk2 held a higher rate than paila. callgrind showed
that a hosted client reads its pool many times for each request. `colibri.Client.turn` calls
`receive` until it reports nothing, and the TCP step calls it again before each write. Each
`receive` with no input planned the pool, read each connection with no bytes, and parsed an empty
h11 head. Each such read cost about 1,000 instructions.

- **The record.** A `receive` with no input that reports nothing keeps `ConnectionPool.quiet`:
  its instant, and the instant until which the record holds. A later `receive` before that
  instant reports nothing and reads no connection.
- **What drops it.** Each call that changes the pool drops the record: `request`, `write_body`,
  `release_body`, `cancel`, `shutdown`, `set_destination`, `on_instant`, `start_quic`,
  `start_tcp`, `transport_closed`, and a `receive` with input. `send_stream` drops it when it
  writes. Past its handshake, a connection that may write no byte now writes none, and changes
  nothing the pool reports.
- **Why the next read finds nothing.** Each step of `plan` shows in the rest of its pass, or has
  an event that `next_unreported_event` reports at once. So a pass that reports nothing leaves a
  pool on which the same steps report nothing again.
- **The end of the record.** Each deadline of the pool fires in `on_instant`, which drops the
  record. An exchange that waits may open a connection once an Alt-Svc alternative goes stale
  (RFC 7838 §2.2), so with one the record ends at the next instant. The program's `now_ns`
  never goes back, and an assertion holds it.
- **QUIC.** A pool with a running QUIC connection keeps no record, and each `receive` reads its
  connections as before. This step measured TCP alone.
- **The lines of an h11 head.** `write_head` gave `request_fields` an array of 128 lines, 4,096
  bytes, as `undefined`. A ReleaseSafe build fills such an array with 0xAA on each request.
  `unfilled_lines` returns the array with runtime safety off, so no fill runs. `request_fields`
  writes each line it returns, and no code reads another line.
- **The Content-Length of an h11 head.** `too_large_at_head` read the Content-Length of each final
  head again, after h11 read it. The h11 client now gives `declares_too_large` the `fixed` length
  of h11's event. The client checks it only when h11 reads the body next. Then a `fixed` length
  is the Content-Length value, and a chunked or close-delimited body has none (RFC 9112 §6.3).
  h2 and h3 read the field as before.
- **No public name changes.** The root exports neither `Quiet` nor the pool's files.
- **Memory.** `client.ConnectionPool(.{})` grows from 575,456 to 575,480 bytes, and
  `client.ConnectionPool(.{ .quic = false })` from 9,592 to 9,616.

## Instructions

callgrind 3.22 counted two programs in a Linux arm64 container on an Apple M1 Pro. The base is
colibri `6189beed`, and each other build adds one change of this step.

A harness drives one hosted client as paila does, over no socket:
`colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 16, .connection_requests = 16 },
.hosted)`, in cleartext h11, built ReleaseSafe. It counts the instructions of one request over
20,000 requests: the request, its send, its response, and the turns between them.

| Build | Instructions a request |
| --- | ---: |
| Base | 25,643 |
| The lines of an h11 head unfilled | 25,101 |
| The quiet record | 17,497 |
| This step: the Content-Length read once | 17,035 |

paila 0.3.2, commit `4799974`, was built `-Drelease` for aarch64 Linux against each tree. It ran
at 1,000 req/s for 4 s over 32 connections, against three `stall_server`s, on epoll. Each build
set paila's `wake_margin_ns` to 0, so its worker blocks until each deadline and callgrind counts
no poll (paila decision 28). The table gives the worker thread's instructions for each request.

| Part | Base | The quiet record | This step |
| --- | ---: | ---: | ---: |
| The worker thread | 35,009 | 25,963 | 25,558 |
| colibri's `client` module | 14,662 | 8,986 | 8,986 |
| colibri's `h11` module | 2,976 | 2,063 | 2,063 |
| colibri's other modules | 3,293 | 3,293 | 3,175 |

The machine is a virtual machine, so these counts order the builds and no more. No judge run
measures this step: paila builds colibri v0.26.3, so it reaches the latency run through a colibri
release and a paila bump.

## Checks

- `pool_quiet_test.zig`: an alternative that goes stale while an exchange waits lets TCP open,
  with no call between. A `set_destination` that drops the HTTPS record that named h3 lets TCP
  open in the next `receive`. With a fallback delay of 0, TCP opens beside QUIC in the
  `receive` after `start_quic`. A pool with a running QUIC connection keeps no record.
- The tests of the pool that were there before catch each other call that drops the record.
- The tests of https://github.com/c4milo/colibri/issues/106 catch each change to the check of a
  Content-Length at the head.
- `zig build test` passed on macOS arm64.

## Mutations

25, each `CAUGHT` against `zig build test-client`:

- `init` does not clear the record;
- each of `set_destination`, `request`, `write_body`, `release_body`, `cancel`, `on_instant`,
  `start_quic`, `start_tcp`, `transport_closed` and `shutdown` does not drop it;
- a `receive` with input does not drop it;
- `send_stream` writes and does not drop it;
- `send_stream` writes during the handshake only when the connection may send;
- the record holds past its end;
- an exchange that waits does not end the record at the next instant;
- a pool with a running QUIC connection keeps a record;
- h11 gives no Content-Length for a `fixed` length;
- the h11 client does not check the Content-Length at the head;
- `declares_too_large` judges a head whose Content-Length does not count the content;
- `too_large_at_head` does the same;
- a Content-Length equal to the room left is too large;
- coded content is judged by its Content-Length;
- a response to HEAD is judged by its Content-Length;
- a 304 is judged by its Content-Length.
