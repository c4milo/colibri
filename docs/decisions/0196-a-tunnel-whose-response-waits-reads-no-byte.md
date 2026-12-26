# Decision 196: a tunnel whose response waits for space reads no byte

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The judge's latency run of design §8 step 135, run 50640087902, failed on 2026-12-20. At 80,000
messages a second of 16 KiB, the server closed the load's connections, and the load read
`connection reset by peer`. Step 135 made the test server read 64 KiB at once. The judge's
throughput runs and the A/B of the step passed: their client keeps four messages of 16 KiB on
their way on each connection, so no more than four echoes ever wait. The latency load keeps 64
on their way on each connection.

**The owner accepted the choices below as written on 2026-12-20.** Design §8 step 135 made
them. The decision follows
[decision 191](0191-websocket-over-an-http11-upgrade.md), which carries a tunnel as a request's
body, and [decision 119](0119-how-one-endpoint-serves-tcp-and.md), whose `writable` tells a
program that its connection takes what it waits to write. It changes no public name.

## The fault

- A read of 64 KiB brings four frames of 16,392 bytes. Their echoes take 65,552 bytes, and the
  connection's output holds 49,161 (`server.constants.limits.output_len`).
- The route writes the echoes that the output does not take into the response's memory, and the
  response waits for `writable`.
- The engine read the socket's next 64 KiB while the response waited. Each read added about
  16 KiB of echoes that no send had taken.
- The response's memory, 140,000 bytes in the test server, filled. The route's write failed with
  `error.WriteFailed`, the router cancelled the request, whose head had gone out, and h11
  closed the connection (RFC 9112 §9.6).

A read of 16,393 bytes, before step 135, brought less than one frame, and its echo fit the
output. The fault needs a read that brings more echoes than one send takes, and a client that
sends before it reads them. Under `strace`, on 4 x86-64 cores, each of the four connections that
failed first took 49,161 bytes in its last send, and the server's next call on it was its close.

## The choices

1. **A tunnel whose response waits for space reads no byte.** While a request on an h11
   connection that carries a tunnel waits for `writable`, the engine's `receive` consumes no byte
   of the connection's input, and reports no event of it. The program keeps the bytes and passes
   them again, as it does any bytes that the engine did not consume.
2. **The `writable` comes first.** The poll that follows the read reports it, once a send gave
   the output space. The read after the response stops waiting takes the bytes.
3. **A request that opened no tunnel reads as before.** h11 bounds its content by the head, and
   h2 and h3 by their windows (RFC 9113 §5.2, RFC 9000 §4.1). A tunnel's bytes have no bound of
   their own, and an echo answers each with as many.

The test server's socket arms no receive once its input is full, so the peer's next bytes wait
in the kernel. Over TLS, one tunnel event takes the whole plaintext of the records that a read
opened, so the test before the read holds TLS too.

## What it beat

- **Hold the reads of any request whose response waits.** Over h2, the space that a response
  waits for comes in the input: a WINDOW_UPDATE (RFC 9113 §6.9). The engine would never read it,
  and the test of `writable` over h2 failed with this hold.
- **The route reads no more while its response waits.** A stream route takes each piece where
  the engine gives it, and the router keeps the bytes that a route leaves unread in its
  `request_body_bytes`. The test server's pool sets them to 0, and a pool that sets more would
  hold one read's bytes for each tunnel.
- **A larger response memory, or a read of 16 KiB again.** Each keeps the fault for another
  client. The bytes that wait grow while reads bring more echoes than a send takes.
- **The test server stops passing a socket's bytes while a response waits.** It fixes the test
  server alone. `colibri.Server` and any other program run the same engine.

## What it costs

- Each read of a TCP connection tests the count of the requests that wait, one compare, before
  it tests for a tunnel.
- A tunnel whose response waits holds its socket's input until the response stops waiting.
- A peer that sends and never reads stalls its own tunnel. The send deadline of
  [decision 110](0110-the-servers-defences-against-denial-of.md) still closes it, as decision 191
  says.

## Amended on 2026-12-20: a simulator check and a model hold the rule

The owner asked for checks that find this kind of fault before the judge does (design §8 step
136).

- The tunnel flood check, `src/sim/tunnel_flood_check.zig`, floods the tunnels of one engine
  while sends take random lengths. Its program holds the echoes that the engine did not take in a
  memory of one read for each tunnel, and a run that fills it fails. Without the hold, its first
  seed fails.
- The model `spec/tla/tunnel_backpressure` counts a tunnel's bytes. With the hold, the program
  holds at most the echo of one read, and every byte comes back. Without it, TLC finds the memory
  full for a read of more echoes than the output takes, and for a read of fewer.
