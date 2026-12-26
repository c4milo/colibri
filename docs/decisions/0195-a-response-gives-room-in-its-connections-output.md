# Decision 195: a response gives space in its connection's output, for body bytes that the engine does not copy

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Design §8 step 132 left three copies of an echoed byte in the test server: the kernel's into
the socket's input, the route's unmasking pass into the response's memory, and h11's from that
memory into the connection's output. The owner asked on 2026-12-20 for the step that removes
h11's copy, and allowed it to change public names of `h11` and of `server`.

**The owner has not ruled the choices below.** Design §8 step 135 made them, and the owner may
change or refuse each. The decision follows
[decision 127](0127-the-server-reads-a-requests-query.md), which gives a route its
`server.Response`, and [decision 182](0182-a-provider-opens-and-seals-records.md), which seals a
record where its plaintext lies. It adds two public functions to `server.Response`, which
[decision 115](0115-a-types-public-functions-are-the.md) counts as calls of a program. It
changes no name of `h11`.

## The choices

1. **`Response.place(len_min)` gives the space where the connection's next bytes go.** The space
   holds `len_min` bytes or more: it is the free part of the connection's output, whole. The
   program writes bytes of the body at its start.
2. **`Response.placed(len)` counts the first `len` bytes of that space as bytes of the body, and
   gives the space back.** The engine sends them from where they lie. A count of 0 gives the space
   back and calls no engine.
3. **Each space has one `placed`, before any other call of the response.** An assertion holds a
   program to it: in `place`, in `placed`, and where the response sends a run. A callback that
   returns an error with a space out leaves its bytes uncounted. The router then cancels the
   request, since its head went out.
4. **Null from `place` is no failure.** The bytes then go through `body`, as before. The
   response gives space once its head went out, while it is open, no middleware wraps its body,
   and no byte waits in the writer or for the engine.
5. **The connection gives space to an uncoded response over HTTP/1.1 whose content is not
   chunked:** a tunnel, a body with a Content-Length, and one that the close ends.
   - Over TLS the space is the plaintext of the next records, which a send seals in place
     (decision 182).
   - Chunked content gets none: a size line goes before each chunk (RFC 9112 §7.1). A coded
     response gets none: its encoder reads the content
     ([decision 101](0101-the-client-and-server-code-content.md)). A response to HEAD has no
     content (RFC 9110 §9.3.2).
   - A response over h2 or h3 gets none. A DATA frame's header goes before its content (RFC
     9113 §6.1, RFC 9114 §7.2.1), and QUIC keeps a stream's bytes until the peer acknowledges
     them (RFC 9000 §3.1).
6. **The bytes count as those of `body` do.** They count against a Content-Length (RFC 9112
   §6.2), and a count past it returns `error.ContentLengthMismatch` and adds no byte. They move
   the response's mark, so the router sees that the callback wrote (design §8 step 46).
7. **`Engine` gets no public call.** The engine's state answers the response, as it does for the
   bytes it holds and the wait for their release (design §8 step 46). A program that answers
   requests by their id keeps `write_body`.
8. **The echo route of the test server writes its echoes there.** It asks for the space once for
   the messages that a run of a tunnel's bytes holds whole, and counts them once (design §8
   step 135).

## What it beat

- **A space of exactly the bytes of one message.** The first form of `place` gave `len` bytes, so
  a route called `place` and `placed` for each message. Under callgrind an echo of 64 bytes then
  ran 1,060 instructions, where it ran 690: the calls cost more than the copy of 66 bytes. The
  whole space serves each message of a run with two calls.
- **h11 sending the program's bytes by reference.** h11 counts bytes that a client sends from
  its own buffer ([decision 95](0095-h11-counts-body-bytes-the-caller.md)). A server's socket
  sends one slice, the connection's output
  ([decision 176](0176-a-tcp-socket-sends-from-its.md)), so the host of each program would
  send two. Over TLS the bytes need a record around them, which is a copy.
- **A body writer whose buffer is the connection's output.** It would add no name. The writer
  is a ring over the response's memory, and each rule of its runs holds because the memory is
  the response's own (design §8 step 46).
- **A longer output.** `server.constants.limits.output_len` is 49,161 bytes, and each TCP
  connection of each program holds it. A longer one lets more echoes of one run go there. It is
  a limit of [decision 137](0137-each-library-module-groups-its-constants.md), which the owner rules.
- **Space over h2.** A program can write a DATA frame's header before bytes that it places
  ([decision 138](0138-h2-writes-a-data-frames-header.md)). The stream's window and the frame's
  length then bound each space, and no measurement asked for it.

## What it costs

- `server.Response` has two public functions more, and a rule of order between them that only
  an assertion holds.
- A program that places bytes has two paths to write, and `place` may refuse at each call.
- colibri cannot check that the program wrote the bytes it counts, as with decision 138.
- The space is what the output has free, 49,161 bytes at most in one callback. Bytes past it go
  through `body`, with h11's copy.
- The engine's state has two functions more that a response alone calls.
