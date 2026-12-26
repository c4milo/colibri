# Decision 194: a WebSocket connection reads an input it does not write, and a whole message in one call

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked on 2026-12-20 whether colibri can beat uWebSockets. Design §8 step 131 had
measured the two on the judge: uWebSockets echoed more messages of 64 bytes and of 16 KiB a
second, and ran 550 and 9,439 user instructions for one, where colibri ran 1,418 and 16,310.
Design §8 step 130 had named the changes that would lower the count, and each needs a public
name of `websocket` or of `server`. The owner allowed those changes on 2026-12-20.

**The owner has not ruled the choices below.** Design §8 step 132 made them, and the owner may
change or refuse each. The decision follows
[decision 191](0191-websocket-over-an-http11-upgrade.md) and
[decision 193](0193-websocket-has-a-benchmark-a-chart-and-a-gate.md). It adds public functions
to `websocket.Connection`, which [decision 115](0115-a-types-public-functions-are-the.md)
counts as calls of a program.

## The choices

1. **`Connection.receive_into(input, output)` reads an input that it does not write.** It gives
   the events that `receive` gives. It unmasks a message's bytes into `output`, as many as
   `output` holds, so the pass that unmasks a byte is the one that copies it. A `data` event is
   a slice of `output`.
   - A control frame's payload is unmasked into the connection, whatever space `output` has. It
     is valid until the next call.
   - A compressed message is decompressed into `output`. A masked run of it is unmasked into
     memory of the call first, `constants.policy.unmask_len` bytes for each call, which is 512.
   - `receive` stays, and unmasks in place. The two are one function that a compile-time flag
     tells apart, so each rule of a header is written once.
2. **`Connection.message_len()` states the length of the message being read,** where one frame
   with no compression holds it. A program calls it at the `message` event, and so knows where
   each byte of the message goes before the first one arrives. It is null for a compressed
   message, whose header states no such length, and for a message in fragments until its last
   frame, whose header states the rest. It is null once the connection failed or read the
   peer's Close frame.
3. **`Connection.peek_message(input)` and `take_message(input, message, output)` read one
   message whole, with no event.**
   - `peek_message` changes nothing. Between two messages, it names the message at the start
     of `input` when one text or binary frame holds it whole there, with FIN and no reserved
     bit: its kind, its length and the frame's length. It is null for each other input.
   - Null says no failure. The program then calls `receive_into` or `receive`, which read each
     other frame and name each failure.
   - `take_message` unmasks the message into `output`, which holds exactly its bytes. It holds a
     text message to UTF-8 (RFC 6455 §5.6), and fails the connection with `TextInvalid`
     otherwise, as `receive` does.
4. **`Connection.write_data_header(output, payload_len, data)` writes the header of one data
   frame alone.** The program puts the frame's `payload_len` bytes right after it, as
   [decision 138](0138-h2-writes-a-data-frames-header.md) lets a program do for h2. The call
   takes no encoder: a compressed payload is the encoder's, which `write_data` writes.
5. **The checks hold each call to `receive`.** Fuzz properties of the module give the same bytes
   to `receive`, to `receive_into` and to the calls of choice 3, in pieces, and require the same
   events and the same end. The simulator's hostile check calls each new function
   ([decision 187](0187-a-hostile-check-drives-each-connection.md)).
6. **The gate counts four more cases.** `zig build instructions` counted six
   (decision 193, choice 6). It now also counts an echo of 64 bytes and of 16 KiB through
   `receive_into`, and through the calls of choice 3.
7. **Six short functions are `inline`:** `frame.read_header`, `frame.write_header`,
   `Connection.write_data_header`, its function in `connection_send.zig`, and
   `check_header` and `start_message` of `connection_receive.zig`. With a second caller, the
   compiler no longer placed them in each one, and the gate counted `echo-64` at 1,020
   instructions where it had counted 977.

## What it beat

- **`receive` alone.** It writes its input. A route's piece of a tunnel is constant, so the
  route copies each byte before the connection unmasks it, and once more into the echo's frame.
- **A piece that a route may write.** `server` would give each route's body as `[]u8`, a change
  to a public type of `server` for every route. The unmasked bytes still need one copy, into the
  frame that carries them.
- **A whole message as an event of `receive_into`.** The call would need the output before the
  header states the length that picks it. The connection's phases would still run: an echo of
  64 bytes counts 682 instructions through `receive_into`, and 239 through the calls of choice 3.
- **`write_data` with no payload, for a header alone.** It writes the header of the bytes it is
  given, so it cannot state a length that follows.
- **A frame sent by reference from the input.** A client's payload is masked, so the server
  writes each byte once anyway. `server` also copies the bytes that it sends, which step 132
  leaves.
- **A public `frame.mask_copy`.** The connection alone calls it. A program that frames bytes
  itself has `frame.mask`.

## What it costs

- `websocket.Connection` has five public functions and one type more, and a program chooses
  between two ways to read.
- A connection holds 125 bytes more: a control frame's payload (RFC 6455 §5.5).
- `take_message` trusts its `message`: an assertion alone holds it to what `peek_message` gave
  for the same input.
- colibri cannot check that the bytes after a header of `write_data_header` are the payload
  that the header counts, as with decision 138.
- An `inline` function grows each caller, and the source now fixes what the compiler chose
  before.
