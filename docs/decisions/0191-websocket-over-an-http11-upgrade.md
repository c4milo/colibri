# Decision 191: colibri speaks WebSocket over an HTTP/1.1 upgrade

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-19, in three rulings. It amends decisions 92 and 109, and it leaves
decision 19 as it is.

A dependent asked for it. Connect carries a client-streaming call and a bidirectional call from a
browser over one WebSocket connection (RFC 6455), because a browser's `fetch` writes no request
stream. Its specification takes the HTTP/1.1 upgrade alone and forbids extended CONNECT. Decision
109 refused every Upgrade, so a program on colibri could not serve such a call or make one.

## The rulings

1. **h11 takes part in one upgrade, `websocket`, in both roles.** Every other Upgrade stays
   refused, as decision 109 rules.
   - A server's request asks the upgrade when each of these holds. Its method is GET and its
     version is HTTP/1.1 (RFC 6455 §4.1, RFC 9110 §7.8). It declares no content (RFC 9931 §7.1).
     Its Upgrade lists `websocket`, and its Connection carries the `upgrade` option (RFC 6455
     §4.2.1). `h11.Connection.Request.websocket` says so.
   - The server's program may answer such a request with a 101 (Switching Protocols). The 101
     names `websocket` alone in Upgrade, with the `upgrade` option in Connection (RFC 9110
     §15.2.2). The connection is then the tunnel that a 2xx to CONNECT opens: `receive` returns
     `tunnel` events, and the program writes its bytes itself. `write_response` refuses each other
     101 with `UpgradeUnsupported`, and the refusal changes nothing.
   - A server that answers with another status keeps the connection in HTTP/1.1, and reads the
     next request (RFC 9931 §5). A client that sent a frame before the answer gets a 400: a
     frame's first byte is no method token (decision 109 as amended).
   - A client's `write_request` takes a request that carries Upgrade when the request is a GET
     with no content, and its lines name `websocket` alone with the `upgrade` option. The client
     writes no request after it until its final response (RFC 6455 §4.1, RFC 9931 §6.2): the
     request counts as one that is not idempotent, and decision 88 pipelines nothing after one.
   - A 101 that names `websocket` alone, in answer to that request, opens the tunnel at the
     client. Each other 101 fails the connection with `UpgradeUnsupported` (RFC 9110 §7.8). Any
     other status is a response as any other, and the connection stays in HTTP/1.1.
   - h11 reads Upgrade and Connection, and no other field of the handshake. The key, the version,
     the subprotocols, the extensions and the accept value are the `websocket` module's.
2. **RFC 6455 is a module of its own, `websocket`.** It does no I/O and reads and writes the
   caller's buffers, as each protocol module does. Its hostile check comes before its connection
   (non-negotiable 7, decision 187). `server` and `client` gain the upgrade. The module and its
   edges join the graph of design §3, and RFC 6455 joins `docs/rfcs/`.
3. **The first version holds the server, the client and permessage-deflate** (RFC 7692), with
   `client_no_context_takeover` and `server_no_context_takeover`, over stdx's DEFLATE.

## What stays refused

- **Extended CONNECT** (decision 19). colibri builds no WebSocket over h2 (RFC 8441) and none
  over h3. A WebSocket connection is an HTTP/1.1 connection of its own, which carries one upgrade
  and then frames. Over TLS it negotiates `http/1.1`.
- **Each other protocol in Upgrade.** A client's request that names one is not written. A
  server reads such a request as its method asks, as RFC 9110 §7.8 lets a server ignore Upgrade.
- **An upgrade on a request with Expect.** RFC 9110 §7.8 requires a 100 (Continue) before the
  101 of such a request. h11 keeps no record of the interim responses that it wrote, so it
  ignores the Upgrade of a request that carries Expect. This rule was adopted in the build step.

## What the build steps adopted

The owner ruled the three points above and no value below. Design §8 step 122 chose each one,
and the owner may change it.

- **Four limits**, in `src/websocket/constants_limits.zig`.
  - `message_len_default` is 4 MiB: the most bytes of one message that a connection reads by
    default, after decompression (RFC 6455 §10.4). A program sets its own.
  - `decoders_default` is 16: the decoders of a pool by default.
  - `extensions_max` is 16, and `extension_parameters_max` is 8: the members of
    Sec-WebSocket-Extensions and the parameters of one member that colibri reads.
- **A pool of decoders.** A DEFLATE decoder holds a window of 32,768 bytes. A connection takes
  one from a pool that the caller places while it reads a compressed message, as h11 does for its
  codings (decision 91). With none free, the connection fails with the status 1011.
- **The encoder is the caller's.** A write call names the encoder that compresses its message.
  The encoder runs stdx's level 1, since each message starts with an empty window.
- **One window size.** stdx's encoder holds a window of 32,768 bytes and no smaller one. So a
  server declines an offer that names `server_max_window_bits` under 15 (RFC 7692 §7.1.2.1), and
  takes the next offer of the request. A client offers no `client_max_window_bits`. A client
  holds its decoder to the window that a server's response names.
- **A length in more bytes than it needs fails the connection.** RFC 6455 §5.2 requires the
  minimal number of bytes.
- **SHA-1 and base64 come from Zig's standard library.** Sec-WebSocket-Accept is the SHA-1 of
  two public values (RFC 6455 §4.2.2), so no secret passes through it, and `websocket` imports no
  TLS module for it.
- **A text message that a program writes is the program's UTF-8.** `receive` holds each text
  message of the peer to UTF-8 (RFC 6455 §5.6). `write_data` does not read the bytes it sends.
- **`quic` may not import `websocket`.** `zig build graph-check` compiles a fixture for it, as
  for each HTTP module (decision 5).

Design §8 step 123 chose each value below for `server`, and the owner may change it.

- **`server` gains a tunnel, and no call and no import.** `server.Request.websocket` says that a
  request asks the upgrade. A response with the status 101 opens the tunnel. The peer's bytes
  are `body` events of the request, and the program's bytes are the response's body. The program
  holds the `websocket.Connection` over those bytes, so `server` does not import `websocket`.
- **The server writes Upgrade and Connection in a 101.** The program names neither, as it names
  no other connection-specific field. It adds Sec-WebSocket-Accept and the other lines of the
  handshake, which `websocket.handshake` gives it.
- **The end of the response closes the connection.** h11 ends a tunnel with its connection
  alone (RFC 9112 §9.6). The request ends first as a response that is whole. The tunnel of a 2xx
  to CONNECT ends the same way: before, it stayed open until the peer closed it.
- **No deadline runs on a tunnel that waits.** A WebSocket connection may carry no byte for
  hours, and a program that wants a limit sends Pings on its own clock (RFC 6455 §5.5.2). The
  send deadline of decision 110 still holds bytes that the peer does not read, and the drain
  deadline of a shutdown cuts a tunnel that the program does not end. A route has no clock, so
  design §8 step 125 gave each request a timer
  ([decision 192](0192-a-request-has-one-timer.md)).
- **h2 refuses a 101** with `StatusInvalid` (RFC 9113 §8.6), as h3 did. Before, an h2
  connection wrote one as an interim response.
- **A stream route holds the tunnel.** Its `on_request` sets the status 101, and the router
  sends the head at once. `on_data` runs with each piece of the peer's bytes, and the route ends
  its response to close the connection. A function route ends its response when it returns, so
  it cannot hold a tunnel.

Design §8 step 124 chose each value below for `client`, and the owner may change it.

- **`client` gains a tunnel, one field and one error, and no call and no import.**
  `client.Request.websocket` asks the upgrade. A 101 is the head of the exchange's streamed
  response. The server's bytes are the pieces of that response, and the program's bytes go out
  through `write_body`. The program holds the `websocket.Connection` over those bytes.
- **The request has one shape.** It is a GET that streams both bodies and states no length,
  with no trailer and no TE line. `request` returns `RequestUnsupported` for each other one.
- **A pool takes the upgrade only while `Config.protocols` allows h11 alone.** A pool chooses
  the version of each exchange, and the upgrade is h11's. A rule on the configuration is one
  that a program can read. A rule on what the pool learned of its server would change the
  answer of `request` from one call to the next.
- **The client writes Upgrade and Connection.** The program adds Sec-WebSocket-Key and the
  other lines of the handshake, which `websocket.handshake` gives it.
- **`write_body` waits for the head.** It returns the new error `TunnelNotOpen` until the
  `headers` event came. The program then holds the response to the handshake before it writes a
  frame, and colibri sends no byte of a tunnel that did not open.
- **A status that is not 101 is a response as any other.** `write_body` returns `BodyStopped`
  for it, and the connection stays in HTTP/1.1.
- **The connection carries the tunnel alone.** Each request that waited for it goes on another
  connection. A pool of one TCP connection has no other, so such a request waits for the
  tunnel's end. No request waits on the connection itself (amended on 2026-12-21, below).
- **The program's last piece closes the connection.** The exchange ends with the result
  `response`, and the pool does not read what the server wrote after that. A program that wants
  the server's last bytes reads them before it hands its last piece, as RFC 6455 §7.1.1 has a
  client wait for the server's Close.
- **A close of the transport ends the tunnel.** The exchange ends with the result `response` in
  cleartext. Over TLS it does so after the server's close_notify alone (RFC 9846 §6.1).
- **A written upgrade does not go out again.** RFC 6455 §4.1 requires a new key for each
  connection, and the program wrote the key.

## What it beat

- **For ruling 1.**
  - Decision 109 kept whole, and a second HTTP stack for WebSocket in each dependent. A server
    would then listen on two ports, or pass sockets between two libraries.
  - The server role alone. A client would need another library, and the simulator could not run
    colibri's server against colibri's client.
  - Any protocol that the program names in Upgrade. h11 cannot hold `h2c` or `TLS/1.2` to their
    rules, and RFC 9931 §4.1's hazard stays for each one.
  - The optimistic form, where a client sends frames before the 101. RFC 6455 §4.1 forbids it.
- **For ruling 2.**
  - Frames inside `h11`. A frame is no HTTP/1.1 message, and `h11` would import an encoder for
    one extension of another protocol.
  - Frames in each dependent. Each one would write RFC 6455 again, with no hostile check.
- **For ruling 3.** A first version with no extension. Browsers offer permessage-deflate, and
  Connect's specification allows compression through that extension alone.

## What it costs

- One comparison for each field line of a request that a server reads. The pass that read the
  close option now finds an Upgrade line too, and the rules of the upgrade run only for a request
  that has one. Design §8 step 121 holds the measured instructions.
- A program that writes a 101 by hand holds a tunnel, and RFC 6455's rules are then its own. The
  `server` module refuses the status until its upgrade call exists.
- One more module, with its edges, in the graph of design §3.

## Amended on 2026-12-20: a compressed message's payload is held to the limit

The owner ruled it on 2026-12-20. Before, `message_len_max` bounded only the bytes that a
compressed message decompresses to. A peer could send a compressed message whose payload was far
past the limit, and the connection read each byte of it while the payload decompressed to few
bytes. A dependent's specification, Connect's "Compression and Size Limits", asks a receiver that
enforces a limit to bound the size before decompression and after it.

- **The payload of a compressed message holds `message_len_max` bytes at most.** It is the limit
  that the bytes after decompression keep. The connection adds each data frame's payload length
  to the message's count at the frame's header. A frame that takes the count past the limit fails
  the connection before a byte of its payload is read, with `MessageTooBig` and the status code
  1009, as a message past the limit after decompression does. RFC 6455 §10.4 asks for a limit on
  frame sizes and on the total size of a message after reassembly.
- **Both bounds hold.** The bytes after decompression keep their bound as before.
- **A control frame between two fragments does not count.** It is no part of the message (RFC
  6455 §5.4).
- **No public name changes.** The count is the field `reading_compressed_len`, which a program
  does not read. `message_len_default` keeps its value, and the doc comment of
  `Options.message_len_max` names both bounds.

Design §8 step 137 builds it.

### What the amendment beat

- **A limit of its own for the payload.** A program would set two values for one connection.
  The owner chose the one limit.
- **A count of the payload bytes as the connection reads them.** That count would refuse a frame
  after its first bytes. The header states the frame's length, so the count at the header refuses
  it before a byte is read, as the check of a message that is not compressed does.

### What the amendment costs

- A compressed message that DEFLATE makes longer than its bytes fails where the same message
  sent uncompressed is read. A block with no compression adds about five bytes for each 65,535
  bytes (RFC 1951 §3.2.4). Such a sender gains nothing from the compression, and RFC 7692 §6 lets
  it send the message uncompressed.
- One comparison and one addition at the header of each frame of a compressed message, and a
  field of 8 bytes in `Connection`.

## Amended again on 2026-12-20: the payload's bound adds zlib's margin

The owner ruled it on 2026-12-20, after CI failed on the amendment above. Python's websockets
library compresses each message. It sent 64 KiB of random bytes, a message at the limit, and
DEFLATE made the payload 161 bytes longer than the limit, so the connection failed it with 1009.
A browser compresses each message the same way. Under zlib's settings that RFC 7692 allows, a
memory level of 1 to 9 and a window of 9 to 15 bits, 64 KiB of random bytes grew by up to 3,739
bytes, 5.71%.

- **The payload of a compressed message holds `compressed_len_max(message_len_max)` bytes at
  most.** That is zlib's bound on the bytes that DEFLATE writes under any settings, its
  `deflateBound` for a raw stream: the limit, plus `(limit + 7) >> 3`, plus `(limit + 63) >> 6`,
  plus 5 bytes. It is about 14% past the limit: 74,757 bytes for a limit of 65,536. A sum past
  the range of `u64` holds every length. `constants.policy.compressed_margin_terms` and
  `compressed_margin_len` name the terms.
- **The bytes after decompression keep `message_len_max` as their bound.**
- **No public name changes.** The connection computes the bound at each frame's header.

### What this amendment beat

- **zlib's `compressBound`**, the limit plus 33 bytes at 64 KiB, which the owner ruled first. It
  holds for zlib's default settings alone, and Python's websockets passed it by 161 bytes.
- **A margin of 1/8 of the limit**, which is tied to no encoder's bound.
- **No bound on the payload**, as before step 137. A peer could then send a message of empty
  blocks with no end, which the call's deadline and idle timeout alone would stop.

### What this amendment costs

- A peer may send a compressed message about 14% past the limit, which the connection reads
  and decompresses. An encoder that writes more than zlib's bound under any settings, such as
  one that writes a block of no bytes between each byte, still fails near the limit.
- Two additions and two shifts more at the header of each frame of a compressed message.


## Amended on 2026-12-21: no request waits behind the upgrade

The owner ruled it on 2026-12-21, as "Queue nothing behind", after the nightly run of the pool
hostile check failed at seed 0x6b292f6a. A pool of one TCP connection pipelines over h11
(decision 88). It gave the connection each request that came after the upgrade, and that
request waited there. The 101 refused it, and the pool moved it to the next connection, where it
could wait behind another upgrade. The second 101 refused it again. Decision 124 moves an
exchange once, so the program got `refused`, though each server answered as it should.

- **A connection that holds a request asking the upgrade takes no other exchange.** The pool
  holds each later request back until the upgrade's exchange ends, as it holds them back from a
  connection whose slots are full. RFC 6455 §4.1 lets the client write nothing after the request
  until its response, so the request gains nothing on the connection.
- **After a 101 the request goes on the next connection.** That is the rule above, "The
  connection carries the tunnel alone", with no refusal and no move counted.
- **After any other status the request goes on the same connection,** once the upgrade's
  exchange ended.
- **No public name changes.** `pool_connection.takes` reads the connection's slots.

Design §8 step 141 builds it.

### What the amendment beat

- **A refusal at a tunnel that is no move.** The pool would still queue behind the upgrade, and
  decision 124's one budget of moves would have an exception.
- **A rule in the check alone.** A program would still get `refused` from two honest servers.

### What the amendment costs

- After a status that is not 101, the next request goes out once the program has read that
  response's body, and not at its head.
- A pass over the connection's slots each time the pool asks whether a TCP connection takes an
  exchange.
