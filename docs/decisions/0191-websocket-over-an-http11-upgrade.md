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
