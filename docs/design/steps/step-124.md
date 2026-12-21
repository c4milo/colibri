# Design §8 step 124: a pool asks the websocket upgrade, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

Step 121 gave an h11 connection the upgrade in both roles, and step 123 built the server's half
of ruling 2 of [decision 191](../../decisions/0191-websocket-over-an-http11-upgrade.md). This
step builds the client's half: `client` gains the upgrade. The example and the interop check
are a later step.

## Goal

A program asks the WebSocket upgrade through `client.ConnectionPool`, with a request that sets
`websocket`. A 101 is the head of the response, and the connection is then a tunnel. The program
writes its bytes with `write_body` and reads the server's bytes as the pieces of the response.
It holds a `websocket.Connection` over them.

## The public names

No root gains a name, and `client` imports no `websocket`.

- `client.Request` gains the field `websocket`. A program sets it on a GET that streams both
  bodies and states no length. `request` refuses each other shape with `RequestUnsupported`:
  another method, a body that is not streamed, a stated length, a trailer and a TE line.
- `client.WriteBodyError` gains `TunnelNotOpen`. `write_body` returns it for such a request
  until its `headers` event came.
- The client writes the lines `Upgrade: websocket` and `Connection: Upgrade` itself. The
  program adds the lines of the handshake, such as Sec-WebSocket-Key, which
  `websocket.handshake` gives it.
- A 101 is the `headers` event of the exchange, and `Response.status` is then 101. Each `body`
  event after it holds bytes of the server. `write_body` sends the program's bytes, with no
  framing of HTTP.
- The piece that the program hands with `.last` ends the exchange with the result `response`,
  and closes the connection.

A program that speaks WebSocket needs each of them: `examples/` shows the calls in the step
that adds the WebSocket example.

## The rules

- **A pool takes the upgrade only while `Config.protocols` allows h11 alone.** The upgrade is
  h11's (RFC 6455 §4.1), and a pool chooses the version of each exchange. `request` returns
  `RequestUnsupported` in a pool that may speak h2 or h3.
- **Nothing follows the request until its final response** (RFC 6455 §4.1). A request that
  the pool gave the same connection after it waits, and h11 writes it after a status that is
  not 101.
- **The program writes after it read the head.** `write_body` returns `TunnelNotOpen` until
  the `headers` event came, so the program holds the response to the handshake first
  (`websocket.handshake`). After a status that is not 101, `write_body` returns `BodyStopped`,
  the response is a response as any other, and the connection stays in HTTP/1.1.
- **The connection carries the tunnel and no other exchange.** At the 101 it drains: each
  request that waited on it ends `refused` inside the pool, which gives it another connection.
  A pool of one TCP connection has no other, so such a request waits for the tunnel's end.
- **The tunnel ends with its connection** (RFC 9112 §9.6), in one of three ways.
  - The program's last piece went out. The exchange ends with the result `response`, the
    connection reads no more, and it closes once `send_stream` took what it has to send, after a
    close_notify over TLS. The pool does not read the bytes that the server wrote after that.
  - The transport closes. In cleartext the exchange ends with the result `response`. Over TLS
    it does so after the server's close_notify alone, and ends `closed` without one (RFC 9846
    §6.1).
  - The program cancels the exchange, which closes the connection.
- **A written upgrade does not go out again.** RFC 6455 §4.1 requires a key that is new for
  each connection, and the program wrote the key. So an upgrade whose connection closed with no
  answer ends `closed`, where the pool sends another GET again (RFC 9110 §9.2.2).
- **No deadline of the pool runs on an open tunnel.** A program that wants a limit sends Pings
  on its own clock (RFC 6455 §5.5.2).

## The change

- `src/client/event.zig`: `Request.websocket`.
- `src/client/connection/connection_request.zig`: `check_request` holds such a request to the
  shape above, in `check_websocket`. `WriteBodyError.TunnelNotOpen`.
- `src/client/connection/connection_h11_tunnel.zig`, a new file: the two lines of the request,
  what a final head does to the connection (`on_final_head`), the end of the tunnel at the
  program's last piece (`end_written`), and whether a close ends it whole (`ended_by_close`).
- `src/client/connection/connection_h11.zig`: `request_fields` writes the two lines and no line
  that frames content. `on_response` reports the 101 as the head of a streamed response. h11's
  `tunnel` event is a piece of that response. `transport_closed` ends an open tunnel.
- `src/client/connection/connection_h11_streamed.zig`: `end_content` ends the tunnel once the
  last piece went out.
- `src/client/protocols.zig`: `h11_alone`.
- `src/client/pool/pool_calls.zig`: `request` refuses the upgrade in a pool that may speak h2
  or h3, and `write_body` refuses a piece before the head.
- `src/client/pool/pool_body.zig`: a written upgrade is not sent again.

`client.Request` holds one more `bool`. No struct that colibri places changes its size, so the
table of `zig build bench-memory` stays.

## What the hostile checks reach

The pool hostile check of step 110 and the secure one of step 111 drew no upgrade. Their driver
now draws it (`src/sim/pool_hostile_*.zig`):

- the program makes the request that asks the upgrade beside its other requests, and six
  requests that ask it in a shape `request` refuses;
- the driver requires `RequestUnsupported` in each life whose protocols are not h11 alone,
  `TunnelNotOpen` for each piece before the `headers` event, and a refusal of each piece after
  a status that is not 101;
- an honest h11 server answers an upgrade with a 101 at one draw in two. Each byte it writes
  after that is the tunnel's: the content's pattern, which goes on where it stopped;
- a server that is not honest also writes a 101 that names no protocol;
- in an honest seed, each `body` event of a tunnel must hold the pattern from the byte after the
  last piece, and a tunnel ends whole only after the program's last piece, with each byte that
  the program handed sent. A connection that carried a tunnel may then close.

| Check | Seeds | Upgrades | Tunnels | Pieces written | `body` events | Ended whole | Census CRC-32 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `--pool-hostile-check` | 256 | 765 | 171 | 303 | 756 | 104 | `0x534d2aad` to `0x2d6b621c` |
| `--pool-secure-hostile-check` | 256 | 183 | 36 | 74 | 218 | 18 | `0xd7a9dcc7` to `0x2e57706c` |
| `--pool-hostile-check 4096` | 4,096 | 13,466 | 2,642 | 4,489 | 12,601 | 1,660 | `0x704759a8` |
| `--pool-secure-hostile-check 4096` | 4,096 | 3,271 | 427 | 742 | 2,303 | 207 | `0x22054f42` |

Each census is the same in Debug and in ReleaseSafe for the 256 seeds, the 4,096 seeds ran in
ReleaseSafe, and no run reported a violation. Each check's test requires each count of the table
above 0, and the count of pieces that waited for their tunnel. No other census moves.

## The cost of one request

A request that asks no upgrade now compares `Request.websocket` where h11 writes its lines,
where the pool takes it and takes a piece of it, and where its final head is recorded. Each is
one compare of a byte. No probe counts the client's instructions, and the judge has not
measured it.

## Checks met

Run on x86-64 Linux, Zig 0.16.0, on 2026-12-19.

- `zig build test` passes: the lint, each module's tests and each `-check` step.
- `zig build sim -- --pool-hostile-check` and `--pool-secure-hostile-check`, in Debug and with
  `-Drelease`, and each with 4,096 seeds with `-Drelease`: the census above.
- Not run: `tools/ci.sh`, the interop scripts, and `zig build sim -- --hostile-from`. No server
  of another implementation answered the upgrade yet: the interop check comes with the example.

Mutations, each measured against `zig build test-client`, and each CAUGHT:

| Mutation | The test that fails |
| --- | --- |
| The request names no upgrade, or another protocol, or another option, or is framed as a chunked body, each alone | `connection_tunnel_test.zig`, "a request that asks the upgrade names it, and frames no content" |
| `check_request` takes an upgrade of another method, with a body that is not streamed each way, with a stated length, with a trailer or with a TE line, each alone, or skips the rules | `connection_tunnel_test.zig`, "a request that asks the upgrade in another shape is refused before it takes a slot" |
| A pool of any protocols takes the upgrade, or `h11_alone` ignores h2 or h3, each alone | `pool_tunnel_test.zig`, "a pool takes the upgrade only while it speaks h11 alone" |
| `h11_alone` ignores h11 | `protocols.zig`, "only a pool that allows h11 and no other version carries the websocket upgrade" |
| A piece goes out before the head | `pool_tunnel_test.zig`, "write_body waits for the head of the response, and a 101 opens the tunnel" |
| An upgrade that the pool ended with no head names `BodyStopped` | `pool_tunnel_test.zig`, "a piece of an upgrade that no connection took names the tunnel that did not open" |
| A status that is not 101 leaves the body open | `connection_tunnel_test.zig`, "a status that is not 101 is a response as any other, and the connection goes on" |
| The 101 leaves the connection open to requests, or ends the requests that waited as `closed`, each alone | `connection_tunnel_test.zig`, "no request follows the upgrade, and the 101 refuses each one that waited" |
| The final head of an upgrade changes nothing | the same two tests |
| The 101 is no head event, or the tunnel's bytes are dropped, each alone | `connection_tunnel_test.zig`, "a 101 is the head of the streamed response, and the bytes after it are its pieces" |
| The last piece leaves the exchange open, or ends no tunnel, each alone | `connection_tunnel_test.zig`, "the program's last piece ends the tunnel, and the connection closes" |
| Each end of a request's content ends a tunnel | each test of a streamed request, at the assertion of `end_written` |
| The last piece leaves the connection opening records | `connection_tunnel_test.zig`, "over TLS no record is opened after the program's last piece" |
| A close ends no tunnel whole, or a cleartext close needs a close_notify, each alone | `connection_tunnel_test.zig`, "the close of the transport ends a tunnel whole in cleartext" |
| A TLS close with no close_notify ends a tunnel whole | `connection_tunnel_test.zig`, "over TLS a tunnel is whole at the close only after the server's close_notify" |
| A close ends each response whole | the tests of a response that a close cuts short |
| A written upgrade goes out again | `pool_tunnel_test.zig`, "an upgrade whose connection closed with no answer goes on no second connection" |

Six of them also ran against `zig build test-sim-run`, each CAUGHT there by the pool hostile
check or by its census: a piece that goes out before the head, an ended upgrade with no head
that names `BodyStopped`, a status that is not 101 that leaves the body open, the last piece
that leaves the exchange open, the last piece that leaves the connection opening records, and
the tunnel's bytes dropped.

Two more mutations changed no behaviour, so the code that they removed went: a line that kept
the pieces of an upgrade from the chunked coding, which the tunnel's writer does already, and a
line that cleared the rest of a run at the tunnel's end, which the connection does not read once
it stopped.
