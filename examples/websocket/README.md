# websocket

A WebSocket echo (RFC 6455) over h11's upgrade: a stream route answers 101 and holds a
`websocket.Connection` over the tunnel, and a `client.ConnectionPool` asks the upgrade. It shows
`websocket.handshake`, permessage-deflate through `websocket.deflate`, a Ping from the request's
timer with `set_timer` and `on_timer`, and the closing handshake.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-websocket
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step: `main.zig` holds the server's loop and the run, `echo.zig`
the route, and `client.zig` the client.
