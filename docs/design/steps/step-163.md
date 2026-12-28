# Design §8 step 163: Unix sockets, and connections that the program accepted, 2026-12-28

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 209](../../decisions/0209-a-server-and-a-client-use-unix-sockets.md). A program that serves
its own Unix sockets, or connects to one, no longer needs an adapter of its own.

![Before, a server bound one IP address. Now the program accepts on its Unix sockets and gives each connection to the server with a number, which a route reads.](step-163-unix-sockets.png)

## The change

| Name | What it does |
| --- | --- |
| `Server.add_connection(socket, user_data)` | Serves a socket that the program accepted, on `.attached`. |
| `Server.has_connection(added)` | Whether the server still holds that socket. |
| `colibri.AddedConnection`, `colibri.AddConnectionError` | What `add_connection` returns: `ConnectionsFull` or `ShutDown` on an error. |
| `Config.host = null` of an `.attached` server | Binds nothing. |
| `ClientConfig.unix_path`, `error.UnixPathInvalid` | The Unix socket that a `.private` or an `.attached` client connects to. |
| `server.Engine.Accepted.user_data`, `Engine.connection_user_data(connection)` | The number, for a program on the engine. |
| `RequestContext.connection_user_data()` | The number, for a route. |

A program that uses none of them behaves as before.

- `src/colibri/rotor_host_attached_added.zig` holds the two calls of the server.
- `src/colibri/server_loop.zig` starts the connection. It does not take the slot that the accept in flight names.
- `src/colibri/rotor_host_submit.zig` writes the connect to a path.
- `examples/colibri_unix_socket/` serves two Unix sockets with one server.

## Tests

`src/colibri/rotor_host_attached_unix_test.zig` runs a server and clients over Unix sockets on one reactor:

- Two listeners, whose routes read two numbers. A full server refuses a third socket. A connection that ended frees
  its slot, and the next connection there has its own number.
- TLS over a Unix socket.
- A server that also listens on 127.0.0.1, whose own connections have no number.
- A path with no server, and a path that the system cannot hold.

The tests of the engine hold the number to its connection, over TCP and QUIC. The hostile checks of the
engine compare it for each connection, running or ended. `zig build colibri-loop-check` compiles each call that
`.private` and `.hosted` refuse, and runs the halt of a server for HTTP/3 alone with no `host`.

## Mutations

Each row is one deliberate break. The unit tests of `server` or `colibri` ran after it.

| Mutation | Result |
| --- | --- |
| The engine drops the number that `accept` got | CAUGHT |
| A route's `connection_user_data` returns no number | CAUGHT |
| A connection that ended keeps its number | CAUGHT |
| `add_connection` takes the slot of the accept in flight | CAUGHT |
| `add_connection` changes the number | CAUGHT |
| A connection of the server's own listener gets a number | CAUGHT |
| `add_connection` runs cleartext on a server with an identity | CAUGHT |
| `add_connection` takes a socket after `shutdown` | CAUGHT |
| `add_connection` asks for no turn | CAUGHT |
| `has_connection` ignores which connection the value names | CAUGHT |
| `has_connection` ignores that the socket closed | CAUGHT |
| A server with `host = null` listens | CAUGHT |
| A client ignores `unix_path` | CAUGHT |
| A client with a `unix_path` offers HTTP/3 | CAUGHT |
| A path that the system cannot hold gives another error | CAUGHT by the compiler, whose error set has no other name for it |

## Checks met

On x86-64 Linux with 4 cores, 2026-12-28:

- `zig build test` passed. It runs the lint, the unit tests, `colibri-loop-check`, `colibri-hosted-check` and the
  simulator's checks.
- `zig build examples` ran every example. `colibri_unix_socket` printed "2 services answered over h2, each on a Unix
  socket of its own".
- `tools/doc_snippets.sh` found every Zig block of the documents in code that runs.

No Mac ran the tests before the pull request opened.
