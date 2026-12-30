# Examples

Each example is a Zig project of its own that a project depending on colibri could be. Its
`build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of its
folder builds anywhere ([decision 181](../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
It imports `colibri`, the one module a dependent reaches, and checks what arrived byte for byte.
It also imports stdx, at the commit colibri pins, and exports stdx's vector `memset` from each
program ([decision 198](../docs/decisions/0198-each-program-exports-stdxs-memset.md)). Most run a
colibri client against a colibri server.

Run one in its folder, as a user's project runs:

```sh
cd examples/server_exchange
zig build run
```

In colibri's tree, run them against the tree from the root. `--fork` builds each one with this
tree's colibri in place of the commit it pins:

```sh
zig build examples
zig build example-server_exchange
```

`tools/ci.sh` runs `zig build examples` on every push, so an example that stops working with a
change fails CI. It also runs `tools/examples_fetch_check.sh`, which builds each one as a user does,
from the commit it pins.

## The examples

| Example | What it shows |
| --- | --- |
| [`colibri_server`](colibri_server) | `colibri.Server` and `colibri.Client` on colibri's own Rotor loop (`.private`): a route table on 127.0.0.1, GETs over h11, h2 and h3, `fetch`, `cancel`, `shutdown` and `deinit`. |
| [`colibri_hosted`](colibri_hosted) | The `.hosted` kind: the program hosts a server and a client in memory, with `turn` and `complete`, rotates the ticket key with `set_ticket_key`, wakes a route that waits with `wake`, and gives a route the client's address. |
| [`colibri_attached_rotor`](colibri_attached_rotor) | `colibri.Server` and `colibri.Client` on the program's own Rotor reactor (`.attached`), beside a timer and a long job of the program. |
| [`colibri_unix_socket`](colibri_unix_socket) | HTTP/2 over Unix sockets: a server with `.host = null` takes the connections of two listeners with `add_connection`, a route reads `connection_user_data`, and clients connect with `unix_path`. |
| [`server_exchange`](server_exchange) | One `server.Engine` over TCP and QUIC, with a `server.Router`: routes, path and query structs, middleware, `output_stream` and `sent_stream`, deadlines, `set_timeouts`, `h3_alternative` and `shutdown`. |
| [`server_stream`](server_stream) | A stream route that answers a gRPC-shaped POST as its body arrives: `on_request`, `on_data`, `on_finished`, and `next`, `keep` and `ended` on the request body. |
| [`server_form`](server_form) | Forms, in two programs: `server_form.zig` reads a body of `name=value` pairs and an upload by hand, with `http.MultipartReader` and `keep`, and `server_form_fields.zig` reads them by field name with a route's `.form`, whose `on_file` gets the file as it arrives (decision 180). |
| [`server_signup`](server_signup) | A sign-up service on `.form`: it checks each field and answers 303, 409 or 422, and takes an avatar in pieces in `on_file`, with 404, 413 and 415 as the request runs. |
| [`form_reader`](form_reader) | `http.FormReader` with no router: a body of pairs and an upload, read into structs by field name. |
| [`client_exchange`](client_exchange) | One `client.ConnectionPool` that opens QUIC first and falls back to TCP: `open`, `send`, `close`, tickets, a refused connect and `transport_closed`. |
| [`client_pool`](client_pool) | A pool of four TCP connections over h11, and `set_destination` after a later DNS answer. |
| [`client_stream`](client_stream) | Streamed bodies: `write_body`, `release_body`, and the request's and the response's trailers. |
| [`websocket`](websocket) | A WebSocket echo over h11's upgrade: a stream route that answers 101 and a pool that asks it, `websocket.Connection`, `websocket.handshake`, permessage-deflate, and a Ping from the request's timer. |
| [`h11_exchange`](h11_exchange) | The `h11` module by itself: a pipelined GET and PUT, and `count_body`. |
| [`h2_exchange`](h2_exchange) | The `h2` module by itself: the prefaces, SETTINGS, and the `receive` and `write_pending` loop. |
| [`s3_object`](s3_object) | The `s3` module over h11: a signed write with a condition and a checksum, a read of a range, a listing and a delete, and `http.uri.https_origin` for the address of the store. |
| [`sigv4_request`](sigv4_request) | The `sigv4` module over h11: a request of the Cloud Control API of Amazon Web Services, signed under short-lived credentials. It then writes the password of a database of Amazon RDS. |
| [`client_certificate`](client_certificate) | Mutual TLS with `tls.record` by itself: `present`, `require_client`, `client_pin_index`, and a client that the server refuses. |
| [`server_trace`](server_trace) | OpenTelemetry traces: a route table's `.trace`, `join_trace` and `trace_context`, `client.RequestSpan` with its `traceparent` header, and a `colibri.TraceExporter` on the program's own loop, which sends the spans to a collector (decision 203). |
| [`dnssec_check`](dnssec_check) | The `dnssec` module by itself: an RRSIG check over a streamed `dnssec.Hash`, and a DS digest. |

Each file's `//!` header says what it does, step by step. A project's other files are parts of it,
not examples by themselves: the peer each one answers or sends to, such as `peer.zig`, the route
and the client of `websocket` in `echo.zig` and `client.zig`, and
`server_exchange`'s `server.ResumeProvider` in `resume.zig`, which keeps RFC 9959's saved sets for
each client host ([decision 149](../docs/decisions/0149-colibris-quic-connections-may-resume-congestion.md)).

[`harness`](harness) is a package, not an example. It holds `link.zig`, `link_datagram.zig` and
`link_streams.zig`, the stand-ins for a program's sockets: one stream of bytes, datagrams, and
several streams. A blocked datagram link drops every datagram, as a network that drops UDP does.
Each example that runs over a link depends on it by path.

## The link

colibri does no I/O, so a program brings its own sockets and its own event loop. Every example
except `colibri_server`, `colibri_attached_rotor` and `colibri_unix_socket` opens no socket. The first two bind
loopback, and the third one listens on Unix sockets ([decision 96](../docs/decisions/0096-examples-holds-programs-a-dependent-writes.md) as amended, and [decision 205](../docs/decisions/0205-a-server-and-a-client-join-the-programs-reactor.md) and [decision 209](../docs/decisions/0209-a-server-and-a-client-use-unix-sockets.md)). The others run over the
links:

- the client and the server each run on a Rotor loop of their own, in one process;
- what one side sends is copied into the other side's queue in memory, and the sending loop posts
  the other a message saying how many bytes arrived;
- the instant colibri takes is the one the side's loop read at its last tick, and a side with
  nothing to read waits in its loop until its next deadline.

A real program replaces the harness's links with its own sockets. The colibri calls stay the
same.

## The identity

Each example over TLS has an identity of its own in its `tls/` folder: a CA, a leaf for
`localhost` and 127.0.0.1, and the leaf's key, which `tools/h2_interop/tls_identity.go` minted for
it. It judges the chain at an instant inside the validity. A real program loads its own
certificate and key, and passes the Unix time its clock reads.

The test-only endpoints in [`src/testing/`](../src/testing) run every protocol over real sockets.

## How the examples are checked

Every Zig block in README.md, docs/usage.md and this page is an excerpt of these projects or of
`tools/consumer*/`, and `tools/doc_snippets.sh` fails when one no longer matches.

Seventy-three deliberate breaks each made `zig build examples` fail: 28 of the server example, 24
of the client example, 9 of the pool example, 4 of the stream example and 8 of the stream route
example. Three more breaks made no example fail:

- The client keeps the bytes of a socket after its `close`. No socket holds bytes then.
- The stream link keeps a stream's bytes after its close, for the same reason.
- The stream example hands a message before the pool took the one before. Over h2 the server
  sends a message back only after the connection wrote it, so the take always comes first.
