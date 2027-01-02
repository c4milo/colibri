# Using colibri

This guide shows the calls a program makes to serve and fetch over h11, h2 and h3. It starts with
`colibri.Server` and `colibri.Client`, which do the I/O for you, and then covers the `server` and
`client` modules and each protocol module. [`examples/`](../examples) holds a whole program for
each part, and each module's entry file documents its calls in full.

## Quick start: serve a route and fetch it

```zig
const routes = .{
    .error_handler = on_error,
    .Values = Values,
    .middleware = .{Numbered},
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .get, "/greetings/:name", greet_named, .{ .path = Name } },
    },
};
```

This section is from [`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig). The route
table names each method, path and function, and the compiler checks it ([Router](#router)). Each
route's function takes the program's state first:

```zig
fn greet(state: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    // `Numbered` ran before the route, so the request's values hold its number.
    if (ctx.values(Values).number != state.taken) return error.RequestNotNumbered;
    state.answered += 1;
    try response.header("content-type", "text/plain");
    try response.body().writeAll(greeting);
    try response.end();
}
```

The program places the router, the server and the server's TLS buffer once, outside any stack
frame:

```zig
const Router = server.Router(App, routes, .{ .requests = connections, .response_buffer_bytes = 256, .request_body_bytes = 0, .request_header_bytes = 0 });
var router: Router align(@alignOf(Router)) = undefined;

/// A server that holds four TCP connections and four QUIC connections, on colibri's own loop. The
/// program places the server once, outside any stack frame, and does not move it.
const connections = 4;
const Server = colibri.Server(.{ .tcp_connections = connections, .quic_connections = connections, .reactor = .private });
var http_server: Server align(@alignOf(Server)) = undefined;
/// Space for the TLS session of each TCP connection over TLS the server holds at once (decision
/// 167). A server that serves no TLS over TCP passes no buffer.
var tls_buffer: [server.Config.tls_buffer_len(connections)]u8 = undefined;
```

`main` makes the TLS context, binds the server and runs it on a thread of its own:

```zig
var secure: SecureRandom = .{ .io = init.io };
const cpu_features: platform.CpuFeatures = .detect();
_ = platform.set_data_independent_timing(cpu_features, true);
const crypto = stdx.crypto.init(cpu_features, secure.random());
try http_server.init(&.{
    .host = "127.0.0.1",
    .port = 0,
    .identity = .{ .chain = identity.chain_pem, .key = identity.key_pem },
    .crypto = crypto,
    .unix_seconds = now_seconds,
    .engine = .{ .tls_buffer = &tls_buffer, .cpu_features = cpu_features },
}, &router, &app);
defer http_server.deinit();
const thread = try std.Thread.spawn(.{}, serve, .{cpu_features});
defer thread.join();
defer http_server.shutdown();
```

```zig
fn serve(cpu_features: platform.CpuFeatures) void {
    _ = platform.set_data_independent_timing(cpu_features, true);
    http_server.run() catch |failure| std.debug.panic("run failed: {t}", .{failure});
}
```

A client fetches one response in one call:

```zig
try http_client.init(&.{
    .destination = .{ .addresses = &server_addresses, .port = http_server.port() },
    .pool = .{
        .cpu_features = crypto.features,
        .authority = origin,
        .protocols = .{ .h3 = false },
        .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = origin } }, .crypto = crypto },
    },
    .unix_seconds = now_seconds,
}, null);
```

```zig
const got = try http_client.fetch(&.{ .path = "/greeting", .response_body = &body });
if (got.result != .response or got.status != ok) return error.ResponseWrong;
if (!std.mem.eql(u8, greeting, body[0..got.body_len])) return error.ResponseWrong;
```

Run it with `zig build example-colibri_server`. [colibri.Server](#colibriserver) and
[colibri.Client](#colibriclient) give the rules of each call.

## Adding colibri

```sh
zig fetch --save git+https://github.com/c4milo/colibri#v0.30.0
zig fetch --save=stdx git+https://github.com/c4milo/stdx#v0.13.0
```

Depend on a release tag, or on a commit for a change made since. Depend on stdx at the commit
that colibri's `build.zig.zon` pins at that tag or commit: commit `adf62086`, for
v0.30.0.

From [`tools/consumer/build.zig`](../tools/consumer/build.zig), a program that uses `.private`:

```zig
const colibri = b.dependency("colibri", .{ .target = target, .release = true, .rotor = true });
exe.root_module.addImport("colibri", colibri.module("colibri"));
```

```zig
const stdx = b.dependency("stdx", .{ .target = target, .release = true, .crypto = true });
exe.root_module.addImport("stdx", stdx.module("stdx"));
```

From [`tools/consumer_hosted/build.zig`](../tools/consumer_hosted/build.zig), a program that uses
the protocol modules or the `.hosted` kind alone, and fetches no Rotor:

```zig
const colibri = b.dependency("colibri", .{ .target = target, .release = true });
```

- `colibri` is the one module the package exports ([decision
  170](decisions/0170-the-package-exports-one-module-colibri.md)).
- `.rotor = true` fetches [Rotor](https://github.com/c4milo/rotor), the loop of `.private` and
  `.attached`. Without it, an object of either kind does not compile, and the compiler names the line to add
  ([decision 159](decisions/0159-colibriclient-and-colibriserver-take-a-host.md)).
- `.release = true` builds ReleaseSafe. colibri offers Debug and ReleaseSafe only, because its
  assertions stay on in production.
- Give stdx the options colibri gives it, `.crypto = true` among them. A second stdx module fails
  the build.

The root of `colibri` names each library module. From
[`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig):

```zig
const colibri = @import("colibri");
// `colibri` names each library module, so the program imports no other module of colibri
// (decision 170).
const server = colibri.server;
const client = colibri.client;
const tls = colibri.tls;
const stdx = @import("stdx");
const platform = stdx.platform;
```

| Module | What it holds |
| --- | --- |
| `colibri` | `colibri.Server` and `colibri.Client`, which bind sockets and run a loop. The one module that does I/O. |
| `server` | Responses to h11, h2 and h3 behind one set of calls: `server.Engine`, `server.Router` |
| `client` | Requests over h11, h2 and h3 behind one set of calls: `client.ConnectionPool` |
| `h11`, `h2`, `h3` | HTTP/1.1 (RFC 9112), HTTP/2 (RFC 9113) and HTTP/3 (RFC 9114) |
| `websocket` | WebSocket after h11's upgrade (RFC 6455): frames, the fields of the handshake, and `permessage-deflate` (RFC 7692) ([decision 191](decisions/0191-websocket-over-an-http11-upgrade.md)) |
| `sigv4` | The signature of a request to a service of Amazon Web Services ([decision 210](decisions/0210-colibri-signs-requests-to-aws-services.md)) |
| `s3` | The signed requests of S3, the object storage protocol, and what their responses say ([decision 201](decisions/0201-colibri-signs-s3-requests.md)) |
| `quic` | QUIC versions 1 and 2 (RFC 9000, 9001, 9002, 9369). It imports no HTTP module. |
| `hpack`, `qpack` | Field compression for h2 (RFC 7541) and h3 (RFC 9204) |
| `http` | What h11, h2 and h3 share: fields, methods, status codes, URIs (RFC 9110) |
| `tls` | TLS 1.3 values and sessions over `stdx.crypto` |
| `tls_provider`, `crypto` | The vtables a TLS stack fills, and the one that protects QUIC packets |
| `qlog` | A qlog log in your buffer, which `quic` and `h3` fill ([decision 102](decisions/0102-colibri-writes-qlog-when-its-caller.md)) |
| `dnssec` | Checks of a DNSSEC signature and a DS digest ([decision 142](decisions/0142-dnssecs-signature-checks-are-a-module.md)) |
| `core`, `wire` | The bounds-checked reader and writer, and the integer, string and Huffman codecs |

The package exports nothing of stdx ([decision
170](decisions/0170-the-package-exports-one-module-colibri.md)). A program that codes content itself
takes `stdx.compress.gzip`, `zlib`, `zstd` or `brotli` from the same stdx.

On Linux, Zig 0.16's `memset` stores one byte at a time, and it serves every `memset` of your
program, colibri's among them. Export stdx's vector `memset` from the root file of each program,
as each example does ([decision 198](decisions/0198-each-program-exports-stdxs-memset.md)). From
[`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig):

```zig
comptime {
    // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
    // vector memset in its place (stdx's decision 41 as amended).
    if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
}
```

`memset_applies` holds on Linux under Zig 0.16 alone, so the block exports nothing elsewhere. A
library that exports `memset` collides with its program's, so colibri exports none.

## The TLS stack and the CPU

```zig
const SecureRandom = struct {
    io: std.Io,

    fn fill(pointer: *anyopaque, bytes: []u8) void {
        const self: *SecureRandom = @ptrCast(@alignCast(pointer));
        self.io.randomSecure(bytes) catch |err| std.debug.panic("no entropy: {t}", .{err});
    }

    fn random(self: *SecureRandom) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};
```

```zig
var secure: SecureRandom = .{ .io = init.io };
const cpu_features: platform.CpuFeatures = .detect();
_ = platform.set_data_independent_timing(cpu_features, true);
const crypto = stdx.crypto.init(cpu_features, secure.random());
```

From [`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig): the program detects its CPU
once and makes one `stdx.crypto.Context` ([decision
175](decisions/0175-colibri-takes-the-programs-stdxcryptocontext-once.md)). colibri reads its TLS
stack as `stdx.crypto` ([decision 174](decisions/0174-colibri-takes-chapulin-through-stdx-as.md)).

- Every `cpu_features` field of a configuration takes `crypto.features`, or the same
  `cpu_features` value.
- Every TLS value, the server and the client's pool hold the one `crypto`. Each session draws
  from its source and from no other.
- Call `set_data_independent_timing` on each thread that runs TLS. It sets PSTATE.DIT on arm64
  where the core has FEAT_DIT, and changes nothing elsewhere.
- The program defines no assertion hook. [TLS](#tls) shows the optional `chapulinAssertFail`.
- A program that calls the TLS stack itself reads it from the same stdx, as
  `@import("stdx").crypto.jws`, `.dnssec`, `.scram`, `.hash`, `.tls` or `.quic`.

## colibri.Server

```zig
const BoundServer = colibri.Server(.{ .tcp_connections = 1, .quic_connections = 0, .reactor = .private });
var bound_server: BoundServer align(@alignOf(BoundServer)) = undefined;
```

From [`tools/consumer/main.zig`](../tools/consumer/main.zig): `colibri.Server(options)` binds
one port and runs `server.Engine` ([decision
150](decisions/0150-colibri-binds-reads-its-files-and.md)). The option `reactor` says who
runs the event loop: colibri (`.private`, the default), your program with [its own Rotor
reactor](#share-one-rotor-reactor) (`.attached`), or your program with [any
loop](#host-colibri-on-your-own-loop) (`.hosted`). The [quick
start](#quick-start-serve-a-route-and-fetch-it) shows `init` and `run`.

- Place the server once, outside any stack frame, and do not move it.
- `init` takes a pointer to the configuration, the router, and the program's value, which each
  route takes first. It binds, reads the identity and keeps no pointer to the configuration.
- `port()` returns the port bound, which port 0 leaves to the system.
- `run` serves on the thread that calls it until another thread calls `shutdown`. It then ends
  each connection and returns.
- The thread that calls `run` runs the TLS sessions, so it calls `set_data_independent_timing`
  first, as `serve` does.
- `deinit` closes the sockets and wipes the private key, the cookie key and the ticket keys. Call
  it after `init` returns, and after `run` returns when your program calls `run`.
- `server.Config.tls_buffer_len(n)` gives the bytes of `n` TLS sessions at any alignment. With an
  identity and TCP connections, `engine.tls_buffer` holds one session at least
  ([decision 167](decisions/0167-a-tcp-connection-over-tls-takes.md)).

`colibri.ServerConfig` holds these fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `host` | `"127.0.0.1"` | An IPv4 or IPv6 literal. |
| `port` | 0 | The TCP and UDP port. With 0 the system chooses, and `init` tries up to `colibri.constants.limits.bind_tries_max` (16) ports for a free UDP one. |
| `identity` | null | `.chain` and `.key` as PEM text. `init` keeps no copy, so you may wipe the text after it. Null serves h11 and h2 in cleartext and opens no UDP socket. |
| `unix_seconds` | none | The seconds since 1970 when `run` starts. Session tickets carry it ([decision 161](decisions/0161-colibris-servers-issue-session-tickets-and.md)). |
| `crypto` | null | Your `stdx.crypto.Context`. Null makes one of `engine.cpu_features` and the system's entropy. |
| `ticket_key` | null | The key that seals session tickets, which the server copies. Null draws one. Give each server of one port the same key. |
| `ticket_key_previous` | null | An older key that still opens tickets. It differs from `ticket_key`, or `run` returns `error.IdentityRefused`. |
| `engine` | none | The `server.Config` the engine starts from, with `tls_buffer` and `cpu_features`. colibri fills its `tls` and `ecn` ([decision 68](decisions/0068-a-caller-says-with-two-flags.md)). |

With an identity, ALPN picks h2 or h11, and h3 runs on the UDP socket of the same port.

From [`examples/colibri_hosted/main.zig`](../examples/colibri_hosted/main.zig), a change of the ticket key:

```zig
var next_ticket_key: [tls.constants.protocol.server_key_len]u8 = undefined;
crypto.random.bytes(&next_ticket_key);
hosted_server.set_ticket_key(&next_ticket_key);
std.crypto.secureZero(u8, &next_ticket_key);
```

- The current key becomes the previous one, so a client keeps its ticket across one change.
- Call `set_ticket_key` on the server's thread: between two calls on `.hosted`, between two ticks on
  `.attached`, or from a route or a middleware.
- For more cores, start more servers on one port. Each binds with SO_REUSEPORT
  ([decision 173](decisions/0173-a-servers-udp-socket-shares-its.md)).
- An h3 client whose address changes can then reach another server, and opens a new connection.

## colibri.Client

```zig
const Client = colibri.Client(.{ .reactor = .private });
var http_client: Client align(@alignOf(Client)) = undefined;
```

From [`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig): `colibri.Client` owns the
sockets, the loop and a `client.ConnectionPool` ([decision
153](decisions/0153-a-client-that-runs-on-a.md) ruling 8). The default capacity holds one TCP
connection, one QUIC connection and 16 requests. Each connection holds 16 requests at once, or
the count that `connection_requests` names, 100 at most ([decision
186](decisions/0186-a-pool-names-the-requests-of-each-connection.md)).

From [`tools/consumer/main.zig`](../tools/consumer/main.zig), a client with no QUIC:

```zig
const client_options: colibri.ClientOptions = .{ .quic = false, .tcp_connections = 1, .requests = 4 };
const BoundClient = colibri.Client(client_options);
var bound_client: BoundClient align(@alignOf(BoundClient)) = undefined;
```

`init` takes the configuration and a pointer to your handler, or null to drop each event:

```zig
try http_client.init(&.{
    .destination = .{ .addresses = &server_addresses, .port = http_server.port() },
    .pool = .{
        .cpu_features = crypto.features,
        .authority = origin,
        .protocols = protocols,
        .tls = .{ .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = origin } }, .crypto = crypto },
    },
    .unix_seconds = now_seconds,
}, &fetched);
defer http_client.deinit();
```

The handler declares `on_finished`, and may declare `on_connected`. A body that goes in pieces needs [more
functions](#bodies-in-pieces-on-colibriclient):

```zig
pub fn on_finished(self: *Fetch, _: *Client, _: client.Finished) void {
    self.finished += 1;
}
```

`request` takes a `client.Request` and the `client.Response` it fills. `run` returns once
`shutdown` was called, each exchange finished and each connection closed:

```zig
for (&fetched.requests, &fetched.responses, &fetched.bodies) |*request, *response, *body| {
    response.* = .{ .body = body };
    _ = try http_client.request(request, response);
}
// `run` returns once both exchanges have finished and each connection has closed.
http_client.shutdown();
try http_client.run();
```

- Keep each request and response in place until its exchange's `finished`.
- Call `request` before `run` or from a handler. Each handler runs on the loop's thread, and may
  call `request`, `cancel` and `shutdown`.
- `shutdown` is the one call another thread may make. After it, `request` returns
  `error.ShutDown`.
- Call `run` once for each `init`. `deinit` closes the UDP socket when `run` did not.
- `init` opens the UDP socket when the pool offers QUIC: h3 allowed and a TLS value. A client in
  cleartext needs no `crypto`.
- `set_destination` gives the pool new addresses on the loop's thread. New connections go there, and
  open connections keep their exchanges ([decision
  125](decisions/0125-clientpool-holds-several-tcp-connections-to.md)).
- An open of QUIC to an address family with no UDP socket ends, and the pool opens TCP
  ([decision 156](decisions/0156-colibriclient-and-colibriserver-run-on-a.md) ruling 13).
- With every version allowed, the client opens TCP first. h3 first needs `.prefer = .quic`.

`fetch` runs one exchange on the thread that calls it
([decision 156](decisions/0156-colibriclient-and-colibriserver-run-on-a.md) ruling 12). The
[quick start](#quick-start-serve-a-route-and-fetch-it) shows a call. With no method, a request
body makes the method POST, and no body makes it GET.

- A protocol failure is the `result`, not an error. Read `result` before `status`.
- When an alert ended the TLS handshake, `handshake_alert` names it, as in a `client.Response`.
- `tcp_connected` says whether a server accepted a TCP connection, as in a `client.Response`.
- The handler gets each other exchange that ends while `fetch` runs.
- Call `fetch`, `run` and `deinit` on one thread. `init` may run on another.
- A handler never calls `fetch`. Such a call halts with colibri's message.
- `deinit` stops the loop that the first `fetch` made. Only the pool's `timeouts` bound that wait
  ([decision 159](decisions/0159-colibriclient-and-colibriserver-take-a-host.md) as amended).
- When `fetch` returns an error of the loop, its exchange ended with no result. Call `deinit`.

`cancel` ends an exchange with no `finished`, and the memory of its request and response is yours
again when it returns:

```zig
const id = try http_client.request(&fetched.requests[1], &dropped);
http_client.cancel(id);
```

- An h11 connection then reads and drops the rest of the response for `timeouts.drop_ns`
  ([decision 146](decisions/0146-an-h11-client-bounds-the-drop.md) ruling 3).
- On `.private`, `cancel(id)` takes the instant of the last turn of colibri's loop. On `.attached`, it takes
  the reactor's instant. A hosted client's call is `cancel(id, now_ns)`, with your loop's instant.

`colibri.ClientConfig` holds three fields, each with no default:

| Field | Meaning |
| --- | --- |
| `destination` | The server's addresses, each with port 0, and the origin's port. The client looks up no name. Keep `addresses` alive until the next `set_destination` or `deinit`. |
| `pool` | The `client.Config` the pool starts from. `init` sets its `tcp_connections`, `requests`, `connection_requests` and `ecn`. |
| `unix_seconds` | The seconds since 1970 when `run` starts. A web PKI trust judges each chain's dates at it. |

These fields of `client.Config` are the ones a program sets most:

| Field | Default | Meaning |
| --- | --- | --- |
| `authority` | none | `:authority` in h2 and h3, and Host in h11. |
| `cpu_features` | none | Your detected features. |
| `tls` | null | A `tls.Client`, with your `crypto`. Null runs in cleartext. |
| `protocols` | `.{}` | h11, h2 and h3 each true, and `prefer = .tcp`. |
| `codings` | `&.{}` | The content codings to offer, with their decoders ([The client](#the-client)). |
| `quic_unadvertised` | true | Whether QUIC may open before Alt-Svc names h3. |
| `fallback_delay_ns` | 250 ms | How long QUIC's handshake runs before TCP opens beside it, under `prefer = .quic`. |
| `congestion_controller` | `.bbr` | BBRv3, CUBIC or NewReno for QUIC. |
| `idle_timeout_ms` | 30,000 | The QUIC idle timeout the client advertises. |
| `timeouts.connect_ns` | 10 s | The bound on each TCP connect. Null turns it off. |
| `timeouts.handshake_ns` | 10 s | The bound on the TLS handshake of each TCP connection. Null turns it off. |
| `timeouts.read_ns` | 60 s | The read timeout: the longest wait for the next byte of a TCP connection while a request is open. Null turns it off, for a server that sends events with long pauses. |
| `timeouts.drop_ns` | 50 ms | How long an h11 connection drops a cancelled response. |

The client resumes TLS sessions ([decision
161](decisions/0161-colibris-servers-issue-session-tickets-and.md)):

- It offers the newest ticket of each transport once, never past its lifetime or seven days.
- `deinit` wipes the tickets, and `pool.tls.takes_tickets = false` keeps none.

## What your program owns

```zig
var router: Router align(@alignOf(Router)) = undefined;
```

Every module except `colibri` makes no system call, holds no allocator and reads no clock:

- **Every struct and buffer.** Place large ones outside the stack, and give each global its
  alignment, as above; `zig build lint` refuses one without it.
- **The I/O.** Hand the bytes you read to `receive`, and send the bytes colibri gives you. When
  colibri needs more bytes, `receive` consumes none and returns no event.
- **The time.** A call that needs the current instant takes `now_ns`, in nanoseconds from any
  fixed origin, which never goes back.
- **TLS.** You make the `stdx.crypto.Context` and the TLS values. [TLS](#tls) shows how.

A peer that breaks a protocol rule never crashes colibri:

- A connection's `receive` returns `error.ConnectionFailed`, and its unsent bytes for the peer
  wait to be written.
- A server's engine returns no error. It reports the bytes it has to send, then `ended` with
  `failed`.

## The words of the API

The `server` and `client` modules name each concept once, the same for h11, h2 and h3 ([decision
126](decisions/0126-the-server-and-client-apis-name.md)). The protocol modules keep the RFCs' words:

| The API says | RFC 9110 | h11 (RFC 9112) | h2 (RFC 9113) | h3 (RFC 9114) |
| --- | --- | --- | --- | --- |
| a header | a field line | a field line | a field | a field line |
| headers | the header section | "the headers" or the header section | a field block | a HEADERS frame's field section |
| trailers | the trailer section | the trailer section of `chunked` | a field block that ends the stream | the trailing HEADERS frame |
| a body | content | the message body | DATA frames | DATA frames |
| bytes | octets | octets | octets | octets |
| an exchange | a request/response exchange | | | |

## Share one Rotor reactor

A *reactor* is Rotor's event loop with a queue of tasks. Your program calls its `tick` again and again:
each call waits for events, and then runs the tasks that are ready. An `.attached` server or client joins a
`rotor.Reactor(rotor.Loop)` that your program owns ([decision
205](decisions/0205-a-server-and-a-client-join-the-programs-reactor.md)). Several servers, clients and
parts of your program then run on one thread, with no lock and no adapter of yours.

Pass `.rotor = true` to the package. Depend on the Rotor that colibri pins, with the same URL and hash,
as [the example's `build.zig.zon`](../examples/colibri_attached_rotor/build.zig.zon) does. Then name the
kind and size the reactor:

```zig
const Server = colibri.Server(.{ .tcp_connections = 2, .quic_connections = 0, .reactor = .attached });
const Client = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = requests_max, .reactor = .attached });
```

```zig
const Reactor = rotor.Reactor(rotor.Loop);
const reactor_options: Reactor.Options = .{ .loop = .{ .operations = Server.operations_max + Client.operations_max + 1 } };
```

- These two speak no HTTP/3. With `.quic_connections` above 0 a server serves it too, and a client needs
  no `.quic = false`.
- An object with HTTP/3 reads its datagrams into receive buffers of its own, under one of the 16 *buffer
  groups* of the reactor. `init` returns `error.BufferGroupsFull` when none is left. The reactor takes no
  group back, so do not make and end such objects again and again on one reactor.
- If your program gives the reactor datagram buffers of its own, give them Rotor's default `GroupOptions`,
  since all such groups of one reactor share one layout.
- `Options.loop.operations` is the sum of `operations_max` of each object and your own operations. A
  reactor that is full halts the program with a message that names the option.

Make the reactor, give it groups, and tick it once with a wait of 0:

```zig
try reactor.init(&reactor_memory, &reactor_options);
defer reactor.deinit();
const serving = try reactor.reserve_scheduling_group(serving_shares);
const background = try reactor.reserve_scheduling_group(background_shares);
// The clock of a reactor has no reading before its first tick, and each `init` needs one.
_ = try reactor.tick(&events, 0);
```

A *scheduling group* is a set of tasks with a share of the thread. Its shares count only while other
groups have work too. Each object names the group that its work runs in:

```zig
try attached_server.init(&.{
    .loop = reactor.shared(),
    .group = serving,
    .unix_seconds = unix_seconds,
    .engine = .{ .cpu_features = cpu_features },
}, &router, &router_context);
```

- `init` returns `error.LoopNotTicked` before the first tick. It returns `error.PollersFull` when the
  reactor holds 32 objects or other pollers, which is Rotor's most.
- An object works in *turns*. One turn takes at most 32 datagrams, serves at most 32 sockets and calls
  your routes or handlers for a bounded count of events. The next turn goes on with the rest.
- A run of a task costs its group one *unit*. A turn costs one more for each operation that it starts and
  for each datagram that it takes, up to 64 in all. A turn that left work costs 64. A group that spent more
  than its share waits while the others run.
- Rotor stops no task while it runs. Cut long work of your own into short slices, as the example's `Job`
  does.
- One reactor is one thread, and an object stays on the reactor that it joined. For work that must not
  slow down the others at all, make a second reactor on a thread of its own, and give it its own objects.
- To give HTTP/3 a reactor of its own, make two servers. The one for HTTP/3 has `.tcp_connections = 0`, an
  identity, and the reactor of its thread as `.loop`. It opens a UDP socket and no listener. The other one
  has `.quic_connections = 0`, and names the first one's port in `.engine.h3_alternative`, so that browsers
  find HTTP/3 (RFC 7838 §3). The two can use the same port number.

Then tick the reactor. The turns and the events of each object happen inside the tick, and only the
events of your own operations come back:

```zig
const count = try reactor.tick(&events, tick_wait_ns_max);
```

- A tick never waits past the next deadline of an object, also when you ask for a longer wait.
- Call `request`, `cancel`, `wake`, `set_ticket_key`, `set_destination` and `shutdown` on the
  reactor's thread, from a handler, from a route or between two ticks. The next tick does not wait. The
  object acts on the call in its next turn, which comes in that tick or in a later one, as the shares
  allow.
- `run`, `fetch`, `turn` and `complete` do not compile on an `.attached` object.
- To stop, call `shutdown`, tick until `stopped()` holds, and then call `deinit`. A call on the object
  after `deinit` halts the program.
- A server that shuts down closes its listener as soon as no accept holds it. So the system refuses a new
  peer at once, while the server still answers the requests that it has.

### Unix sockets

A *Unix socket* is a socket with a path in the file system in place of an address. Only programs of the same
computer can connect to it, and the permissions of the path say which ones. gRPC writes such an address as
`unix:<path>`. The code here is from [`examples/colibri_unix_socket/main.zig`](../examples/colibri_unix_socket/main.zig)
([decision 209](decisions/0209-a-server-and-a-client-use-unix-sockets.md)).

A client connects to the path that you give it in place of `destination`:

```zig
.unix_path = listeners.path(index),
```

- Every connection of the client goes to that path, also after `set_destination`. A client with a `unix_path`
  offers no HTTP/3.
- `init` copies the path. It returns `error.UnixPathInvalid` when the path is empty or longer than the system
  allows, which is about 100 bytes.
- A `.private` client takes `unix_path` too.

On the server's side, your program listens and accepts with Rotor. An `.attached` server then serves each socket
that you give it:

```zig
connections[event.user_data] = try socket_server.add_connection(socket, event.user_data);
```

- The second argument is a number of yours. A route reads it with `ctx.connection_user_data()`:

```zig
const index = ctx.connection_user_data() orelse return error.NoService;
const service = services[@intCast(index)];
```

- So with a listener for each client, a route knows which client calls it. The client cannot change the number.
- The number is null for a connection of the server's own listener, for HTTP/3, and once the connection ended.
- The socket comes from an accept of Rotor, which sets it up for the reactor.
- After the call the server owns the socket, and closes it. After an error the socket is still yours.
  `error.ConnectionsFull` says that each of the server's `tcp_connections` is in use, and `error.ShutDown` that you
  called `shutdown`.
- `add_connection` returns a value that names the connection. `has_connection` says whether the server still holds
  its socket, so you can limit how many connections each listener has:

```zig
for (connections) |added| if (socket_server.has_connection(added.?)) return false;
```

- With `.host = null` in its configuration, the server binds no address, and has no `port()`. With a `host` it
  serves both.
- A connection runs TLS when the server has an identity, and cleartext otherwise.
- `ctx.client_address()` is null for a Unix socket. The socket may also be a TCP one that your program accepted.
- `add_connection` and `has_connection` do not compile on `.private` and `.hosted`. A `.hosted` server
  gets each socket from its host.

## Host colibri on your own loop

```zig
try hosted_server.init(&.{
    .identity = .{ .chain = identity.chain_pem, .key = identity.key_pem },
    .crypto = crypto,
    .now = .{ .unix_seconds = identity.now_seconds, .monotonic_ns = link.now_ns(.server) },
    .engine = .{ .tls_buffer = &tls_buffer, .cpu_features = cpu_features },
}, &router, &router_context);
```

```zig
const turned = hosted_server.turn(link.now_ns(.server), &operations);
for (operations[0..turned.operations]) |operation| try self.perform(.server, operation);
waits[@intFromEnum(Side.server)] = turned.wait;
```

From [`examples/colibri_hosted/main.zig`](../examples/colibri_hosted/main.zig): a `.hosted` object writes the
operations it needs, and your loop gives back one completion for each ([decision
159](decisions/0159-colibriclient-and-colibriserver-take-a-host.md)). It does no I/O, reads no clock
and needs no Rotor.

- It has the calls of `.private` except `run`, `fetch`, `port` and the bind.
- On a Rotor loop of your own, use [`.attached`](#share-one-rotor-reactor), which needs no adapter.
- Only `.private` has published numbers ([decision
  32](decisions/0032-real-numbers-come-from-linux-and.md)).

### What the host does

1. Open the sockets before `init`: a server's TCP listener, and each UDP socket.
   - Name them in the configuration, with `segments` and `ecn` for each UDP socket.
   - A family with no UDP socket turns h3 off, and the client uses TCP.
2. Call `init`, with `now`, a `server.Timestamp`: the Unix seconds and your loop's monotonic
   nanoseconds.
   - A server takes `crypto`, and a client takes it in its pool's TLS value.
   - `now`, a server's `crypto`, and a client's `destination` and `pool` have no default.
3. Call `turn(now_ns, &operations)`. It calls your handler or routes, and writes the operations.
   - Size the slice with the type's `operations_max` and `sockets_max`.
4. Do each operation. Map each `colibri.SocketId` to your socket: `Server.listener`,
   `Server.datagram`, `Client.datagram_ipv4` and `Client.datagram_ipv6`.
5. When an operation ends, call `complete(&completion, now_ns)` with its id and result.
   - An accept completes with `.{ .accepted_from = address }`, the client's address and port, which
     accept(2) or getpeername(2) gives you. A host that does not know them completes it with
     `.accepted`, and the routes of that connection then read null ([decision
     200](decisions/0200-a-route-reads-the-clients-address.md), which the owner has not ruled yet).
   - A receive of datagrams may complete many times with `more = true`, with a `.datagram`
     result only.
   - You lend the datagram's bytes for the call alone, and colibri may write them (RFC 9001 §5).
6. Call `turn` again at once after a completion, and otherwise at the instant the `Wait` names.
   `.none` waits for the next completion.
   - Read what your handler changed before you wait. A client's turn that called `on_finished` or
     `on_connected` returns `.now`, and so does a server's turn in which a route called `shutdown`
     ([decision 183](decisions/0183-a-turn-returns-now-when-the-program-may-act.md)).
   - You may turn before the instant. Cap each wait at the longest wait your loop takes at once:
     Rotor's is 10 s. `Wait.timeout_ns(now_ns, max_ns)` gives that wait.
7. To stop, call `shutdown`, then `turn` and `complete` until `stopped()` holds, then `deinit`.
   Then close your sockets. Close a server's listener earlier, once its `accept` completed after
   `shutdown`. Otherwise a new peer connects and waits for an answer that never comes.

The operations are `connect`, `accept`, `receive`, `send`, `receive_datagram`, `send_datagram`,
`shutdown_send`, `close` and `cancel`:

- A `connect` opens a TCP socket of the address's family, sets TCP_NODELAY and connects it.
- A `shutdown_send` closes the write side, as shutdown(2) with `SHUT_WR` does, and completes with
  `.shut_down`. The receive goes on, and a `close` follows
  ([decision 160](decisions/0160-the-h11-server-reads-the-rest.md)).
- A `cancel` gets no completion of its own. Its target gets its final completion, with
  `.canceled`.
- Map your loop's errors onto `colibri.Failure`.

### The rules of the host

colibri halts with its message when a host breaks one of these rules:

1. Each operation gets exactly one final completion, with `more = false`, also when a `cancel` or
   a `close` ends it.
2. colibri frees a socket only after each operation on it had its final completion. Call
   `deinit` only after `stopped()` holds.
3. One thread makes each call into an object.
   - A completion from another thread goes through a queue that your program owns.
   - A `.hosted` object does not check the thread.
4. Never call `turn` or `complete` from inside `turn` or `complete`. Your handler and routes run
   inside `turn`, and inside a `complete` that gives colibri a datagram.
5. After a `complete`, or after `request`, `cancel`, `set_destination` or `shutdown`, call `turn`
   before your loop waits.
6. `now_ns` never goes back: in `turn`, in `complete`, in a hosted client's `cancel`, and from the
   `now` of `init`. A completion with an id that colibri does not hold halts.

### Other loops

On `std.Io` or libxev, each operation becomes a call whose end calls `complete`, and a timer
calls `turn` at the instant of `turned.wait`. The rules above hold on every loop.

## The server

From [`examples/server_exchange/main.zig`](../examples/server_exchange/main.zig), where `link` and
`datagram_link` stand in for a program's TCP and UDP sockets:

```zig
const Engine = server.Engine(.{ .tcp_connections = 2, .quic_connections = 1, .receive_pool_len = 64 * 1024 });
```

An engine is the server side of every connection one thread serves, over TCP and over QUIC
([decision 119](decisions/0119-how-one-endpoint-serves-tcp-and.md)). `server.Engine(.{})` holds 16
TCP and 16 QUIC connections. A program places one engine for each thread that serves, and keeps it
where `init` found it.

| `server.Capacity` field | What it sizes |
| --- | --- |
| `tcp_connections` | TCP connections at once, 16 by default; 0 for a program with no TCP socket |
| `quic_connections` | QUIC connections at once, 16 by default; 0 for a program with no UDP socket |
| `receive_pool_len` | Bytes each QUIC connection holds unread |

### Set-up

```zig
engine_config = .{
    // The CPU features the engine's codecs run on: the context's, which the program detected
    // once. colibri never asks the CPU (decision 169).
    .cpu_features = crypto.features,
    // The identity names no protocol: the engine offers h2 and h11 through ALPN over TCP,
    // as `protocols` allows by default, and names h3 for its QUIC connections.
    .tls = .{
        .identities = &identities,
        .cookie_key = &cookie_key,
        .ticket_key = &ticket_key,
        .crypto = crypto,
    },
    .tls_buffer = &tls_buffer,
    // Decision 110: timeouts bound how long a peer may hold a connection. The defaults suit a
    // server, and this one ends an idle connection sooner.
    .timeouts = .{ .idle_ns = idle_ns },
    // Each TLS connection advertises h3 on the server's UDP port (RFC 7838).
    .h3_alternative = .{ .port = peers.server_port },
    // Decision 143: each QUIC connection runs BBRv3, the default, and `.cubic` chooses CUBIC.
    // BBRv3 draws its probe waits from the context's source.
    .congestion_controller = .bbr,
    // Decision 149: RFC 9959's saved sets, which the program keeps (`server_resume.zig`).
    .resumes = resumes.provider(),
};
const now_ns = link.now_ns(.server);
// One engine for every socket the program accepts and for its UDP socket, in storage the
// program owns. `init` checks that the key signs, and every value the engine draws comes from
// the context's source.
try engine.init(&engine_config, .{ .unix_seconds = now_seconds, .monotonic_ns = now_ns });
// One call for each socket the listener accepts, with the client's address, which accept(2)
// gives and a route reads (decision 200). The socket runs TLS unless the program passes
// `.tls = false`. The handle names the connection in every later call and event. Null says the
// engine starts no connection, and a program then closes the socket.
accepted = engine.accept(.{ .client_address = client_address }, now_ns) orelse return error.ExchangeWrong;
```

`init` takes a `server.Timestamp`: Unix seconds, at which the engine issues tickets, and the
monotonic instant that every later call passes. The engine copies the `Config` at `init`, so the
program may change or free it after `init` returns ([decision
158](decisions/0158-colibris-public-api-follows-tigerstyle-first.md)).

- `init` returns `error.NoVersion` when no slot can speak a version that `protocols` allows.
- `accept` returns null when no slot is free, after `shutdown`, when `protocols` allows neither
  h11 nor h2, or when the TLS stack refuses a session.
- After a null `accept`, the program closes the socket.
- `accept(.{})` runs TLS, and `accept(.{ .tls = false })` runs cleartext.
- `accept(.{ .user_data = number })` gives the connection a number of yours, which
  `connection_user_data` gives back to your program and to a route.
- `accept(.{ .client_address = address })` also names the client's address, which `client_address`
  and the routes give back ("The client's address", below).
- A cleartext connection speaks h2 when its first bytes are h2's preface, and h11 otherwise (RFC
  9113 §3.3, [decision 117](decisions/0117-a-program-names-no-http-version.md)).
- A client's first datagram starts a QUIC connection ([decision
  103](decisions/0103-the-server-over-quic-one-endpoint.md)).
- The program sets `TCP_NODELAY` on each TCP socket it accepts, because each send carries a
  whole response.

### `server.Config`

| Field | Default | What it sets |
| --- | --- | --- |
| `cpu_features` | none: the program names it | The features of `CpuFeatures.detect()`, which the codecs run on ([decision 169](decisions/0169-a-configuration-holds-the-programs-cpu.md)) |
| `tls` | null | The identity, once for both transports; it names no ALPN protocol |
| `tls_buffer` | empty: TCP serves cleartext alone | Space for TLS sessions: `server.Config.tls_buffer_len(n)` bytes hold `n` ([decision 167](decisions/0167-a-tcp-connection-over-tls-takes.md)) |
| `protocols` | h11, h2 and h3 | The versions the engine serves and offers in ALPN ([decision 117](decisions/0117-a-program-names-no-http-version.md)) |
| `limits` | see the next table | Per-connection bounds |
| `timeouts` | see [Deadlines](#deadlines) | How long a peer may hold a connection ([decision 110](decisions/0110-the-servers-defences-against-denial-of.md)) |
| `codings`, `encoders` | none | Content codings for a response marked `codable`: gzip or deflate, from an `EncoderPool` ([decision 101](decisions/0101-the-client-and-server-code-content.md)) |
| `decoders`, `decoded` | none | TCP alone: h11's gzip and deflate transfer-coding decoders |
| `h3_alternative` | null | TCP over TLS alone: the h3 endpoint each connection advertises (RFC 7838) |
| `ecn` | false | QUIC alone: the program reads and sets each datagram's ECN codepoint |
| `congestion_controller` | `.bbr` | QUIC alone: `.bbr`, `.cubic` or `.newreno` ([decision 143](decisions/0143-bbrv3-is-the-default-congestion-controller.md)) |
| `idle_timeout_ms` | 30,000 | QUIC alone: the idle timeout the server advertises (RFC 9000 §10.1) |
| `switch_to` | `.v2` | QUIC alone: the version a client that lists it moves to (RFC 9368) |
| `retry` | null: no client proves its address | QUIC alone: the key of Retry tokens (RFC 9000 §8.1.2) |
| `retry_from_percent` | 0: every client with no token | QUIC alone, with `retry`: the share of busy QUIC slots from which a Retry goes out |
| `logs` | null | QUIC alone: each connection's qlog ([decision 102](decisions/0102-colibri-writes-qlog-when-its-caller.md)) |
| `resumes` | null | QUIC alone: RFC 9959's saved sets ([Over QUIC](#over-quic)) |
| `resume_bounds` | 4 MiB, 1 hour | QUIC alone: RFC 9959's max_jump and Lifetime |

| `server.Limits` field | Default | What it bounds |
| --- | --- | --- |
| `requests_max` | 100 | Requests a connection holds at once; over QUIC at most `server.constants.limits.quic_requests_max` |
| `data_frame_len_min` | 1,024 | The shortest DATA frame h2 sends when a window decides its length |
| `peer_resets_max` | 100 | Requests a client may cancel in one second |
| `resets_sent_max` | 100 | Streams the server may reset in one second |

One more reset than either bound ends the connection, and the `CloseReason` names the limit. Over
TLS, chapulin reads 16 KeyUpdates in a row, and the 17th ends the connection with `key_updates`.

### The turn

```zig
fn server_turn() !void {
    const input = try link.receive(.server);
    const now_ns = link.now_ns(.server);
    // Decision 110: a deadline bounds how long a peer may hold a connection. `on_instant` ends
    // each connection whose peer is late, at the instant the program woke at, and the `receive`
    // calls below report what that leaves the program to do.
    engine.on_instant(now_ns);
    try read_stream(input, now_ns);
    try read_datagrams(now_ns);
    // Both clients are done, so the server stops. `closed` follows once every connection ended.
    if (peers.closed() and !shut) {
        engine.shutdown(now_ns);
        shut = true;
    }
    try serve_all(.none, now_ns);
    for (0..datagrams_per_turn_max) |_| {
        const sent = engine.send_datagram(&datagram_output, now_ns) orelse break;
        try datagram_link.send(.server, sent.bytes);
    }
}
```

The program passes a TCP socket's bytes as `.stream`, under the handle of its connection:

```zig
fn read_stream(input: []u8, now_ns: u64) !void {
    var consumed: usize = 0;
    for (0..events_per_input_max) |_| {
        // The handle says which connection's socket read the bytes.
        const read: server.StreamBytes = .{ .connection = accepted, .bytes = input[consumed..] };
        engine.receive(.{ .stream = read }, now_ns, &received);
        consumed += received.consumed;
        const event = if (received.event) |*reported| reported else {
            if (received.consumed == 0) break;
            continue;
        };
        try serve(event, now_ns);
    }
    // What an event carried points into the queue, so the queue is consumed only now.
    link.consume(.server, consumed);
}
```

It passes each datagram with the address it came from, then `.none` until `receive` reports
nothing:

```zig
fn read_datagrams(now_ns: u64) !void {
    for (0..datagrams_per_turn_max) |_| {
        const datagram = try datagram_link.receive(.server) orelse break;
        // The engine finds the connection the datagram's connection ID names, or starts one.
        try serve_all(.{ .datagram = .{ .bytes = datagram, .from = client_address } }, now_ns);
        datagram_link.consume(.server);
    }
}

/// Passes `input` to the engine, then takes every event it reports until it reports none.
fn serve_all(input: server.Input, now_ns: u64) !void {
    var rest = input;
    for (0..events_per_input_max) |_| {
        engine.receive(rest, now_ns, &received);
        rest = .none;
        try serve(if (received.event) |*event| event else return, now_ns);
    }
}
```

The rules of `receive`:

- `receive` writes at most one event a call into the `server.ReceiveResult` the program owns
  ([decision 165](decisions/0165-the-servers-receive-writes-its-result.md)).
- The program loops over `receive` until a call consumes nothing and writes no event.
- The program loops again after each call that changes a connection: an answer, `cancel`,
  `output_stream`, `sent_stream`, `send_stream`, `transport_closed`, `shutdown` and `on_instant`.
- A TCP connection may consume fewer bytes than it got, such as a pipelined h11 request.
- The program keeps the rest, and passes it again with the next read and after each event of
  that connection.
- What an event carries stays valid until the next `receive`, `on_instant`, `output_stream`,
  `sent_stream`, `send_stream`, `send_datagram`, `accept`, `transport_closed` or `shutdown`.
- The engine answers QUIC's Version Negotiation and Retry itself.

### Events

```zig
fn serve(event: *const server.Event, now_ns: u64) !void {
    switch (event.*) {
        .request => |request| try note_request(request),
        // The request is over. A `sent` result says its response is whole, and colibri reads none
        // of the program's bytes for it again. Over QUIC the client acknowledged every byte of it.
        .finished => |finished| app.done += @intFromBool(finished.result == .sent),
        else => {},
    }
    // The router takes each event of a request. It calls the route's function at the head, or for
    // the POST once its body ended. It sends what waits at `writable`, and frees the request's
    // entry at its `finished`. It hands back the events of the connections, the program's I/O.
    switch (router.handle(&app, &engine, event)) {
        .taken => {},
        .event => |other| switch (other.*) {
            // A TCP connection has bytes for its socket.
            .send => |connection| try flush(connection, now_ns),
            // RFC 9112 §9.6: the program closes only the write side of this TCP connection's
            // socket, and passes on what the socket reads. The `close` follows.
            .half_close => half_closes += 1,
            // colibri reads and writes nothing more on this TCP connection. A program closes the
            // socket once it has sent the bytes it took, and needs no call to the engine: the
            // connection's `ended` follows by itself.
            .close => closes += 1,
            // The connection is over, and its slot takes a later socket or client.
            .ended => |over| try count_ended(over, now_ns),
            // The shut-down engine holds no connection.
            .closed => engine_closed = true,
            else => return error.ExchangeWrong,
        },
    }
}
```

An event names a request by its id, which names its connection too, in h11, h2 and h3 alike. The
router's `handle` takes every event of a request, as [Router](#router) shows, and hands back the
rest.

| Event | When | What the program does |
| --- | --- | --- |
| `request` | A head arrived; `end` says no body follows | Answer it, or pass it to the router |
| `body` | Body bytes arrived; `end` marks the last, and may come with no bytes | Read `end` here and in `request` |
| `trailers` | The request's trailer section arrived, in `headers` | Read it |
| `writable` | A response whose last write found no space can take more | Write again |
| `timer` | The timer that the program set for the request passed, once | Act on the request, and set the timer again if it needs one |
| `finished` | The request is over, once; `result` is `sent` or `cancelled` with a reason | Free the request's state |
| `send` | A TCP connection has bytes for its socket | Call `output_stream` or `send_stream` |
| `half_close` | h11 closes in stages (RFC 9112 §9.6, [decision 160](decisions/0160-the-h11-server-reads-the-rest.md)) | Close the socket's write side; pass on what it reads |
| `close` | colibri is done with a TCP connection | Send the bytes that `output_stream` returned, call `sent_stream`, then close the socket; call nothing else |
| `ended` | The connection is over, after its requests' `finished` | Drop the handle; the slot takes a later connection |
| `closed` | After `shutdown`, every connection ended | Stop |

- `http.method.standard(request.method)` gives one of RFC 9110 §9.1's eight methods, or null.
- `headers.find` and `headers.iterator` read a request's headers.
- `set_user_data` sets a word that each later event of the request carries back.

The example notes each head before the router answers it:

```zig
fn note_request(request: server.Request) !void {
    std.debug.print("server: {s} {s}\n", .{ request.method, request.target });
    app.requests += 1;
    if (request.version.major == 3) {
        // The engine holds one QUIC connection at a time. A client can keep its connection
        // open after the response, so the server shortens its idle deadline, and the slot is
        // free sooner.
        try engine.set_timeouts(request.id.connection, .{ .idle_ns = idle_after_answer_ns });
    }
}
```

A program that reads a request's body calls `expect_body` at the request's head, with the body's
length or the most it reads.

- Over h2 the engine opens the stream's receive window to that many bytes, up to 64 MiB, so the
  client need not wait for a WINDOW_UPDATE for each 32 KiB of the body
  ([decision 179](decisions/0179-h2-grows-its-receive-windows-from.md) as amended).
- Over h11 and h3 the call does nothing, and a window that is already as wide stays as it is.
- The router calls it for each route that takes a body, with the least of the request's
  Content-Length, the route's `.request_body_max` and, for a function route, the router's
  `request_body_bytes`. A stream route with `on_data` gets `request_body_bytes` at its head, and
  its whole bound once `on_data` reads a byte
  ([decision 184](decisions/0184-a-stream-routes-window-opens-once-it-reads.md)).

The server of the streaming client example reads its call's body itself:

```zig
fn answer(request: server.Request) !void {
    const target = request.path orelse "";
    if (!std.mem.eql(u8, request.method, "POST") or !std.mem.eql(u8, target, path) or call != null) {
        return engine.respond(request.id, .{ .status = .not_found, .end = true });
    }
    call = request.id;
    // The server reads the call's body, `echo_len_max` bytes at most. Over h2 the engine opens the
    // stream's receive window to that, so the client need not wait for credit (decision 179 as
    // amended). A window that is already as wide stays as it is.
    engine.expect_body(request.id, echo_len_max);
    const headers = [_]server.Header{.{ .name = "content-type", .value = content_type }};
    try engine.respond(request.id, .{ .status = .ok, .headers = &headers, .end = false });
}
```

A request with `Expect: 100-continue` waits for a 100 (Continue) before its content (RFC 9110
§10.1.1). The connection writes that 100 at the engine's next read or write of the connection.

- A program that refuses such a request answers it before its next call.
- A final response, the program's own 100, or `cancel` takes the place of the unsent 100.

### The response

```zig
fn greet(_: *App, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    try response.body().writeAll(greeting);
    try response.end();
}
```

A route answers through a `server.Response` ([decision
127](decisions/0127-the-server-reads-a-requests-query.md)). `status` is `.ok` by default, and takes
a code from 100 to 599. `end` sends a head with the Content-Length of the whole body.

| Call | What it does |
| --- | --- |
| `header(name, value)` | Adds a header before the head goes out |
| `body()` | Returns the `std.Io.Writer` of the body |
| `body().flush()` | Sends what the writer holds as one run |
| `write_kept(bytes)` | Sends bytes the program keeps valid until `finished`, with no copy |
| `place(len_min)` | Gives the space where the connection's next bytes go, or null |
| `placed(len)` | Counts the bytes that the program wrote in that space as bytes of the body |
| `end()` | Ends the response |
| `trailers(section)` | Ends the response with a trailer section |

The response writes into the request's `response_buffer_bytes`. The engine frees them at once over
h11 and h2, and over h3 once the client acknowledges them (RFC 9000 §3.1). So
`response_buffer_bytes` bounds the bytes in flight, not the body ([decision
103](decisions/0103-the-server-over-quic-one-endpoint.md) as amended).

| Call | Errors | What the route does |
| --- | --- | --- |
| `body().writeAll(slice)` | `error.WriteFailed`, and writes nothing | Writes the slice again |
| `body().print(...)`, or a write through a middleware's wrapper | `error.WriteFailed`, after part of the message | Does not write the message again |
| `body().flush()` | `error.WriteFailed`, only when each run slot and the memory are full | Does not write its bytes again |
| `end()`, `trailers(...)`, `write_kept(...)` | `error.Full`: each of `server.constants.limits.response_pieces_max` slots holds a run | Calls again; the response is unchanged |
| `trailers(...)` | `error.NoSpaceLeft`: the memory has no space for the section | Calls again; the response is unchanged |
| `write_kept(...)` through a wrapper | `error.NoSpaceLeft`: the wrapper's write failed | Does not write the bytes again ([#129](https://github.com/c4milo/colibri/issues/129)) |

- A stream route returns from `next` with no error, and calls again in its next `next`.
- A route that returns the error from `next` has its request cancelled once the head went out.
- A trailer section longer than the memory after the headers never fits, and the route is
  cancelled.
- Over h3, a response sends about `response_buffer_bytes` a round trip, so a long stream needs a
  larger `response_buffer_bytes` ([decision
  110](decisions/0110-the-servers-defences-against-denial-of.md)'s `send_rate_min`).

[Design §8 step 46](design/steps/step-46.md) holds the run and slot rules in full.

`place` and `placed` write body bytes with no copy by the engine
([decision 195](decisions/0195-a-response-gives-room-in-its-connections-output.md)). `body`
copies each byte into the response's memory, and over HTTP/1.1 the connection copies it again
into its output. `place(len_min)` gives the free part of that output, `len_min` bytes or more. The
program writes at its start, and `placed(len)` counts what it wrote.

- Call `placed` once for each space, before any other call of the response. `placed(0)` gives the
  space back.
- Null is no failure: write through `body`. The response gives space once its head went out,
  while no byte waits in the writer or for the engine, and no middleware wraps the body.
- The space is there for an uncoded response over HTTP/1.1 whose content is not chunked: a
  tunnel, a body with a Content-Length, and one that the close ends. h2 and h3 give none.
- The space holds `server.constants.limits.output_len` bytes at most, less the bytes that wait
  for the socket.
- `placed` returns `error.ContentLengthMismatch` for bytes past the Content-Length that the head
  declared (RFC 9112 §6.2), and counts none of them.

A program that answers requests itself calls the engine by the request's id:

| Call | Writes | When it finds no space |
| --- | --- | --- |
| `respond` | The head; `end` for a response with no content | `error.NoSpaceLeft` |
| `write_body` | The content | Takes fewer bytes, or `error.Blocked` |
| `write_trailers` | The trailer section | `error.NoSpaceLeft`, or `error.Blocked` while a coded response's last bytes wait |
| `cancel` | Nothing; the `finished` follows with the reason `program` | Never |
| `expect_body` | Over h2, a WINDOW_UPDATE that opens the stream's window to the body | Never |

- After no space, the engine reports `writable` for the request once, and the program writes again.
- `respond` names its h11 body case in `server.ResponseHeader.request_body`: `.keep_reading` or
  `.discard`, the default.
- `shutdown` ends every connection once its requests are answered, and `closed` follows.

### Sends

```zig
const output = engine.output_stream(connection, now_ns);
link.send(.server, output) catch |failure| {
    engine.sent_stream(connection, 0, now_ns);
    return failure;
};
engine.sent_stream(connection, output.len, now_ns);
```

`output_stream` returns the bytes a TCP connection has for its socket, sealed over TLS, where the
engine holds them ([decision 176](decisions/0176-a-tcp-socket-sends-from-its.md)). The socket sends
from there with no copy.

- The program calls `sent_stream` once each send ends, with the bytes it took: 0 for a send that
  failed.
- Until `sent_stream`, the engine keeps the bytes in place and writes new ones after them.
- A call before the send starts returns the same front, with the bytes written since.
- A send that took part of the bytes leaves the rest unsent, and the engine reports another `send`.
- The engine reports `ended` only after `sent_stream`, so no later connection takes the slot
  while a send reads it.

The engine counts the bytes that `output_stream` returned as sent, as it counts the bytes that
`send_stream` copied (decision 176 as amended on 2026-11-28). A program whose sends end later
follows four rules:

- Call `output_stream` once for each send, when the socket has sent everything that the call
  before returned. After a call the engine may report `send` again at once, for bytes that had
  no space, such as a coded response's bytes that the output did not hold. Call again once the
  send ended and `sent_stream` is made.
- In cleartext, call it straight after the writes, before the next `receive`. The engine then
  reports no `send` for those bytes.
- Over TLS each call seals the output into records where the protocol wrote it (decision 182).
  So call it last in the turn, once every connection was read, when the program starts the
  socket's send. The turn's responses then leave in one record.
- A `half_close` or a `close` may come while the socket still sends those bytes. After a
  `close`, `output_stream` returns nothing more for the connection. Send every byte that it
  returned before, in as many sends as the socket takes. Then call `sent_stream` once, and
  close the socket.

From [`examples/server_stream/main.zig`](../examples/server_stream/main.zig), a program that sends from a
buffer of its own:

```zig
for (0..sends_per_event_max) |_| {
    const written = engine.send_stream(connection, &output, now_ns);
    try link.send(.server, output[0..written]);
    if (written < output.len) return;
}
return error.SendUnfinished;
```

- A call that fills the buffer leaves more unsent; a call that leaves space ends the `send`.
- A program whose socket is full stops, and calls again when the socket takes more.
- A program may call `send_stream` for an open connection with no `send`, such as after it writes
  a response.
- For QUIC, the turn calls `send_datagram` until it returns null, and sends each datagram to the
  address it names.

### Deadlines

```zig
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (engine.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    }
    if (peers.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    }
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}
```

`deadline_ns` names the soonest instant the engine needs, on any connection, QUIC's loss recovery
included. The program sleeps no longer, then calls `on_instant` with the instant it woke at. A
program that wakes only for bytes never ends a silent peer.

| `server.Timeouts` field | Default | What it bounds |
| --- | --- | --- |
| `first_request_ns` | 10 s | From the connection's start, TLS included, to its first whole head |
| `idle_ns` | 30 s | The wait between requests |
| `head_ns` | 10 s | The arrival of a request's head |
| `body_ns` | 300 s | The arrival of a request's whole body |
| `body_rate_min` | 1,024 bytes/s | The slowest body, after `rate_grace_ns` (10 s), over `rate_window_ns` (10 s) |
| `send_rate_min` | 1,024 bytes/s | The slowest pace at which a peer may take the response |
| `linger_ns` | 2 s | How long an ended connection waits for its last bytes to go out |
| `drain_ns` | 30 s | How long a connection's requests have after `shutdown` |

- Null turns a deadline off, and `init` refuses 0 or a span past a day with `error.TimeoutInvalid`.
- `set_timeouts` changes one connection's limits by its handle, as `note_request` does.
- `receive` and `send_stream` also fire a passed deadline of the connection they touch.
- Over h2, a request whose content is late may end with a `finished` cancelled for the timeout.
- Set `idle_ns` above your h11 clients' idle time, or a client may send on a connection as it
  closes (RFC 9112 §9.3.1).

A request has one timer of its own ([decision 192](decisions/0192-a-request-has-one-timer.md)),
which the owner has not ruled yet. `engine.set_timer(id, after_ns)` sets it while the program
handles an event of the request.

- The timer passes `after_ns` nanoseconds after the instant of the engine's last `receive`, the
  instant of that event.
- `deadline_ns` counts it at once. After the `on_instant` at that instant, `receive` reports the
  request's `timer`, once, with the request's word.
- A second call replaces the timer, and null drops it. The timer ends with the request.
- No deadline of `server.Timeouts` runs on a tunnel that waits, so a program that bounds a
  tunnel's silence sets this timer.

### Closes

```zig
const closed = engine.accept(.{}, link.now_ns(.server)) orelse return error.ExchangeWrong;
// The peer closed the socket first, so the program closes its own end and tells the engine.
// A program calls `transport_closed` then, and when a socket fails. The connection's `ended`
// follows, with no `close`.
engine.transport_closed(closed);
```

A TCP socket closes in one of two ways. The engine reports `close` once the socket took every byte,
TLS close_notify too, or once `linger_ns` passes. Or the peer closes the socket or it fails, and
the program calls `transport_closed`.

- Then colibri reads and writes nothing more on the connection, and wipes its TLS secrets.
- A `finished` follows for each request: `sent`, or cancelled with the reason `closed`.
- `ended` comes last, once, and from then on the handle and every id on it name nothing.
- `ended.reason` names the deadline or limit colibri closed the connection for, or is null.
- `ended.failed` says the peer broke a protocol rule or the record layer failed.
- Before a failed TCP connection's `close`, a `send` carries what colibri has to send the peer,
  such as GOAWAY or a 400.
- `ended` may come while the socket still sends its last bytes, so a later connection may take the
  slot.
- A program keys its per-socket state by the whole handle, never by `slot` alone.

### Router

From [`examples/server_exchange/main.zig`](../examples/server_exchange/main.zig):

```zig
const routes = .{
    .error_handler = on_error,
    .middleware = .{ Brand, Counted },
    .routes = .{
        .{ .get, "/greeting", greet },
        .{ .post, "/echo", echo },
        .{ .get, "/greetings/:name", greet_named, .{ .path = Name, .query = Mark } },
    },
};

/// The router's pool: an entry for each request at once. Each entry holds space for its response,
/// for the POST's content and for the copy of the POST's header. The program places it once and
/// does not move it.
const Router = server.Router(App, routes, .{ .requests = requests_max, .response_buffer_bytes = 256, .request_body_bytes = note.len, .request_header_bytes = request_header_bytes });
var router: Router align(@alignOf(Router)) = undefined;
```

```zig
// The router starts in place. `.{}` would copy its whole default value, each entry's buffers
// too, from a constant of the program's image (https://github.com/c4milo/colibri/issues/148).
router.init();
```

The compiler builds the route table from the program's context type and this struct ([decisions 122,
127 and 163](decisions/0122-serverroutes-matches-a-method-and-a.md)). The struct names
`error_handler` and `routes`, and may name `middleware`, `trace` and `Values`. The program calls
`router.init()` once, before the first event.

| `server.RouterOptions` field | Default | What it sizes |
| --- | --- | --- |
| `requests` | 32 | Requests the router holds at once; one more gets 503 |
| `response_buffer_bytes` | none: the program names it | Each request's response memory: header and trailer copies, and body bytes the engine holds |
| `request_body_bytes` | none | A function route's whole body, or what a stream route's `on_data` left unread; past it, 413 |
| `request_header_bytes` | none | Each request's header copy for a function route with a body; past it, 431; 0 copies none |

A program names the last three, 0 included ([decision
163](decisions/0163-the-routers-handlers-take-the-programs.md) ruling 9).

| Route entry part | Rule |
| --- | --- |
| Method | `.get` or another of RFC 9110 §9.1's methods, or a token such as `"PATCH"`; CONNECT does not compile |
| Pattern | Segments that are literals, parameters such as `:name`, or `*` as the last; at most `server.constants.limits.path_parameters_max` parameters |
| Function or struct | A function route or a stream route |
| `.path` | A struct with one `[]const u8` field for each parameter, and `rest` for `*` |
| `.query` | `http.QueryParameters`, or a struct whose fields name the query's pairs ([Query](#query)) |
| `.request_body_max` | The most bytes of the request body the route takes, a `u64`; past it, 413 ([decision 178](decisions/0178-a-route-names-the-most-bytes.md)) |
| `.middleware` | This route's chain, after the table's ([Middleware](#middleware)) |

#### Function routes

```zig
/// The path and the query of `/greetings/:name`, which the route names as `.path` and `.query`.
const Name = struct { name: []const u8 };
const Mark = struct { mark: []const u8 = "" };

/// Answers a GET of `/greetings/:name` with a greeting to the name, ended with the query's `mark`.
/// The router decodes the name and the query's pairs, and fills each struct by its field names.
/// The request context lends the two structs during this call.
fn greet_named(_: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    try response.body().print("hello, {s}{s}\n", .{ ctx.path(Name).name, ctx.query(Mark).mark });
    try response.end();
}
```

```zig
/// Sends the POST's content back. The router calls the function once the content ended, and
/// `request.body` reads the whole content, which the request's entry holds. The read never waits.
fn echo(_: *App, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    try response.header("content-type", content_type);
    _ = try request.body.streamRemaining(response.body());
    try response.end();
}
```

A function takes the program's context, the [request context](#request-context), the request and the
response. It gets the whole request in one call ([decision
163](decisions/0163-the-routers-handlers-take-the-programs.md) ruling 4).

- A request with no body gets its call at the head.
- A request with a body gets its call once the body ended, and reads it through `request.body`.
- With `request_header_bytes` 0, each call comes at the head, and a read of a body still to come
  fails with `error.ReadFailed`.
- The router copies a header with a body into the request's entry, because the engine reuses that
  storage.
- A GET that h2 or h3 ends in a later frame takes a copy too.
- A function sees no trailer section: it ends the body, and the call follows.
- The router ends a response the function leaves open.

```zig
fn on_error(_: *App, _: *server.RequestContext, _: *const server.Request, _: anyerror, response: *server.Response) void {
    response.status = .internal_server_error;
}
```

`error_handler` chooses the status after a route returns an error ([decision
127](decisions/0127-the-server-reads-a-requests-query.md) ruling 4). After the head went out, the
router cancels the request instead.

#### Stream routes

From [`examples/server_stream/main.zig`](../examples/server_stream/main.zig), a route that answers gRPC
messages while the body still arrives:

```zig
const Greeter = struct {
    /// What the route holds for one call: the messages it answered, and the bytes of the cut
    /// message it left unread with `keep`.
    pub const State = struct {
        messages: u32 = 0,
        kept: usize = 0,
    };

    /// Runs at the request's head, before any byte of its body arrives. The head goes out with
    /// the first bytes of the body.
    pub fn on_request(_: *App, _: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
        try response.header("content-type", peer.content_type);
    }

    /// Runs at each event of the request's body. It answers each message that a piece holds
    /// whole, and keeps the cut message at the end of the piece: the next `next` gives its bytes
    /// again, joined with the bytes that arrive later. Once the body ended, it ends the response.
    pub fn on_data(_: *App, _: *server.RequestContext, state: *State, body: *server.RequestBodyStream, response: *server.Response) !void {
        // Bounded: each pass takes one piece.
        for (0..pieces_per_event_max) |_| {
            const piece = body.next() orelse break;
            const cut = try answer_whole(state, piece, response);
            state.kept = cut.len;
            body.keep(state.kept);
        }
        if (!body.ended()) return;
        // A body that ends inside a message cuts it short: the last piece held its bytes again.
        if (state.kept > 0) return error.MessageCut;
        // RFC 9113 §8.1: a HEADERS frame after the DATA frames carries the trailer section.
        try response.trailers(&grpc_ok);
    }

    /// Runs once the request is over. A `sent` result says the response went whole.
    pub fn on_finished(app_state: *App, _: *server.RequestContext, state: *State, result: server.Result) void {
        app_state.messages += state.messages;
        app_state.sent += @intFromBool(result == .sent);
    }
};
```

A struct route is a stream ([decision 163](decisions/0163-the-routers-handlers-take-the-programs.md)
ruling 6). Each callback takes the program's context, the request context and a `*State`, or a
`*void` with no `State`. The request's pool entry holds the `State`.

| Callback | Then takes | Runs |
| --- | --- | --- |
| `on_request` | The request and the response | At the head, before the body |
| `on_data` | A `*server.RequestBodyStream` and the response | At each body event, and once more for an end with no bytes |
| `next` | The response | While the response is open and has space, the body open or not |
| `on_finished` | The request's `server.Result` | At the request's `finished` |

`server.RequestBodyStream` has three calls:

1. `next()` returns the next piece with no copy, or null; the piece is valid until the next `next`
   or the end of `on_data`.
2. `keep(len)` leaves the last `len` bytes of the last piece for the next `next`, joined with later
   bytes.
3. `ended()` returns true once `next` returned null at the body's end.

The rules:

- `on_data` calls `next` until it returns null; the router drops what it leaves at the body's end.
- A route never relies on `ended()` at its last piece: over h11 and h3 the end comes later.
- At the end, a `next` after a `keep` gives the kept bytes once more as the last piece.
- Kept bytes and the next event's bytes share `request_body_bytes`; past it, 413.
- Over h2 the stream's window holds `request_body_bytes` until `on_data` reads a byte, and then
  opens to the route's bound. A route that keeps every byte until the end never gets more, so a
  client sends little past the 413.
- A wrapper of a middleware with no buffer cannot serve a stream route, and the router asserts so.
- A read of `request.body` in `on_request` fails with `error.ReadFailed`.
- A route ends its own response; with no `next`, the router ends it after the last `on_data`.
- A route that ended its response at the head gets no `on_data`, so it can refuse a request there.
- With `next`, a call that writes nothing while the body is open waits for more bytes or `writable`.
- With `next`, a route that neither ends nor fills the response after the body's end is cancelled.
- After an error of `on_data` or `next`, `error_handler` gets a request with no method, path or
  headers.
- Decision 110's body deadlines apply, so a route that waits on a quiet client sets its own with
  `set_timeouts`.
- `response.set_timer(after_ns)` sets the request's timer, and the route's `on_timer` runs once
  when it has passed ([decision 192](decisions/0192-a-request-has-one-timer.md)). Its parameters
  are the context, `*server.RequestContext`, `*State` and `*server.Response`.
- The span counts from the instant of the event that the callback handles. A route sees no
  clock, so a route that counts time adds the spans of the timers that passed.
- The router holds a response that waits for its timer: it neither ends nor cancels it after the
  body's end. When `on_timer` returns with no timer set, the router goes on as at the body's end.
- No `on_timer` runs after the response ended, and a route with no `on_timer` gets no call.
- `wake` runs the route's `next` again when something of your program changed ("A route that waits
  for the program", below).

Over h11 the next request follows the body ([decision
160](decisions/0160-the-h11-server-reads-the-rest.md)):

- A route that ended its response at its head reads no more body. The server drops a rest of at
  most 256 KiB, and closes for a longer or chunked one.
- A route whose response ends while the body is open: the server reads up to 256 KiB of the rest,
  then closes.
- A route that ends its response after the body's end keeps the connection.

#### A route that waits for the program

A route can hold its response until your program has what it needs, such as a row of a database or
a change that a live stream reports ([decision
199](decisions/0199-a-program-wakes-a-request-that-waits.md), which the owner has not ruled yet).
From [`examples/colibri_hosted/main.zig`](../examples/colibri_hosted/main.zig):

```zig
pub fn on_request(_: *void, ctx: *server.RequestContext, _: *State, _: *const server.Request, response: *server.Response) !void {
    report.waiting = ctx.handle();
    // The timer holds the response, and bounds the wait.
    response.set_timer(report_wait_ns);
}

/// Runs once the head was read, and again after each `wake`.
pub fn next(_: *void, _: *server.RequestContext, _: *State, response: *server.Response) !void {
    const found = report.row orelse return;
    try response.body().writeAll(found);
    try response.end();
}
```

The program puts the row where the route reads it, and wakes the request:

```zig
report.row = row;
if (!hosted_server.wake(report.waiting)) return error.RequestEnded;
```

- `wake(handle)` returns false once the request ended, so a late wake needs no check of its own. A
  handle never names a later request.
- The route's timer holds the response. With no timer set, the router cancels a response that
  `next` leaves open after the body's end.
- Several calls of `wake` before `next` runs bring one run.
- Call `wake` on the server's thread. A route may call it for another request. A hosted server's
  host calls `turn` after a call that no route made.
- A route with no `next` gets no call.
- `RequestHandle.token()` is the handle as a `u64`, and `from_token` reads it back.
- A program on `server.Engine` calls `router.wake(&engine, handle)`. One with no router calls
  `engine.wake(id)`, and the next `receive` reports the request's `wake`.

#### Answers the router writes

| Case | Status |
| --- | --- |
| No route names the path | 404 |
| No route of the path names the method | 405, with an `allow` field (RFC 9110 §15.5.6) |
| No route of the table names the method | 501 (RFC 9110 §15.6.2) |
| The pool has no free entry | 503 |
| A query lacks a required field | 400 |
| A query has more than `http.constants.limits.query_parameters_max` pairs | 414 |
| A header copy passes `request_header_bytes` | 431 (RFC 6585 §5) |
| A body passes `request_body_bytes` | 413 (RFC 9110 §15.5.14) |
| A Content-Length or a body passes the route's `.request_body_max` | 413 (RFC 9110 §15.5.14), at the head when the Content-Length says so |

None of these calls a route. A head with no space waits for `writable`, and the router cancels one
past `requests`.

#### `match`

A program that dispatches a request itself calls `match` with the method and the path. Its `found`
gives the route's `Route` tag, such as `.@"GET /greetings/:name"`. The router applies the same
rules.

| Rule | Example path | Result |
| --- | --- | --- |
| The method comes first; the query changes nothing | `PURGE /a` with no PURGE route | `not_implemented`: 501 |
| A literal, then a parameter, then `*`, with back-up; table order does not count | `/users/me` beside `/users/:id` | `/users/me` |
| A parameter takes one segment; `*` takes one or more | `/files` against `/files/*` | No match |
| Each route names its own parameters ([decision 129](decisions/0129-a-route-names-its-parameters-and.md)) | `GET /users/:id` and `PUT /users/:user` | Each reads its own name |
| The first whole match that names the method decides ([decision 128](decisions/0128-a-route-tables-walk-backs-up.md)) | `POST /v1/charges/search` | `POST /v1/charges/:charge` |
| A path that matches with no route of its method | `DELETE /greeting` | `method_not_allowed`: 405 |
| HEAD finds GET; the engine sends no content (RFC 9110 §9.3.2) | `HEAD /greeting` | The GET route |
| `OPTIONS *` | A table with no OPTIONS route | `not_implemented`; else `not_found` |
| Each segment is percent-decoded (RFC 3986 §2.1) | `/users/%6De` | `/users/me` |
| A segment that encodes "/", "\\" or NUL (RFC 3986 §7.3) | `/a/%2F` | No match |
| A trailing "/" names its own resource (RFC 3986 §6.2.4) | `/a/` against `/a` | No match |
| A byte outside `pchar`, an empty inner segment, or a dot-segment | `/a//b`, `/a/%2E%2E` | No match |
| A path longer than `server.constants.limits.path_len_max`, query included | | No match |

- A decoded value lives in the router's `PathParameters` until the next request.
- An undecoded value is a slice of the path, valid until the engine call that `Engine.receive`
  lists.
- A route that keeps a value longer copies it into its `State`.

#### Route tables that do not compile

A malformed route table, or one with a conflict, does not compile, and the error names the entry and
the rule.

| Error | Cause |
| --- | --- |
| `route_unreachable` | No request reaches the route, such as `GET /a/:x` beside `GET /a/*` and `GET /a/:x/*` |
| `methods_too_many` | The table names more than `server.constants.limits.route_methods_max` methods, 10 |

The check runs at compile time and adds no cost to `match`.

### Request context

From [`examples/colibri_server/main.zig`](../examples/colibri_server/main.zig):

```zig
const Values = struct {
    /// The number of the request among those the server took, which `Numbered` writes.
    number: u32 = 0,
};

/// A middleware of the route table: it numbers each request in the request's own values. The
/// program's state is one for every request, and the values are one for each.
const Numbered = struct {
    pub fn on_request(state: *App, ctx: *server.RequestContext, _: *const server.Request, _: *server.Response) !server.middleware.Next {
        number(state, ctx);
        return .next;
    }

    /// Gives the request the next number.
    fn number(state: *App, ctx: *server.RequestContext) void {
        state.taken += 1;
        ctx.values(Values).number = state.taken;
    }
};
```

A `server.RequestContext` is the request's own object ([decision
163](decisions/0163-the-routers-handlers-take-the-programs.md)). Each route, struct callback,
middleware hook and `error_handler` of one request gets the same one, after the program's context.
The route table names the values' type as `.Values = Values`.

| Call | Returns | Valid |
| --- | --- | --- |
| `id()` | The request's `server.RequestId` | Always |
| `handle()` | The request's `server.RequestHandle`, which `wake` takes | Always, and after the request |
| `now_ns()` | The instant of the event that the callback handles, on your loop's clock | Always |
| `trace_context()` | The `stdx.trace.Context` of the request's span, or null with none ([Traces](#traces)) | Always |
| `join_trace(text)` | Nothing: it puts the request into the trace that `text` names ([Traces](#traces)) | Before the first `trace_context()` |
| `client_address()` | The client's `server.Address`, or null when the program or its host gave none | While the connection lives |
| `connection_user_data()` | The number that your program gave the connection ([Unix sockets](#unix-sockets)), or null | While the connection lives |
| `values(T)` | A `*T` to the request's values, which start as `.{}` | The whole request |
| `path(P)` | A `*const P` to the route's `.path` | The route's first call alone |
| `query(Q)` | A `*const Q` to the route's `.query` | The route's first call alone |

- Each field of `Values` has a default, or the table does not compile.
- A callback keeps no pointer to the request context after it returns.
- A middleware copies the bytes it keeps into `Values`, and keeps no slice of the request.
- A struct route copies a path or query value it needs later into its `State`.
- A middleware and `error_handler` read no path and no query.
- The program halts with a message on a wrong type for `values`, `path` or `query`.
- The program halts on `path` or `query` outside the route's first call.

#### The client's address

`ctx.client_address()` gives the address and port of the request's client, for a limit of requests
by address or for a log ([decision 200](decisions/0200-a-route-reads-the-clients-address.md), which
the owner has not ruled yet). From
[`examples/colibri_hosted/main.zig`](../examples/colibri_hosted/main.zig):

```zig
greeted = ctx.client_address();
```

- A `.private` or `.attached` server asks the system for the address of each socket that it accepts. A `.hosted`
  server gets it from its host. A program on `server.Engine` gives it to `accept`, and
  `engine.client_address(connection)` gives it back.
- Treat null as a client that you do not know. A limit by address refuses such a request, or
  counts all of them together.
- Over h3 it is the last address that colibri validated. A client that moves keeps its old address
  until it answers at the new one, so a client cannot send requests in the name of another
  address ([RFC 9000 §9.3.1](rfcs/rfc9000.txt)).
- With a proxy in front of the server, it is the proxy's address. Read the client's address from
  the header that the proxy writes, and only when the address is the proxy's.
- `octets[0..len]` holds 4 bytes for IPv4 and 16 for IPv6. A socket bound to `::` can give an IPv4
  client as an IPv4-mapped IPv6 address, `::ffff:192.0.2.7`.
- An IPv6 client often has a whole /64, so a limit by address counts the first 8 bytes.

A test makes a request context with no router:

```zig
fn check_numbered() !void {
    var state: App = .{};
    var values: Values = .{};
    const id: server.RequestId = .{ .connection = .{ .slot = 0, .generation = 0 }, .number = 1 };
    var ctx: server.RequestContext = .init(id, Values, &values);
    Numbered.number(&state, &ctx);
    if (values.number != 1) return error.RequestNotNumbered;
}
```

A test that builds a `server.Request` gives `body` a reader, such as `.fixed(&.{})`, because `body`
has no default.

### Middleware

From [`examples/server_exchange/main.zig`](../examples/server_exchange/main.zig):

```zig
const Brand = struct {
    pub fn on_request(_: *App, _: *server.RequestContext, _: *const server.Request, response: *server.Response) !server.middleware.Next {
        try response.header("server", "colibri");
        return .next;
    }
};
```

```zig
const Counted = struct {
    pub const State = struct {
        writer: std.Io.Writer = undefined,
        inner: *std.Io.Writer = undefined,
        bytes: usize = 0,
    };

    pub fn wrap_response(_: *App, _: *server.RequestContext, state: *State, _: *const server.Request, _: *server.Response, inner: *std.Io.Writer) ?*std.Io.Writer {
        state.* = .{ .writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} }, .inner = inner };
        return &state.writer;
    }

    pub fn finish_response(app_state: *App, _: *server.RequestContext, state: *State) !void {
        app_state.counted += 1;
        app_state.request_body_bytes += state.bytes;
    }

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const state: *State = @alignCast(@fieldParentPtr("writer", writer));
        const written = try state.inner.writeSplat(data, splat);
        state.bytes += written;
        return written;
    }
};
```

A middleware is a struct the router calls before a route ([decision
127](decisions/0127-the-server-reads-a-requests-query.md) ruling 5). The table's chain runs first,
then the route's, as `.{ .get, "/admin", admin, .{ .middleware = .{Auth} } }`. A chain is a tuple,
so `++` joins two.

| Hook | Takes, after the program's context and the request context | Runs |
| --- | --- | --- |
| `on_request` | The request and the response; returns `.next` or `.answered` | At the head, in order |
| `wrap_body` | `*State`, the request and the reader; returns `?*std.Io.Reader` | At the head, after `on_request` |
| `wrap_response` | `*State`, the request, the response and the writer; returns `?*std.Io.Writer` | At the head, after `on_request` |
| `finish_response` | `*State`; returns an error union of `void` | When the route ends a wrapped response, from the route outward |
| `on_finished` | The request's result | At the request's end, in reverse order, for each middleware reached |

- `.answered` means the middleware wrote the response, and the router calls nothing more.
- An error of `on_request` goes to `error_handler`; an error of `finish_response` cancels the
  request.
- No middleware calls the next one.
- A read of `request.body` in `on_request` fails with `error.ReadFailed`.
- A wrap hook that returns null keeps the reader or writer it got.
- A wrapper writes nothing before the route starts the body.
- The router flushes a wrapper with no `finish_response`, then ends the response.
- `write_kept` copies its bytes through the wrapper.
- A middleware declares `finish_response` only beside `wrap_response`.
- Each field of a `State` has a default, from which each request starts.
- A `State` belongs to one middleware, and the [request's values](#request-context) belong to the
  request.

### Query

```zig
const Mark = struct { mark: []const u8 = "" };
```

`request.path` holds the path, and `request.query` the bytes after the first "?", or null ([decision
127](decisions/0127-the-server-reads-a-requests-query.md)). The router fills a route's `.query`
struct by field name before the call, and `ctx.query(Mark)` reads it, as `greet_named` shows.

| `.query` field type | A query with no such pair |
| --- | --- |
| `[]const u8` with no default | 400, with no call |
| `?[]const u8` | null |
| A field with a default | The default |

- A route whose `.query` is `http.QueryParameters` reads pairs by name through
  `ctx.query(http.QueryParameters)`.
- `get` returns the first value of a name.
- The parser follows the WHATWG URL Standard: "&" and the first "=" split, "+" is a space, and each
  part is percent-decoded.
- `http.QueryParameters.read` refuses more than `http.constants.limits.query_parameters_max` pairs,
  32, or a buffer too small.

### Over QUIC

From [`examples/server_exchange/resume.zig`](../examples/server_exchange/resume.zig):

```zig
fn take(_: *anyopaque, address: server.Address, now_ns: u64) ?server.ResumeState {
    _ = now_ns;
    taken += 1;
    const entry = find_or_add(address) orelse return null;
    entry.open += 1;
    // RFC 9959 §3.2: "Only one connection can use a specific set of saved CC parameters".
    if (entry.open > 1) return null;
    return entry.saved;
}
```

The same events and calls serve h3. A program moves datagrams with addresses, and keeps time for
each connection.

| What differs | Over QUIC |
| --- | --- |
| Body bytes | The connection reads the program's bytes in place until `finished`; `sent` comes once the peer acknowledged every byte |
| Time | `deadline_ns` includes loss recovery and acknowledgments; `idle_timeout_ms` ends a peer that sends nothing |
| Congestion | `congestion_controller`: `.bbr`, `.cubic` or `.newreno` ([decisions 133, 136 and 143](decisions/0133-the-congestion-controller-is-cubic-in.md)); BBRv3 draws from the context in `tls` ([decision 175](decisions/0175-colibri-takes-the-programs-stdxcryptocontext-once.md)) |
| Sockets | No `send` and no `close`: a QUIC connection has no socket of its own |
| Address proof | With `retry`, a client proves its address (RFC 9000 §8.1.2) once `retry_from_percent` of the slots are busy ([decision 110](decisions/0110-the-servers-defences-against-denial-of.md)) |
| Logs | `logs` gives each connection a qlog log ([decision 102](decisions/0102-colibri-writes-qlog-when-its-caller.md)) |

`ended` means what it means over TCP. Its `reason` names the deadline or the limit, and `failed`
says the client broke a protocol rule.

`Config.resumes` lets a client's later connection start near an earlier one's rate, by RFC 9959's
Careful Resume ([decision 149](decisions/0149-colibris-quic-connections-may-resume-congestion.md)).
The program keeps a `server.ResumeState` for each client address, and gives the engine a
`server.ResumeProvider` over them.

| Provider call | When | What it gets or returns |
| --- | --- | --- |
| `take` | A connection starts | Returns the host's set, or null |
| `put` | The connection ends | What the connection observed, or null to keep the set |
| `drop` | The connection had to retreat, before `put` | The set goes |

- `put` and `drop` name the address `take` got, after a migration too.
- A connection that moved to another host gives null to `put`.
- A provider gives a set to one open connection of a host at a time (RFC 9959 §3.2).
- A `ResumeState` carries its version and size, so a program may store its bytes.

The client takes the same three calls in `client.Config.resumes`, keyed by the server's address.

## The client

A program that drives a `client.ConnectionPool` itself places a request and a response for each
exchange. From [`examples/client_exchange/main.zig`](../examples/client_exchange/main.zig):

```zig
var get_headers: [1024]u8 = undefined;
var get_body: [greeting.len]u8 = undefined;
var post_body: [note.len]u8 = undefined;
const get: client.Request = .{ .method = "GET", .path = "/greeting" };
var get_response: client.Response align(@alignOf(client.Response)) = .{
    .headers = .{ .buffer = &get_headers },
    .body = &get_body,
};
const post: client.Request = .{
    .method = "POST",
    .path = "/echo",
    .headers = &.{.{ .name = "content-type", .value = content_type }},
    .body = note,
};
var post_response: client.Response align(@alignOf(client.Response)) = .{ .body = &post_body };
```

An exchange is one request with its response, from `request` to its one `finished` event. The
pool carries the exchanges to one origin over QUIC (h3) or TCP (h2 or h11), and tells the program
which transport to open ([decision 120](decisions/0120-a-clients-channel-builds-its-tls.md)).

- Keep the request, the response and each slice they name in place until `finished`, or until
  `cancel` returns ([decision 124](decisions/0124-what-client-gives-a-program-that.md)).
- The client only reads the request, so it may be a `const`.
- Each header in `headers.buffer` takes its name, its value and four bytes.
- Read a header with `headers.get(name)`, the first value or null, and each line with
  `headers.iterator()`.
- `trailers` holds the response's trailers the same way, such as `trailers.get("grpc-status")`.
- An empty buffer drops its section; a section that does not fit ends the exchange `too_large`.
- Send request trailers in `Request.trailers` ([decision
  152](decisions/0152-clientresponse-holds-its-headers-and-trailers.md)); they go after the whole
  body.
- With a buffer in `Response.trailers`, the client sends `te: trailers`, unless the request names
  TE.
- `request` returns `error.InvalidTrailer` for a forbidden or invalid trailer.
- Over h3, a request whose header and trailer sections do not fit together ends `invalid`.

The pool and the memory for its TCP connections and exchanges are the program's too:

```zig
var pool: client.ConnectionPool(.{}) align(@alignOf(client.ConnectionPool(.{}))) = undefined;
// The memory the pool holds its TCP connections and its exchanges in, whose size the counts in
// `client.Config` give (decision 125).
var pool_memory: [client.ConnectionPool(.{}).memory_bytes(.{})]u8 align(client.ConnectionPool(.{}).memory_alignment) = undefined;
```

`ConnectionPool.memory_bytes(counts)` is pure, so it sizes a static array or a run-time mapping
([decision 125](decisions/0125-clientpool-holds-several-tcp-connections-to.md)). A program that
never speaks h3 holds a pool with no QUIC state. From
[`tools/consumer/main.zig`](../tools/consumer/main.zig):

```zig
// The pool speaks h2 over TCP alone, so it holds no QUIC state (decision 124).
const ConnectionPool = client_module.ConnectionPool(.{ .quic = false });
var asked: ConnectionPool align(@alignOf(ConnectionPool)) = undefined;
```

[The memory table](performance.md#memory-per-connection) gives both sizes. That pool has no
`start_quic`, and its `init` takes `null` for the receive pool.

### Start the pool

From [`examples/client_exchange/main.zig`](../examples/client_exchange/main.zig):

```zig
// One configuration serves both transports. Its TLS value names no protocol: the pool
// offers h3 over QUIC, and h2 then http/1.1 over TCP, as `protocols` allows them. A pool opens
// TCP first by default, and `.prefer = .quic` makes it open QUIC first.
client_config = .{
    // The CPU features the pool's decoders run on: the context's, which the program detected
    // once. colibri never asks the CPU (decision 169).
    .cpu_features = crypto.features,
    // Every value the pool draws, and every draw of its TLS sessions, comes from the
    // context's source.
    .tls = .{ .trust = .{ .web_pki = .{ .anchors = anchors, .server_name = origin } }, .crypto = crypto },
    .authority = origin,
    .protocols = .{ .prefer = .quic },
};
// The pool takes what DNS knows as values: the server's addresses and its port.
const known: client.Destination = .{ .addresses = &server_addresses, .port = server_port };
// `init` builds the TLS configuration of each transport inside the pool, which stays in
// place from here on. It keeps the pool's TCP connections and its exchanges in `pool_memory`,
// which `.{}`, the default counts, sizes. The receive pool is what makes the pool offer QUIC.
try pool.init(&pool_memory, &client_config, &known, receive_pool.storage());
// `request` only takes a request and its response. The pool asks for a transport, and
// sends the request over the first connection that completes its handshake, so a program asks
// at once and never waits.
_ = try pool.request(&get, &get_response);
_ = try pool.request(&post, &post_response);
```

`init` copies the `client.Config`, so the program may change or free it after `init` returns. The
fields:

| Field | Default | What it sets |
| --- | --- | --- |
| `cpu_features` | none | What `CpuFeatures.detect()` found once; colibri never asks the CPU ([decision 169](decisions/0169-a-configuration-holds-the-programs-cpu.md)). |
| `authority` | none | `:authority` in h2 and h3, Host in h11. |
| `tls` | `null` | One `tls.Client` for TCP and QUIC, with an empty `alpn`; `null` runs cleartext over TCP alone. |
| `protocols` | h11, h2, h3 on | The versions offered through ALPN; TCP opens only while h11 or h2 is on ([decision 117](decisions/0117-a-program-names-no-http-version.md)). |
| `protocols.prefer` | `.tcp` | The transport that opens first; `.quic` opens QUIC first. |
| `fallback_delay_ns` | 250 ms | Under `.prefer = .quic`, how long QUIC's handshake runs before TCP opens beside it. |
| `quic_unadvertised` | `true` | Whether QUIC may open with no HTTPS record or Alt-Svc that names h3. |
| `tcp_connections` | 1 | TCP connections held, at most 64. |
| `requests` | 16 | Exchanges held at once, at most 1,024. |
| `connection_requests` | 16 | Requests one connection holds at once, at most 100: its streams over h2 and h3 ([decision 186](decisions/0186-a-pool-names-the-requests-of-each-connection.md)). |
| `codings` and the decoder pools | none | Content codings offered and their decoders ([decision 101](decisions/0101-the-client-and-server-code-content.md)). |
| `timeouts.connect_ns` | 10 s | How long a TCP connect may take; your loop applies it, as `colibri.Client` does. |
| `timeouts.handshake_ns` | 10 s | How long the TLS handshake of a TCP connection may take ([decision 204](decisions/0204-a-client-bounds-the-tls-handshake.md)). |
| `timeouts.read_ns` | 60 s | The read timeout: the longest wait for the next byte of a TCP connection while a request is open ([decisions 206](decisions/0206-a-client-has-a-read-timeout.md) and [214](decisions/0214-the-read-timeout-of-a-client-is-on.md)). |
| `timeouts.drop_ns` | 50 ms | How long an h11 connection drops a cancelled response ([decision 146](decisions/0146-an-h11-client-bounds-the-drop.md)). |
| `idle_timeout_ms` | 30 s | QUIC's idle timeout. |
| `congestion_controller` | `.bbr` | QUIC's controller: `.bbr`, `.cubic` or `.newreno` ([decision 133](decisions/0133-the-congestion-controller-is-cubic-in.md)). |
| `ecn` | `false` | Whether the program reads and sets each datagram's ECN codepoint. |

- QUIC is offered only with a receive pool, a `tls` value and `protocols.h3`.
- Size the receive pool, `client.ReceivePool(.{ .capacity = n })`, to the longest response.
- `init` builds TLS state inside the pool, so do not move the pool after `init`.
- Call `init` again only with no open transport and no exchange.

`init` returns these errors:

- `error.NoVersion`: the configuration offers neither transport.
- `error.VersionUnavailable`: h3 is on, and the pool holds no QUIC.
- `error.TooManyAnchors`, `error.TooManySuites` or `error.SuitesUnavailable`: the TLS value names
  more than a TLS configuration holds.

### Each turn

```zig
fn client_turn() !void {
    const now_ns = link.now_ns(.client);
    try read_datagrams(now_ns);
    try drain(now_ns);
    // Both sockets are read, so an answer that arrived is not late. The reads after `on_instant`
    // count the end of the fallback delay, and report what changed.
    pool.on_instant(now_ns);
    try drain(now_ns);
    for (0..datagrams_per_turn_max) |_| {
        const sent = pool.send_datagram(&datagram_output, now_ns) orelse break;
        try datagram_link.send(.client, sent.bytes);
    }
    try drain(now_ns);
}
```

`link` and `datagram_link` stand in for the program's TCP and UDP sockets. Pass each datagram
with the address it came from; the pool consumes it whole:

```zig
// A connection takes a datagram only from the address its server answers from.
var rest: client.Input = .{ .datagram = .{ .bytes = datagram, .from = server_address } };
for (0..receive_calls_max) |_| {
    const received = pool.receive(rest, now_ns);
    if (received.consumed > 0) rest = .none;
    const event = received.event orelse {
        if (received.consumed == 0) break;
        continue;
    };
    try report(event, now_ns);
}
```

Pass the TCP bytes until the pool consumes nothing and reports nothing:

```zig
fn drain(now_ns: u64) !void {
    const input = try link.receive(.client);
    var consumed: usize = 0;
    for (0..receive_calls_max) |_| {
        const held = input[consumed..];
        const tcp = connections.get(.tcp);
        const read: client.Input = if (held.len > 0) .{ .stream = .{ .connection = tcp, .bytes = held } } else .none;
        const received = pool.receive(read, now_ns);
        consumed += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try report(event, now_ns);
        // The bytes the closed socket read are its connection's, which is over: they are dropped.
        if (event == .close and transport_of(event.close) == .tcp) consumed = input.len;
    }
    // What an event carried points into the queue, so the queue is consumed only now.
    link.consume(.client, consumed);
}
```

- Pass every byte you still hold, or `.none` when you hold none.
- The pool may consume fewer bytes than given; pass the rest again on the next call.
- Read the pool again after each send, each event and each `on_instant`.

The loop bound comes from the pool:

```zig
const receive_calls_max = (link_module.queue_len_max + 1) * (client.ConnectionPool(.{}).receive_events_without_input_max(.{}) + 1);
```

| Name | What it bounds |
| --- | --- |
| `client.constants.limits.stream_input_len_min` | The fewest TCP bytes to hold, so `receive` can take an h11 head, an h2 frame or a TLS record whole. |
| `client.constants.limits.stream_output_len_min` | The smallest `output` for `send_stream`: the largest TLS record. |
| `ConnectionPool.receive_events_without_input_max(counts)` | The most `receive` calls in a row that report an event and take no byte. |

### Events

```zig
fn report(event: client.Event, now_ns: u64) !void {
    switch (event) {
        .open => |open| try open_transport(open, now_ns),
        // The TCP connection has bytes to send, which the program writes into its socket.
        .send => |connection| try send_bytes(connection, now_ns),
        // The connection is over, and the pool reads and writes nothing more on it: the
        // program closes the socket. Over TCP `send_stream` wrote everything first, the TLS
        // close_notify too. The pool has wiped the session's secrets.
        .close => |connection| closes.getPtr(transport_of(connection)).* += 1,
        .connected => |connected| {
            std.debug.print("client: connected over {s}\n", .{@tagName(connected.protocol)});
            spoken = connected.protocol;
        },
        .finished => |ended| {
            // The event names the request and the response, whose memory is the program's again.
            std.debug.print("client: {s}: {s}, {d}\n", .{
                ended.request.path, @tagName(ended.response.result), ended.response.status,
            });
            finished += 1;
            // Every exchange has ended, so the client shuts the pool down.
            if (finished == requests_count) pool.shutdown();
        },
        .ticket => |connection| take_ticket(connection),
        // No body of the program goes in pieces (decision 153).
        .body_taken, .headers, .body => return error.ExchangeWrong,
        // The shut-down pool is over: every exchange ended and every transport closed.
        .closed => pool_closed = true,
    }
}
```

| Event | What the program does |
| --- | --- |
| `open` | Open a UDP flow or connect a TCP socket to `open.to`, then call `start_quic` or `start_tcp` with `open.connection`. Call `start_tcp` only after the connect succeeded, and `transport_closed` if it failed. |
| `send` | Call `send_stream` for the connection until a call leaves space in its output. |
| `connected` | Nothing: it names the connection that takes the exchanges and its version. |
| `ticket` | Call `take_ticket`, and offer the ticket in the last argument of a later start. |
| `close` | Close the socket, and drop the bytes it read that you still hold. |
| `finished` | Read the response; its memory and the request's are yours again. |
| `closed` | Nothing: after `shutdown`, every exchange ended and every transport closed. |
| `headers`, `body`, `body_taken` | Only a [streamed exchange](#streamed-bodies) reports them. |

Before it waits, a program asks `has_unreported_end`, and calls `receive` again when the answer is true. A
send can refuse a request, such as one with a header that HTTP does not allow, or finish an empty last
piece, and write no byte. A TLS alert can end a connection while the server keeps the socket open. No more
input then comes to report these ends. `colibri.Client` does this itself.

- Each connection event names a `client.ConnectionHandle`, which its `open` named first.
- Keep `open.to`'s `scope_id` in the socket address's `sin6_scope_id` for a link-local IPv6
  address.
- Set `TCP_NODELAY` on each TCP socket, so a small request leaves at once.
- Under `.prefer = .tcp`, QUIC opens once TCP fails; under `.quic`, TCP opens when QUIC fails or
  `fallback_delay_ns` passes.
- The first connection whose handshake completes takes the exchanges.

Start each transport an `open` names. Its TLS session draws from the source of the context in
`tls` ([decision 175](decisions/0175-colibri-takes-the-programs-stdxcryptocontext-once.md)):

```zig
fn open_transport(open: client.Open, now_ns: u64) !void {
    std.debug.print("client: open {s}\n", .{@tagName(open.transport)});
    opens.getPtr(open.transport).* += 1;
    connections.set(open.transport, open.connection);
    // A start the TLS stack refuses ends the attempt, which the pool reports.
    switch (open.transport) {
        // The UDP socket needs no connect.
        .quic => pool.start_quic(now_seconds, now_ns, null) catch {},
        .tcp => {
            // The link stands where the socket would be: the server's listener accepts the
            // socket the program connects.
            try peer.accept();
            pool.start_tcp(open.connection, now_seconds, null) catch {};
        },
    }
}
```

Write a TCP connection's bytes on `send`:

```zig
fn send_bytes(connection: client.ConnectionHandle, now_ns: u64) !void {
    for (0..send_stream_calls_max) |_| {
        const written = pool.send_stream(connection, &output, now_ns);
        try link.send(.client, output[0..written]);
        if (written < output.len) return;
    }
    return error.ExchangeWrong;
}
```

A program that opens no later connection wipes each ticket:

```zig
fn take_ticket(connection: client.ConnectionHandle) void {
    const ticket = pool.take_ticket(connection) orelse return;
    var held = ticket;
    held.wipe();
    tickets += 1;
}
```

### Results

```zig
fn arrived(response: *const client.Response, status: client.Status, content: []const u8) bool {
    if (response.result != .response or response.status != status) return false;
    return std.mem.eql(u8, response.body_received(), content);
}
```

The response's `result`, a `client.Result`, says how the exchange ended:

| Result | What it means |
| --- | --- |
| `response` | The final response arrived whole: `status`, `body_received()`, `headers` and `trailers`. |
| `refused` | The server processed none of the request, so you may send it on another connection. |
| `reset` | The server reset the stream; `error_code` names why. |
| `closed` | The connection ended before the response was whole; the server may have processed the request. |
| `malformed` | colibri refused the response under the protocol's rules, or a content coding was corrupt. |
| `invalid` | The protocol refuses to send the request. |
| `too_large` | The body, the headers or the trailers did not fit their buffer. |

- Read `status`, a `client.Status`, only when `result` is `response` or `too_large`
  ([decision 158](decisions/0158-colibris-public-api-follows-tigerstyle-first.md) ruling 5).
- A code outside 100-599 reads as `.server_error` from `status.class()`; `@intFromEnum(status)`
  gives the raw code.
- A Content-Length larger than `body` ends the exchange at its head, and over h11 the connection
  too.
- Read `handshake_alert` when no connection took the request. `result` is then `refused`, or `closed`
  if an earlier connection closed after the pool sent the request on it. `handshake_alert` names the
  alert that ended the TLS handshake over TCP, and its `origin` says which side sent it.
- `handshake_alert` is null when no alert ended the handshake, when no connection reached the server,
  and over QUIC. It is also null for an alert after the handshake, such as a server's refusal of the
  client's certificate.
- To print the alert's `description`, call `std.enums.tagName`, which returns null for a description
  that has no name. `@tagName` and `{t}` halt on such a description, and any server can send one.
- Anyone on the path can send a false alert. Never connect with weaker settings because of one.
- Read `tcp_connected` to tell a TLS problem from a server that accepts no connection. Over TLS, a
  request that ends `refused` has one of these causes:
  - `tcp_connected` is false: no TCP connect succeeded.
  - `tcp_connected` is true, with a `handshake_alert`: the alert ended the handshake.
  - `tcp_connected` is true, with no alert: the handshake ended without one, or the server refused the
    request after it. A `connected` event tells the two apart.
- `tcp_connected` is about the last attempt for the request. One successful connect is enough. A
  request that QUIC carried has false.

Call `transport_closed` for a socket that fails to connect, or once you read the peer's close. Call
`transport_failed` when a send or a receive ends with an error, or when you close the socket yourself. A response with no
stated length is then not complete (RFC 9112 §8).

```zig
fn connect_refused() !void {
    const now_ns = link.now_ns(.client);
    // The pools to one origin share its configuration. With no receive pool this one offers
    // TCP alone.
    const known: client.Destination = .{ .addresses = &server_addresses, .port = server_port };
    try refused_pool.init(&refused_memory, &client_config, &known, null);
    _ = try refused_pool.request(&refused_get, &refused_get_response);
    for (0..receive_calls_max) |_| {
        const received = refused_pool.receive(.none, now_ns);
        switch (received.event orelse return error.ExchangeWrong) {
            // The connect failed, so the transport closed before its connection started.
            .open => |open| refused_pool.transport_closed(open.connection),
            .finished => refused_pool.shutdown(),
            .closed => return,
            .send, .close, .connected, .ticket, .body_taken, .headers, .body => return error.ExchangeWrong,
        }
    }
    return error.ExchangeWrong;
}
```

With no transport left, the exchange ends `refused`. The pool moves a refused exchange to another
connection, and sends an idempotent request once more when its connection closed before any response
arrived ([decision 124](decisions/0124-what-client-gives-a-program-that.md)). A request goes out
twice at most (`client.constants.limits.moves_max`), and any other method ends `closed` for you to
decide.

- When a moved exchange asks for a second socket you do not open, call `transport_closed` with
  the handle that `open` named.

### Time and cancel

```zig
fn sleep_ns() u64 {
    var wait_ns: u64 = wait_ns_max;
    if (pool.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.client));
    }
    if (peer.deadline_ns()) |deadline_ns| {
        wait_ns = @min(wait_ns, deadline_ns -| link.now_ns(.server));
    }
    // A wait of 0 would poll, so the shortest sleep is one nanosecond.
    return @max(wait_ns, 1);
}
```

`deadline_ns` names the instant the pool next needs `on_instant`. The pool's limits are
`timeouts.handshake_ns`, `timeouts.read_ns`, `timeouts.drop_ns` and QUIC's idle timeout. Your loop applies
`timeouts.connect_ns`. No deadline bounds a whole exchange, so set your own limit on each one and
call `cancel` when it passes.

- `timeouts.read_ns` closes a connection whose server sends nothing for that long, 60 s by default.
  A server can answer late or send an event once an hour and be healthy. For such a server, set a longer
  limit, or null for none. The pool sends a GET
  or another idempotent request once more on a new connection when no byte of its answer arrived. Such
  a request can take two limits. A limit shorter than the time that a slow network needs to take the
  bytes in the system's send buffer ends a healthy upload.
- With `read_ns`, read what your sockets hold before you call `on_instant`. Then a loop that wakes late
  does not end a connection whose answer has arrived. After a `close`, close the socket when its peer
  takes none of the last bytes for the limit. `colibri.Client` does both.
- `cancel(id, now_ns)` ends an exchange with no `finished` event; h2 and h3 reset its stream.
- h11 reads and drops the rest of a cancelled response ([decision
  146](decisions/0146-an-h11-client-bounds-the-drop.md)).
- The h11 connection fails instead on a close-delimited response, past
  `client.constants.limits.drop_len_max` (256 KiB), or when `drop_ns` runs out.

### Several TCP connections

From [`examples/client_pool/main.zig`](../examples/client_pool/main.zig), a pool of four h11 connections:

```zig
const ConnectionPool = client.ConnectionPool(.{ .quic = false });
const tcp_connections: u16 = link_module.streams_max;
var pool: ConnectionPool align(@alignOf(ConnectionPool)) = undefined;
var pool_memory: [ConnectionPool.memory_bytes(.{ .tcp_connections = tcp_connections })]u8 align(ConnectionPool.memory_alignment) = undefined;
var client_config: client.Config align(@alignOf(client.Config)) = undefined;
```

```zig
client_config = .{
    .authority = origin,
    .protocols = .{ .h2 = false, .h3 = false },
    .tcp_connections = tcp_connections,
    // The CPU features the pool's decoders run on. The program asks its CPU once, here, and
    // colibri never asks it (decision 169).
    .cpu_features = .detect(),
};
```

Keep one socket for each slot that `open.connection.slot` names, and read each with its handle:

```zig
fn drain(slot: u32, now_ns: u64) !void {
    const socket = sockets[slot];
    const input = link.queue(slot, .client);
    var consumed: usize = 0;
    for (0..receive_calls_max) |_| {
        const held = input[consumed..];
        // An event may close this socket, or open another in its slot: its bytes then go to no
        // connection.
        const current = socket != null and std.meta.eql(sockets[slot], socket);
        const read: client.Input = if (current and held.len > 0) .{ .stream = .{ .connection = socket.?, .bytes = held } } else .none;
        const received = pool.receive(read, now_ns);
        consumed += received.consumed;
        const event = received.event orelse {
            if (received.consumed == 0) break;
            continue;
        };
        try report(event, now_ns);
    }
    // A socket closed during the read dropped its bytes with it.
    if (socket != null and std.meta.eql(sockets[slot], socket)) link.consume(slot, .client, consumed);
}
```

An h11 pool opens another connection when an exchange waits and no open connection has space. An
h2 pool opens no second connection (RFC 9113 §9.1). Give a later DNS answer with `set_destination`:

```zig
// A later DNS answer names another address. Each connection that opens from now on goes
// to it, and each open connection keeps its exchanges.
pool.set_destination(&.{ .addresses = &second_addresses, .port = server_port });
```

- Keep `addresses` in place until the next `set_destination` or `init`.
- The port stays the origin's, and the pool keeps the h3 alternative it learned unless the new
  values name one.

### Streamed bodies

From [`examples/client_stream/main.zig`](../examples/client_stream/main.zig), a gRPC-shaped call streamed both
ways over h2 in cleartext:

```zig
const call: client.Request = .{
    .method = "POST",
    .path = peer.path,
    .headers = &.{.{ .name = "content-type", .value = peer.content_type }},
    .streamed = .{ .request = true, .response = true },
    .trailers = &.{.{ .name = peer.count_trailer, .value = peer.count_value }},
};
var piece: [piece_len]u8 = undefined;
var header_buffer: [section_len]u8 = undefined;
var trailer_buffer: [section_len]u8 = undefined;
var response: client.Response align(@alignOf(client.Response)) = .{
    .body = &piece,
    .headers = .{ .buffer = &header_buffer },
    .trailers = .{ .buffer = &trailer_buffer },
};
```

The pool copies no piece of either body ([decision 153](decisions/0153-a-client-that-runs-on-a.md)).
A streamed request has an empty `body`, and the response's `body` holds one piece at a time.
`client.Streamed` has three fields:

- `request`: the request body goes out through `write_body`.
- `response`: the response body comes in through `body` events.
- `request_len`: the body's length when known, sent as Content-Length; without it h11 sends chunks.

Hand each request piece with `write_body`:

```zig
fn hand_next() !void {
    if (handed == payloads.len or taken < handed) return;
    if (received_len < end_of(handed)) return;
    const end: client.PieceEnd = if (handed + 1 == payloads.len) .last else .more;
    // The pool copies none of the message: `chat` stays in place until its `body_taken`.
    try pool.write_body(call_id, chat[end_of(handed)..end_of(handed + 1)], end);
    handed += 1;
}
```

- Keep each piece in place until its `body_taken` event.
- Hand the next piece only after `body_taken`: the pool holds one piece of an exchange.
- Over h3, `body_taken` comes when the server acknowledged the piece.

`write_body` returns a `client.WriteBodyError`:

- `UnknownRequest`: the pool holds no exchange with that id.
- `PieceHeld`: the pool has not taken the last piece.
- `BodyEnded`: an earlier piece ended the body.
- `BodyStopped`: the exchange ended, or an h3 server sent STOP_SENDING; the exchange still
  finishes.
- `TunnelNotOpen`: the request asked the WebSocket upgrade, and its `headers` event has not
  come.

```zig
// The response's status and headers arrived, before any of its body.
.headers => |id| try on_headers(id),
// The connection reads the message no more: its memory is the program's again.
.body_taken => |id| {
    if (id != call_id) return error.ExchangeWrong;
    taken += 1;
    try hand_next();
},
// `body` holds a piece of the response, which `on_piece` copies out and releases.
.body => |held| try on_piece(held),
```

```zig
fn on_piece(held: client.Event.Piece) !void {
    if (held.id != call_id or !received_headers) return error.ExchangeWrong;
    if (received_len + held.len > received.len) return error.ExchangeWrong;
    @memcpy(received[received_len..][0..held.len], response.body[0..held.len]);
    received_len += held.len;
    pool.release_body(held.id);
    try hand_next();
}
```

Three events carry a streamed response:

- `headers`: the status and headers are in the `Response`, before the first piece.
- `body`: `body[0..len]` holds the next piece; give it back with `release_body(id)`.
- `finished`: comes after you release the last piece, with the trailers in `Response.trailers`.

Release each piece soon; a piece you hold stops its stream ([decision
49](decisions/0049-colibri-auto-tunes-its-flow-control.md)). Over h11 and h2 a held piece stops the
whole connection.

```zig
fn on_finished(ended: client.Finished) !void {
    if (ended.response.result != .response) return error.ExchangeWrong;
    const status = ended.response.trailers.get("grpc-status") orelse return error.ExchangeWrong;
    if (!std.mem.eql(u8, status, "0")) return error.ExchangeWrong;
    finished = true;
    pool.shutdown();
}
```

- You may call `release_body` while you read the pool's events.
- Over h2 and h3 the request body may go on after the response's head; over h11 a response that ends
  first ends the connection ([decision 124](decisions/0124-what-client-gives-a-program-that.md)
  ruling 2).
- The pool moves a streamed exchange only before its first `body_taken` and its `headers`; after
  that a refused exchange ends `closed`.
- `cancel` gives back the request piece and the response piece at once.
- Release each piece and pass the rest of the input before `transport_closed`. Read the transport of a connection
  only while `holds_body(connection)` is false, and its close then comes after the last piece.
- The client offers no content coding for a streamed response.
- Each `release_body` starts a new run of `receive_events_without_input_max`.

#### Bodies in pieces on `colibri.Client`

`colibri.Client` reads the pool's events itself, and calls your handler for each one ([decision
208](decisions/0208-a-client-sends-and-reads-a-body-in-pieces.md)):

| Function of the handler | When it runs | Needed for |
| --- | --- | --- |
| `on_headers(handler, *Client, client.RequestId)` | The status and headers arrived | Optional |
| `on_body(handler, *Client, client.Event.Piece)` | `Response.body` holds the next piece | `streamed.response` |
| `on_body_taken(handler, *Client, client.RequestId)` | The memory of your last piece is yours again | `streamed.request` |

Call `write_body(id, piece, end)` and `release_body(id)` on the client, from a handler or between two turns.
The rules above for each piece are the same.

- `request` halts when the handler lacks the function that the request needs.
- Release each piece soon. While you hold one over h11 or h2, its connection reads nothing, so the client does not see
  the server's close. A `fetch` that shares the connection then waits until you release the piece.
- `shutdown` waits for an open exchange. Send its last piece, or call `cancel(id)`.
- `timeouts.read_ns`, 60 s by default, does not run while an open exchange waits for your next piece. It runs after
  your last piece, and while another request on the same connection waits for the server. If the server can then be
  silent for longer, set a longer limit, or null for none.

## WebSocket

WebSocket (RFC 6455) starts as an HTTP/1.1 GET that asks the upgrade. After the server's 101
(Switching Protocols) the connection is a tunnel, and HTTP frames none of its bytes ([decision
191](decisions/0191-websocket-over-an-http11-upgrade.md)). Three modules share the work:

| Module | What it does |
| --- | --- |
| `server` | Reports `Request.websocket`, takes the status 101, and gives the tunnel's bytes as the request's body |
| `client` | Sends a request that sets `websocket`, reports the 101 as its `headers` event, and carries the tunnel's bytes as the two bodies |
| `websocket` | The fields of the handshake, `permessage-deflate` (RFC 7692), and the frames: `websocket.Connection` |

`websocket` does no I/O, as each protocol module. Your program holds one `websocket.Connection`
for each tunnel, passes it the bytes that arrive, and sends the frames that it writes.
[`examples/websocket`](../examples/websocket) is an echo with both ends: the route in `echo.zig`
and the client in `client.zig`.

- The upgrade is h11's. Over h2 and h3 a request never asks it, and colibri does not build RFC
  8441's extended CONNECT ([decision 19](decisions/0019-extended-connect-no.md)).
- One tunnel takes one connection, until the connection closes.
- No deadline runs on a tunnel that waits, in the server or in a pool. The server's send
  deadline and a pool's `read_ns` still bound bytes that the peer does not read, and `read_ns`
  bounds the wait for the upgrade's answer. A program bounds a tunnel's silence
  with a Ping.
- While a tunnel's response waits for `writable`, the server's engine consumes none of the
  tunnel's bytes. A program passes them again after the `writable`, as it passes any bytes that
  the engine did not consume ([decision
  196](decisions/0196-a-tunnel-whose-response-waits-reads-no-byte.md)).

### Answer the upgrade

A stream route answers the handshake in `on_request`. `websocket.handshake.read_request` holds the
request to RFC 6455 §4.2.1, and `accept_of` gives the Sec-WebSocket-Accept of its key. The server
writes `upgrade: websocket` and `connection: Upgrade` itself.

```zig
// RFC 6455 §4.2.1: the key and the version of the handshake.
const opening = websocket.handshake.read_request(request.headers) catch |failure| {
    response.status = websocket.handshake.status_of(failure);
    // RFC 6455 §4.2.2 item 4: the answer to another version names the one the server speaks.
    if (failure == error.VersionUnsupported) try response.header(websocket.handshake.names.version, websocket.handshake.version);
    return response.end();
};
// RFC 7692 §5: the first offer of the extension that colibri takes, or none.
const agreed = websocket.deflate.accept(request.headers);
// The server adds `upgrade: websocket` and `connection: Upgrade` to a 101 itself, and
// `header` copies each value.
response.status = .switching_protocols;
try response.header(websocket.handshake.names.accept, &websocket.handshake.accept_of(opening.key));
if (agreed) |extension| {
    var value: [websocket.deflate.response_len_max]u8 = undefined;
    try response.header(websocket.handshake.names.extensions, try websocket.deflate.write_response(extension, &value));
}
state.connection.init(.{
    .role = .server,
    .message_len_max = message_len_max,
    .deflate = agreed,
    .decoders = if (agreed != null) app.decoders.storage() else null,
    .cpu_features = app.cpu_features,
});
```

- Read `request.websocket` first. A 101 to a request that did not ask the upgrade is refused.
- A route that names subprotocols reads the client's list with `websocket.handshake.protocols`,
  and adds the one it selects as Sec-WebSocket-Protocol.
- A program that calls the engine passes the status 101 to `respond`. The tunnel's bytes are then
  the request's `body` events, and `write_body` writes the program's.
- A function route ends its response when it returns, so its 101 opens the tunnel and closes it.
  Use a stream route.
- The route's `State` holds the connection for as long as the tunnel.
- `message_len_max` bounds one message after decompression. The payload of a compressed
  message's frames holds that many bytes and zlib's margin for bytes that do not compress, about
  14% more. A longer one fails the connection with the status code 1009. The payload's bound
  holds at each frame's header, before a byte of the payload is read.

### Read the frames

`on_data` runs at each piece of the tunnel's bytes. `receive` unmasks a payload in place, so the
route copies each piece into memory of its own, and passes it from there. Each call reads one
event at most.

```zig
const received = state.connection.receive(state.input[offset..state.input_len], &decoded) catch {
    // The client's bytes broke a rule of RFC 6455 or RFC 7692, which `connection.failure`
    // names. The Close frame with the rule's status code waits unsent, and the connection
    // reads nothing more.
    state.failed = true;
    offset = state.input_len;
    break;
};
offset += received.consumed;
const event = received.event orelse {
    if (received.consumed == 0) break;
    continue;
};
try take_event(app, state, event, response);
```

- Present again only the bytes that the call did not consume. `receive` reads a frame's header,
  and a control frame, only once all their bytes are there: 14 bytes and 125 more at most.
- A compressed message is decompressed into `decoded`, one piece for each call.
- A message comes as `message`, then `data` events, then `end`. A `data` slice is valid until
  the next call.

```zig
switch (event) {
    .message => |kind| {
        state.kind = kind;
        state.message_len = 0;
    },
    // The bytes are valid until the next `receive`, so the route copies them. The
    // connection gives `message_len_max` bytes of one message at most.
    .data => |bytes| {
        @memcpy(state.message[state.message_len..][0..bytes.len], bytes);
        state.message_len += bytes.len;
    },
    .end => try echo(app, state, response),
    // The connection now holds an unsent Pong, which `write_unsent_frames` writes.
    .ping => {},
    .pong => |payload| app.pongs += @intFromBool(std.mem.eql(u8, payload, ping_payload)),
    // The Close frame that answers this one waits unsent, and the connection reads
    // nothing after it.
    .close => |close| app.close_code = close.code,
}
```

### Write the frames

`write_data` writes one frame of a message into your buffer, with as many bytes of the payload as
the buffer holds. Call it again with the rest until `Sent.ended`. The route then writes the frame
to its response and flushes it.

```zig
for (0..frames_per_message_max) |_| {
    const sent = try state.connection.write_data(&frame, rest, .{ .kind = state.kind, .encoder = encoder });
    try write(response, frame[0..sent.written]);
    rest = rest[sent.consumed..];
    if (sent.ended) break;
} else return error.WorkUnfinished;
```

- With `.last = false` a call does not end the message, so a program writes a message whose
  length it does not know yet.
- With an `encoder` the message goes compressed. Only a connection whose handshake agreed the
  extension takes one. Each side chooses for each message.
- An encoder holds bytes, so a call may take the whole payload and not end the message. Call
  again with no payload.
- One encoder writes one message at a time. A route that writes each message whole in one
  callback shares one encoder among the connections of its loop.
- The decoders come from a `websocket.deflate.Pool`, which you place and `init` once. One pool
  serves many connections: a connection takes a decoder only while it reads a compressed message.
- A text message's bytes are your UTF-8. `receive` checks the peer's.

The connection can hold two frames of its own unsent: the Pong of a Ping, and the Close frame
that answers the peer's or names a failure. `has_unsent_frames()` says whether it holds one.
Write them after each read:

```zig
for (0..unsent_frames_max) |_| {
    if (!state.connection.has_unsent_frames()) return;
    const written = state.connection.write_pending(&frame, null);
    try write(response, frame[0..written]);
}
```

### Read a piece where the server gives it

`receive` writes its input, so a route copies each piece before it passes it. Four more calls
let a route read a piece where the server gives it, and copy each byte of a message once
([decision 194](decisions/0194-a-websocket-connection-reads-an-input-it-does-not-write.md)).

- `receive_into(input, output)` gives the events of `receive` from an input that it does not
  write. It unmasks a message's bytes into `output`, as many as `output` holds, and a `data`
  event is a slice of `output`. Present again the bytes that a call did not consume: the route
  keeps the start of a header or of a control frame that a piece's end cut, 139 bytes at most.
- `message_len()` states, at the `message` event, the length of a message of one frame with no
  compression. A route that echoes such a message puts its bytes after the place of the echo's
  header, in the memory that it sends.
- `peek_message(input)` names the message at the start of `input` when one frame holds it whole
  there. `take_message(input, message, output)` then unmasks it into `output`, with no event.
  Null from `peek_message` is no failure: call `receive_into`, which reads each other frame.
- `write_data_header(output, payload_len, data)` writes the header of one data frame alone, for
  a payload that lies after the header's place. It takes no encoder.

The echo route of the test-only server, `src/testing/server/server_websocket.zig`, reads and
writes with the four. [`examples/websocket`](../examples/websocket) keeps `receive` and
`write_data`, which are the calls to start with.

That route also writes each echo that a run of bytes holds whole where the connection's next
bytes go, with `Response.place` and `Response.placed`
([The response](#the-response)). `echo_space` and `count_direct` of
`src/testing/server/server_websocket_tunnel.zig` ask for the space once for a run, and count its
echoes once.

### Ping from the request's timer

A route sees no clock. It sets the request's timer, and its `on_timer` runs once the timer has
passed ([decision 192](decisions/0192-a-request-has-one-timer.md)). The timer is a deadline of the
engine: `deadline_ns` names its instant.

```zig
pub fn on_timer(app: *App, _: *server.RequestContext, state: *State, response: *server.Response) !void {
    var frame: [websocket.constants.protocol.frame_header_len_max + ping_payload.len]u8 = undefined;
    // RFC 6455 §5.5.2: a Ping may carry application data. A server masks no frame (§5.1).
    const written = state.connection.write_ping(&frame, ping_payload, null) catch |failure| switch (failure) {
        // The Close frames pass, so the route sends no Ping more and sets no timer.
        error.Closing => return,
        else => return failure,
    };
    try write(response, frame[0..written]);
    app.pings += 1;
    response.set_timer(app.ping_interval_ns);
}
```

### Close

`write_close` writes your Close frame, and the connection writes no data frame after it. A Close
frame that arrives is the `close` event, and the connection then holds its answer unsent. Once both
passed, `closed()` is true, and the server closes the transport first (RFC 6455 §7.1.1): the
route ends its response, and the end of a tunnel's bytes closes its connection.

```zig
// RFC 6455 §7.1.1: once both Close frames passed, the server closes the transport. The
// end of the route's bytes closes the tunnel's connection. A failed connection closes
// after the Close frame that names the failure (§7.1.7).
if (state.connection.closed() or state.failed) return response.end();
```

- The server reports `close` for the connection, and your program closes the socket.
- `on_finished` runs once the tunnel is over. Call `transport_closed` there: a message that
  was being decompressed gives its decoder back, and the result says whether the close was clean.
- `on_finished` runs for a request that the route refused too. Such a request has no connection,
  so the route keeps whether it answered 101.
- A program that waits for the peer's Close frame bounds the wait with the timer.

### Ask the upgrade

A pool takes the upgrade while its `Config.protocols` allows h11 alone. The request is a GET that
streams both bodies and sets `websocket`. The pool writes `Upgrade` and `Connection` itself, and
your program adds the handshake's lines. The key is the base64 of 16 random bytes, new for each
connection.

```zig
var nonce: websocket.handshake.Nonce = undefined;
random.bytes(&nonce);
key = websocket.handshake.key_of(&nonce);
handshake_lines = .{
    .{ .name = websocket.handshake.names.key, .value = &key },
    .{ .name = websocket.handshake.names.version, .value = websocket.handshake.version },
    // RFC 7692 §7: the offer of permessage-deflate, with no context takeover.
    .{ .name = websocket.handshake.names.extensions, .value = websocket.deflate.offer },
};
// The upgrade is a GET that streams both bodies. The pool writes `Upgrade: websocket` and
// `Connection: Upgrade` itself.
upgrade = .{
    .method = "GET",
    .path = echo.path,
    .headers = &handshake_lines,
    .streamed = .{ .request = true, .response = true },
    .websocket = true,
};
upgrade_id = try pool.request(&upgrade, &response);
```

The `headers` event is the response's head. Check it before you write: `write_body` returns
`TunnelNotOpen` until that event.

```zig
// RFC 6455 §4.1: any status but 101 is a response of HTTP, and no tunnel opens.
if (response.status != .switching_protocols) return error.HandshakeWrong;
// RFC 6455 §4.1: a 101 whose Sec-WebSocket-Accept does not answer the key fails the
// connection.
websocket.handshake.check_accept(&response.headers, &key) catch return error.HandshakeWrong;
// RFC 6455 §4.1: so does a subprotocol, since the client offered none.
_ = websocket.handshake.response_protocol(&response.headers, null) catch return error.HandshakeWrong;
// RFC 7692 §5: what the server accepted of the offer, or null for no extension.
const agreed = websocket.deflate.read_response(&response.headers, true) catch return error.HandshakeWrong;
connection.init(.{
    .role = .client,
    .message_len_max = echo.message_len_max,
    .deflate = agreed,
    .decoders = if (agreed != null) decoders.storage() else null,
    .cpu_features = config.cpu_features,
});
```

- Any other status is a response as any other, and the connection stays in HTTP/1.1.
- Each `body` event holds bytes of the server. Copy them out, release the piece, and pass them
  to `receive`, as the route does.
- A client masks each frame: pass `write_data`, `write_ping`, `write_close` and `write_pending`
  a new key of four random bytes for each frame (RFC 6455 §5.3).
- The pool sends no second copy of an upgrade whose connection closed with no answer, since the
  key is yours. That exchange ends `closed`.
- The connection that carries the upgrade takes no other request until the upgrade's exchange
  ends. A pool of one TCP connection holds your other requests back until then: after a 101,
  until the tunnel's end.

`write_body` sends your frames, with no framing of HTTP. The pool copies no piece, so the frames
stay in place until `body_taken`:

```zig
fn hand_frames() !void {
    if (frames_handed > 0 or frames_used == 0) return;
    // The tunnel's bytes are the request's body, with no framing of HTTP. `.more`: the client
    // ends the body only to close the connection itself.
    try pool.write_body(upgrade_id, frames[0..frames_used], .more);
    frames_handed = frames_used;
}
```

After both Close frames, a client waits for the server to close the socket (RFC 6455 §7.1.1).
Your program then tells the pool, and the exchange ends with the result `response`:

```zig
pub fn transport_closed() void {
    const closed = socket orelse return;
    socket = null;
    // RFC 6455 §7.1.4: the connection closed cleanly when both Close frames passed.
    clean = connection.transport_closed().clean;
    pool.transport_closed(closed);
}
```

- A piece handed with `.last` closes the connection from the client's side, once it went out.
  The pool reads no byte that the server wrote after it. Use it when the server does not close.
- `cancel` closes the connection too.
- Over TLS, a tunnel whose transport closes with no close_notify ends `closed`.

## Forms

`colibri.http` reads and writes the two bodies of an HTML form ([decision
177](decisions/0177-http-reads-and-writes-form-bodies.md)):

| Body | Media type | Read with | Write with |
| --- | --- | --- | --- |
| Pairs, with no file | `application/x-www-form-urlencoded` | `http.QueryParameters.read` | `http.QueryParameters.write` |
| Parts, with files | `multipart/form-data` (RFC 7578) | `http.MultipartReader` | `http.MultipartWriter` |
| Either, by field name | Either | A route's `.form`, or `http.FormReader` | |

[`examples/server_form/server_form.zig`](../examples/server_form/server_form.zig) reads one form of each kind by hand, and
[`examples/server_form/peer.zig`](../examples/server_form/peer.zig) posts them.
[`examples/server_form/server_form_fields.zig`](../examples/server_form/server_form_fields.zig) reads the same two forms
by field name ([decision 180](decisions/0180-a-form-fills-a-struct-by.md)), and
[`examples/server_signup/main.zig`](../examples/server_signup/main.zig) runs a sign-up service on them.

### Read a form's fields by name

A route names a struct as its `.form`. Each field is `[]const u8` or `?[]const u8`, with a
default or none, as a `.query` struct's is:

```zig
const Album = struct {
    name: []const u8,
    public: []const u8 = "no",
};
```

```zig
const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, peer.album_path, create_album, .{ .form = Album } },
        .{ .post, peer.path, Upload, .{ .form = Picture, .request_body_max = upload_len_max } },
    },
};
```

The router reads the body as it arrives, of urlencoded pairs or of `multipart/form-data` parts,
and fills the struct by field name. A function route gets its call once the body ended, and
`ctx.form` holds the fields:

```zig
fn create_album(app_state: *App, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const album = ctx.form(Album);
    app_state.albums += @intFromBool(std.mem.eql(u8, album.name, peer.album_name) and std.mem.eql(u8, album.public, peer.album_public));
    try response.body().writeAll(peer.answer);
}
```

A stream route takes a file too. `on_file` gets each piece of a file part as it arrives, and a
last call with `end`. `on_form` runs once the body ended, with the fields:

```zig
    pub fn on_file(_: *App, _: *server.RequestContext, state: *State, file: *const server.FormFile, _: *server.Response) !void {
        if (!std.mem.eql(u8, file.name, "picture")) return error.FileUnknown;
        if (state.name_len == 0) state.name_len = (try http.multipart.unescape(file.filename, &state.name)).len;
        if (file.bytes.len > peer.picture.len - state.received) return error.FileWrong;
        if (!std.mem.eql(u8, file.bytes, peer.picture[state.received..][0..file.bytes.len])) return error.FileWrong;
        state.received += file.bytes.len;
        state.whole = file.end and state.received == peer.picture.len;
    }
```

```zig
    pub fn on_form(_: *App, ctx: *server.RequestContext, state: *State, response: *server.Response) !void {
        const picture = ctx.form(Picture);
        const fields_whole = std.mem.eql(u8, picture.title, peer.title) and std.mem.eql(u8, picture.note orelse "", peer.note);
        const name_whole = std.mem.eql(u8, state.name[0..state.name_len], peer.picture_name);
        if (!fields_whole or !name_whole or !state.whole) return error.FormWrong;
        try response.body().writeAll(peer.answer);
    }
```

- The first pair or part with a field's name fills it. The router drops a later one, and each
  one that names no field.
- A part with a `filename` is a file, never a field, even with an empty file name.
- The values go into the router's `request_body_bytes`, which holds no raw byte of the body. A
  file's bytes take none of it.
- A field with a default takes it when no pair or part names it, and a `?[]const u8` field
  takes null.
- `.form = http.QueryParameters` keeps every pair, up to `query_parameters_max`, to read by name
  with `get`.
- A function route with `.form` needs `request_header_bytes`, and its `request.body` reads as
  ended. A stream route with `.form` declares `on_file` and `on_form`, and no `on_data`. A route
  with `.form` takes no middleware with `wrap_body`.

The router answers, with no call of the route:

| Status | The request |
| --- | --- |
| 415 | Its Content-Type names neither form body (RFC 9110 §15.5.16). |
| 413 | Its values pass `request_body_bytes`, or its body passes `.request_body_max` (§15.5.14). |
| 400 | Its form lacks a field with no default, the reader refuses its body, or a function route gets a file part (§15.5.1). |

### A sign-up service

[`examples/server_signup/service.zig`](../examples/server_signup/service.zig) holds the routes of a service that
takes a sign-up form and an avatar upload. A browser sends no pair for an unchecked box, so a
checkbox is a `?[]const u8` field:

```zig
const Signup = struct {
    email: []const u8,
    password: []const u8,
    display_name: ?[]const u8,
    plan: []const u8 = "free",
    newsletter: ?[]const u8,
};
```

The route checks what the service needs of each field. The router has already answered a form
that is no form, or that lacks a field with no default. The values are slices of the router's
memory, valid during the call alone, so the account keeps copies:

```zig
fn signup(service: *Service, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const form = ctx.form(Signup);
    if (!is_email(form.email)) return refuse(response, "email: write an address such as ada@example.com");
    if (form.password.len < password_len_min or form.password.len > password_len_max)
        return refuse(response, "password: use 12 to 128 characters");
    const plan = std.meta.stringToEnum(Plan, form.plan) orelse return refuse(response, "plan: choose free or pro");
    const name = form.display_name orelse form.email[0..std.mem.indexOfScalar(u8, form.email, '@').?];
    if (name.len == 0 or name.len > display_name_len_max) return refuse(response, "display_name: use 1 to 64 characters");
    if (service.find(form.email) != null) {
        response.status = .conflict;
        return response.body().writeAll("email: an account holds this address already\n");
    }
    if (service.account_count == accounts_max) return error.AccountsFull;
    const index = service.account_count;
    const account = &service.accounts[index];
    account.* = .{ .plan = plan, .newsletter = form.newsletter != null };
    account.email.set(form.email);
    account.display_name.set(name);
    // A real service keeps a slow hash of `form.password`, such as Argon2id's, never the password.
    service.account_count += 1;
    // RFC 9110 §15.4.4: 303 sends the browser on to the new account with a GET.
    var location: [location_len_max]u8 = undefined;
    response.status = .see_other;
    try response.header("location", try std.fmt.bufPrint(&location, "/accounts/{d}", .{index}));
}
```

The upload is a stream route, so the service never holds the whole image. `on_file` refuses a
file that is no image, or that grows past the service's bound, as the bytes arrive:

```zig
    pub fn on_file(_: *Service, _: *server.RequestContext, state: *State, file: *const server.FormFile, response: *server.Response) !void {
        // A file part of another name is no avatar, and the route drops its bytes.
        if (!std.mem.eql(u8, file.name, "avatar")) return;
        // RFC 7578 §4.4: a part that names no type is text/plain.
        if (!is_image(file.content_type orelse "text/plain")) return stop(response, .unsupported_media_type);
        state.len += file.bytes.len;
        if (state.len > avatar_len_max) return stop(response, .content_too_large);
        state.sha256.update(file.bytes);
        // A real service writes `file.bytes` to its object store here.
        state.files += @intFromBool(file.end);
    }
```

A route that ends its response stops the request: the router calls no other callback of it, and
drops the rest of the body. `on_request` ends one for an account that does not exist:

```zig
fn stop(response: *server.Response, status: http.Status) !void {
    response.status = status;
    try response.end();
}
```

[`examples/server_signup/peer.zig`](../examples/server_signup/peer.zig) posts eight forms, and
each gets its answer:

| Post | Answer |
| --- | --- |
| A sign-up of pairs, and one of parts | 303, with the new account's Location |
| An address that an account holds, in other capitals | 409 |
| An address with no domain | 422, with the field and what it needs |
| A form with no password | 400, from the router |
| An avatar of 40 KiB, which `on_file` gets in five pieces | 201, with its SHA-256 |
| An avatar for an account that does not exist | 404, from `on_request` |
| A file that is no image | 415, from `on_file` |

### A form with no router

`http.FormReader(Fields)` is the reader that a route's `.form` uses. A program that reads a body
some other way starts one with the request's Content-Type and the storage of its values, and
passes it each piece. From [`examples/form_reader/main.zig`](../examples/form_reader/main.zig):

```zig
fn read_avatar() !void {
    try avatar_reader.init(parts_type, &storage);
    var rest: []const u8 = parts_body;
    var file: File = .{};
    // Bounded: each call reads bytes, or reports one of at most two events for each of them.
    for (0..calls_per_byte * (parts_body.len + 1)) |_| {
        if (rest.len == 0) break;
        const step = try avatar_reader.next(rest[0..@min(piece_len, rest.len)]);
        rest = rest[step.consumed..];
        try file.take(step.event);
    }
    const avatar = try avatar_reader.finish();
    if (!std.mem.eql(u8, avatar.caption, "At the lake")) return error.FieldWrong;
    if (!file.ended or file.len != avatar_bytes.len) return error.FileWrong;
}
```

Each event goes to the file it reads:

```zig
    fn take(file: *File, event: http.FormReader(Avatar).Event) !void {
        switch (event) {
            // The head's slices stay valid until the file's end.
            .file => |head| if (!std.mem.eql(u8, head.filename.?, "ada.png")) return error.FileWrong,
            .file_bytes => |bytes| {
                if (bytes.len > avatar_bytes.len - file.len) return error.FileWrong;
                if (!std.mem.eql(u8, bytes, avatar_bytes[file.len..][0..bytes.len])) return error.FileWrong;
                file.len += bytes.len;
            },
            .file_end => file.ended = true,
            .more, .end => {},
        }
    }
```

| Call | What it does |
| --- | --- |
| `init(content_type, storage)` | Starts the reader of the body's media type, or refuses with `MediaTypeUnsupported` or `BoundaryMalformed`. |
| `next(input)` | Reads the front of `input`, and returns how many bytes it read and one event: `more`, `file`, `file_bytes`, `file_end` or `end`. |
| `finish()` | Returns the fields once the body ended, or refuses with `BodyCut` or `FieldMissing`. |

- A value past the storage is `NoSpaceLeft`, and the reader refuses a body as
  `http.MultipartReader` does.
- A `file` event's slices stay valid until the file's `file_end`. A `file_bytes` slice is valid
  until the next call.
- A reader holds an `http.MultipartReader`, about 4.2 KB, so a program places it in memory of its
  own.

### A form with no file

A function route reads the body whole, and reads its pairs as it reads a query's:

```zig
fn create_album(app_state: *App, _: *server.RequestContext, request: *const server.Request, response: *server.Response) !void {
    const content_type = request.headers.find("content-type") orelse return error.NotAForm;
    if (!std.ascii.eqlIgnoreCase(content_type.value, peer.pairs_type)) return error.NotAForm;
    var form: [album_form_len]u8 = undefined;
    const form_len = try request.body.readSliceShort(&form);
    // A read that fills the buffer may have left bytes of the body unread.
    if (form_len == form.len) return error.FormTooLong;
    var pairs: http.QueryParameters = .{};
    var storage: [album_form_len]u8 = undefined;
    try pairs.read(form[0..form_len], &storage);
    const name = pairs.get("name") orelse return error.FieldMissing;
    const public = pairs.get("public") orelse return error.FieldMissing;
```

A client writes the pairs into a buffer, and sends them as the request's body:

```zig
fn post_album() !void {
    album = .{
        .method = "POST",
        .path = album_path,
        .headers = &.{.{ .name = "content-type", .value = pairs_type }},
        .body = try http.QueryParameters.write(&album_body, &album_pairs),
    };
    album_id = try pool.request(&album, &response);
}
```

- `write` takes each name and value as the program holds it. It writes a space as "+", and each
  byte as "%" and two hex digits, except the ASCII letters and digits and `*`, `-`, `.` and `_`.
- A buffer of 3 bytes for each byte of the names and the values, and 2 for each pair, holds any
  pairs.
- `write` also writes a query: the bytes after the "?" of a request's path.
- `read` and `write` follow the WHATWG URL Standard, and neither checks UTF-8.

### Read an upload

A stream route reads a `multipart/form-data` body as it arrives. `on_request` reads the boundary
from the request's Content-Type and starts the reader, and `on_data` passes each piece of the
body to it:

```zig
pub fn on_request(_: *App, _: *server.RequestContext, state: *State, request: *const server.Request, _: *server.Response) !void {
    const content_type = request.headers.find("content-type") orelse return error.NotAForm;
    const boundary = http.multipart.boundary(content_type.value) orelse return error.NotAForm;
    try state.reader.init(boundary);
}
```

```zig
fn read_form(state: *Upload.State, piece: []const u8) !void {
    var rest = piece;
    // Bounded: a byte of the piece brings two events at most.
    for (0..events_per_byte * (piece.len + 1)) |_| {
        const step = try state.reader.next(rest);
        rest = rest[step.consumed..];
        switch (step.event) {
            // The head's slices are valid until the next call, so the route copies what it keeps.
            .part => |part| state.field = try field_of(state, part),
            .bytes => |bytes| {
                // A step that read no byte hands on bytes that began a delimiter in an earlier
                // piece, and that no boundary followed.
                if (step.consumed == 0) state.held += bytes.len;
                try store(state, bytes);
            },
            .part_end => state.field = .none,
            // The reader read every byte of the piece.
            .more => return,
            // The close delimiter arrived, and the reader ignores each byte after it.
            .end => return,
        }
    }
    return error.FormUnread;
}
```

`next` reads the front of the bytes it gets. It returns how many bytes it read, and one event.
Call it again with the bytes after them:

| Event | What arrived |
| --- | --- |
| `part` | A part's head: `name`, and `filename` and `content_type` or null. |
| `bytes` | Bytes of the part's content. |
| `part_end` | The end of the part's content. |
| `end` | The close delimiter. Each later call returns `end` again. |
| `more` | Nothing to report. The reader read every byte. |

Once the body ended, `finish` refuses a body that was cut before its close delimiter:

```zig
if (!body.ended()) return;
// A body that ended before its close delimiter was cut.
try state.reader.finish();
```

- The reader reads every byte it is given, so the route keeps none with `keep`, and the
  router's `.request_body_bytes` holds no byte of an upload.
- The reader holds no content. A file of any length passes through a route that holds none of
  it. Set the route's `.request_body_max` to bound it.
- The reader holds one part's head, 4,096 bytes at most, and is about 4.2 KB. A route's `State`
  holds it.
- A slice of an event is valid until the next call of `next`. Copy what you keep.
- A `bytes` event of a step that read no byte holds bytes of an earlier piece. They began a
  delimiter, and no boundary followed, so they are content.
- A function route may pass `next` the whole body in one piece. The router then holds the whole
  body, so use a stream route for a file.
- A name and a file name arrive as they were sent. A browser writes a line feed as `%0A`, a
  carriage return as `%0D` and a quote as `%22`, and `http.multipart.unescape` reads the three
  back. It cannot tell an escape from the same text that a user typed.
- A sender that writes a quote of a name as a backslash and a quote, as Go's `mime/multipart`
  does, gets `HeadMalformed`.
- A file name is the sender's choice of bytes. Check one before you use it as a path.
- The reader checks no charset and no UTF-8, and reports a nested `multipart/mixed` part as one
  part.

`next` refuses a body with one of these errors, and a refusal changes nothing in the reader:

| Error | The body |
| --- | --- |
| `DelimiterMalformed` | Other bytes than `--`, or whitespace and a CRLF, follow a boundary. |
| `HeadMalformed` | A line of a head is no `name: value`, holds a bare CR or LF, or repeats Content-Disposition, `name`, `filename` or Content-Type. |
| `DispositionMissing` | A part has no `Content-Disposition: form-data`. |
| `NameMissing` | A part's Content-Disposition has no `name`. |
| `TransferEncodingUnsupported` | A part's Content-Transfer-Encoding is not `7bit`, `8bit` or `binary`. |
| `HeadTooLong` | A head is longer than `multipart_part_head_len_max`, 4,096 bytes. |
| `PartsTooMany` | The body holds more than `multipart_parts_max` parts, 1,000. |
| `BodyCut` | The body ended before its close delimiter. `finish` returns it. |

### Post a form

A client names each part, with the length of its content:

```zig
const parts = [_]http.MultipartWriter.Part{
    .{ .name = "title", .content_len = title.len },
    .{ .name = "note", .content_len = note.len },
    .{ .name = "picture", .filename = picture_name, .content_type = picture_type, .content_len = picture.len },
};
```

It makes the boundary of 16 random bytes of its own, and requests the POST:

```zig
fn post_form() !void {
    const boundary = http.multipart.boundary_from(&boundary_random);
    form = try http.MultipartWriter.init(&boundary);
    headers[0] = .{ .name = "content-type", .value = try form.content_type(&content_type) };
    post = .{
        .method = "POST",
        .path = path,
        .headers = &headers,
        .streamed = .{ .request = true, .request_len = form.body_len(&parts) },
    };
    post_id = try pool.request(&post, &response);
}
```

Then it hands the pool one piece at a time: each part's head, the part's content from where the
program holds it, and the close delimiter.

```zig
fn next_piece() ![]const u8 {
    if (part == parts.len) {
        body_over = true;
        return form.finish(&head);
    }
    if (!head_handed) {
        head_handed = true;
        return form.part(&head, parts[part]);
    }
    const content = contents[part];
    const block = content[content_handed..][0..@min(block_len, content.len - content_handed)];
    content_handed += block.len;
    if (content_handed == content.len) {
        part += 1;
        head_handed = false;
        content_handed = 0;
    }
    return block;
}
```

- The writer copies no content. `part` writes a part's delimiter and head into your buffer, and
  `finish` the close delimiter. Your own bytes go between them.
- `body_len` adds up the whole body before a byte of it is written, so the request states its
  Content-Length.
- colibri reads no random source. Draw the 16 bytes for `boundary_from` from yours, new for each
  request. The writer reads no content. A content holds a boundary of 16 random bytes by chance
  with a probability of 2^-128 at each place. A sender of content that knows the boundary can end
  its part and begin another.
- A part with a `filename` and no `content_type` gets `application/octet-stream`. A part with
  neither gets no Content-Type, as a browser sends a field.
- The writer escapes a name and a file name as a browser does: `%0A`, `%0D` and `%22`.
- A form whose contents are small may go whole instead: write each head and each content into
  one buffer, and send it as the request's `body`.

## S3

`colibri.s3` builds the requests of S3, the object storage protocol of Amazon Web Services that other
stores speak too, and signs them (AWS Signature Version 4). It does no I/O and sends nothing: you send
the request over TLS with `h11`, `h2`, `h3`, `client.ConnectionPool` or `colibri.Client`.
[`examples/s3_object`](../examples/s3_object) is a whole client over `h11`.

An `Endpoint` names the bucket and lends the key. `http.uri.https_origin` splits the address that a
configuration gives into the host, the port and the value of Host:

```zig
// The parts of the address: the socket's name and port, and the Host of each request.
const origin = http.uri.https_origin(store_url) orelse return error.InvalidUrl;
std.debug.print("client: connects to {s} port {d}\n", .{ origin.host, origin.port });
```

You place one `s3.Request`, about 5 KiB, and build one request in it at a time:

```zig
// Writes the object only when the bucket has none at the key.
try request.put(endpoint, now, .{ .key = key, .content_len = content.len, .condition = .absent });
```

| Call | What it asks |
| --- | --- |
| `put` | Write an object. With no `.condition`, the write replaces the object at the key. `.condition = .absent` asks that no object is there, and `.condition = .{ .matches = tag }` that the object still has the tag. The store answers 412 when that does not hold. |
| `get` | Read an object, or an `s3.ObjectRange` of it |
| `delete` | Delete an object |
| `list` | Give a page of keys, with a prefix and the key to start after |

Then send `request.method`, `request.target()` and the fields. Which fields depends on what sends them:

| What sends the request | What you give it |
| --- | --- |
| `h11` | `request.fields()` |
| `h2`, `h3` | `request.fields()` without `host`, whose value goes in `:authority` |
| `client.ConnectionPool`, `colibri.Client` | `request.client_headers()`, which leaves out `host` and `content-length`, because the client writes both |

With a client, `authority` in its configuration must be `Endpoint.host`, and the body must have the
length that you gave to `put`. The signature holds both, so a store refuses a request with another value.
Write `.never_indexed = request.client_headers()` in the client's request. That keeps the signature and the
session token out of the compression tables of each hop. The value does not fit `headers`, so the wrong
place does not compile.
With `h2` or `h3` by itself, pass `.never_indexed` for `authorization` and `x-amz-security-token`.

With `h11`:

```zig
var written = try client.write_request(&output, request.method, request.target(), request.fields());
```

- `now` is the time in seconds since the Unix epoch. A store refuses a signature that is some minutes
  old, so build the request when you send it.
- The fields are slices of the request, of the endpoint's host, session token and bucket owner, and of the
  condition's tag. Keep them in place until the head is sent.
- With short-lived credentials, set `session_token` of the `Endpoint`. Each request then signs it and
  carries it in `x-amz-security-token`. It is a secret, as the key is.
- Set `expected_bucket_owner` of the `Endpoint` when you know which AWS account owns the bucket. The value is
  the 12 digits of the account, and another text gives `error.InvalidBucketOwner`. After someone deletes a
  bucket, another account can take its name. Each request carries the value in `x-amz-expected-bucket-owner`,
  and S3 answers 403 when another account owns the bucket. S3 also answers 403 when the key has no permission,
  so check both. The field checks only the owner, and not who else can read or write the bucket. Another store
  can ignore the field, and then nothing checks the owner.
- A write signs no hash of its content, so send it over TLS alone.
- After an error, `fields()` and `client_headers().headers` are empty.

Give `put` a `.checksum` when the program must know that the store received the right bytes. S3 computes the
checksum of the bytes that it receives. If it differs from yours, S3 refuses the write and stores no object.
`s3.response.error_code` then gives `BadDigest`, and another name with another store. Compute the checksum
again, and send the write again a few times at most. `s3.Checksum` has one kind of checksum today, CRC-32C.

Another store may ignore the checksum. After a 200, call `s3.response.has_checksum`. False means that the
answer does not name your checksum. Then read the object back and compare its bytes.

```zig
// The store computes the checksum too, and refuses the write when the two differ.
const checksum: s3.Checksum = .{ .crc32c = stdx.hash.crc32c(path, 0, content) };
try request.put(endpoint, now, .{
    .key = key,
    .content_len = content.len,
    .condition = .absent,
    .checksum = checksum,
});
try exchange(content, null);
if (answer.status != 200) return error.WriteRefused;
// A store that does not know the field names no checksum in its answer.
if (!s3.response.has_checksum(&client.section, checksum)) return error.ChecksumMissing;
```

`path` selects the CPU instructions that compute the checksum. It is a `stdx.hash.Crc32cPath`:
`.fastest(.from(cpu_features))`, where `cpu_features` is what `CpuFeatures.detect()` gave. The type
`stdx.hash.Crc32c` computes the checksum of a content that comes in pieces.

A store may answer a range with other bytes, so hold each 206 to the range that you asked for with
`range.is_answered_by(section)`. `s3.response.entity_tag(section)` gives the tag for a later
`.matches`. `s3.ListedKeys` reads the keys of a page:

```zig
var keys = s3.ListedKeys.init(page);
var key_buffer: [s3.constants.protocol.key_len_max]u8 = undefined;
```

`next(&key_buffer)` gives each key as `get` takes it. It writes a key that XML escapes, such as one with
"&", into the buffer. A key is a name that a store gives you, so check it before you use it as the path of
a file.

`s3.response.is_truncated(body)` tells whether the store has more keys. It gives null for a body that is
no whole listing, so do not take such a body for the last page. `s3.response.error_code(body)` gives the code of a refusal, such as `NoSuchKey`.

## AWS requests

`colibri.sigv4` signs requests to the services of Amazon Web Services (AWS Signature Version 4). For S3,
use [`colibri.s3`](#s3). It does no I/O and sends nothing: you send the request over TLS with `h11`, `h2`,
`h3`, `client.ConnectionPool` or `colibri.Client`. It takes the whole body at once, and does not support
each service: [decision 210](decisions/0210-colibri-signs-requests-to-aws-services.md#what-stays-unbuilt)
lists what is missing.
[`examples/sigv4_request`](../examples/sigv4_request) is a whole client over `h11`.

An `Endpoint` names the service and lends the credentials:

```zig
const endpoint: sigv4.Endpoint = .{
    .host = "cloudcontrolapi.us-east-1.amazonaws.com",
    .region = "us-east-1",
    .service = "cloudcontrolapi",
    .access_key_id = "ASIAIOSFODNN7EXAMPLE",
    .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    .session_token = session_token,
    .crypto = stdx.crypto.init(cpu_features, .init(&unused_stream, UnusedStream.fill)),
};
```

- `service` is the service's name in the signature. It is not always the start of the host: Amazon SES
  has the host `email.us-east-1.amazonaws.com` and the name `ses`.
- `region` is the region in the signature. A service with one host for all regions still needs one, such
  as `us-east-1` for IAM.
- `session_token` comes with short-lived credentials, such as those of a role. Leave it out for a key
  that has none.
- colibri does not get the credentials and does not renew them. Your program does both.

You place one `sigv4.Request`, and sign one request in it at a time:

```zig
try request.sign(&endpoint, now, &.{
    .method = "POST",
    .headers = &.{
        .{ .name = "content-type", .value = "application/x-amz-json-1.0" },
        .{ .name = "x-amz-target", .value = operation },
    },
    .body = body,
});
```

Then send `request.method`, `request.target()`, the fields and the same body. The table of [S3](#s3)
says which fields go to what sends them. With a client, `authority` in its configuration must be
`Endpoint.host`. Write `.never_indexed = request.client_headers()`, because the session token is a secret.
With `h2` or `h3` by itself, pass `.never_indexed` for each field that holds a secret.

- `now` is the time in seconds since the Unix epoch. A service refuses a signature that is some minutes
  old, so sign the request when you send it.
- Give 8 headers at most, each name once and in lowercase. `sign` adds `content-length`, `host`,
  `x-amz-date`, `x-amz-security-token` and `authorization`. It gives `error.InvalidHeader` for one of
  these names, and for a value with a tab or with two spaces in a row.
- `path` is "/" by default, holds the query too, and has 8,192 bytes at most. `sign` gives
  `error.InvalidTarget` for a path in another form than this one, because the service would compute
  another signature:
  - Write each segment, name and value with `http.uri.write_encoded` and `.unreserved`.
  - Write no segment that is ".", ".." or empty. The last one alone may be empty.
  - Give each parameter a "=", also one with no value.
  - Put the parameters in ascending order of name, and then of value.
- The request keeps slices of the message, of the host and of the token. Keep them in place until the
  head is sent.
- After an error, `fields()` and `client_headers().headers` are empty.

### Presign a request

A *presigned request* has its signature in the query, so one URL holds the whole request. `sigv4.presign`
signs a GET with no body, and returns its URL.

A database of Amazon RDS with IAM authentication takes such a URL, without "https://", as the password. AWS
calls it an *authentication token*. In this code, `database` is a copy of the `Endpoint` above, and you
place `buffer`:

```zig
database.host = "orders.example.us-east-1.rds.amazonaws.com:5432";
database.service = "rds-db";
const url = try sigv4.presign(buffer, &database, now, .{
    .path = "/?Action=connect&DBUser=orders",
    .expires_seconds = 15 * std.time.s_per_min,
});
return url["https://".len..];
```

- `path` has the form that `sign` asks for. A parameter whose name starts with `X-Amz-`, in any case, gives
  `error.InvalidTarget`.
- `expires_seconds` is 1 to 604,800, which is 7 days. RDS takes a password for 15 minutes. A request that
  short-lived credentials signed also ends when they do.
- The URL is a secret: whoever has it can send the request. It also holds the session token, when there
  is one.
- `presign` does not encode `path`. Encode each value that comes from outside the program, such as the name
  of a user, or it can add a parameter.
- Give a buffer for the host, `path`, the session token at three times its length, and 2 KiB for the rest.
  `presign` gives `error.NoSpaceLeft` when the URL does not fit.
- `presign` puts the session token in the signature. A service that wants it outside, such as AWS IoT,
  refuses the request.
- `presign` gives `error.UnsupportedService` for S3, and `colibri.s3` does not presign requests either.

## Traces

A *trace* is the tree of the operations that one request caused, also in other programs, and a *span*
is one of them. colibri records each HTTP request as a span of OpenTelemetry, and sends the spans to a
collector: the program of OpenTelemetry that takes them from the programs of its host ([decision
203](decisions/0203-colibri-traces-http-requests.md), which the owner has not ruled yet). This section
is from [`examples/server_trace/main.zig`](../examples/server_trace/main.zig).

### Trace the requests of a server

```zig
const routes = .{
    .error_handler = on_error,
    .trace = trace_of,
    .middleware = .{Caller},
    .routes = .{.{ .get, "/orders/:id", read_order }},
};

/// Gives the router the tracer, and the instant at which a span starts or ends. A program that
/// does not trace returns null.
fn trace_of(_: *void) ?server.Trace {
    return .{ .tracer = &exporter.tracer, .now_ns = clock_ns };
}
```

- With `.trace` in its route table, the router records a span of each request, the ones that it
  answers itself with 404, 405, 501 or 503 included.
- The router calls the function at the start of each span, and at the end of each one
  that the tracer keeps. Give it an instant that you
  read at the call, on the clock that your other spans use.
- Return null and the router records nothing. Leave `.trace` out and the table has no code for it.
- A span is named by the method and the route's pattern, such as `GET /orders/:id`. It holds the status
  and why the request failed. It never holds the path, the query or a header, because each can hold a
  secret.

```zig
/// Lets in who shows the key, and puts the request into the trace of its caller. A stranger could
/// name the trace of somebody else, so the key comes first.
const Caller = struct {
    pub fn on_request(_: *void, ctx: *server.RequestContext, request: *const server.Request, response: *server.Response) !server.middleware.Next {
        const key = request.headers.find(key_name);
        if (key == null or !std.mem.eql(u8, key.?.value, service_key)) {
            response.status = .forbidden;
            try response.end();
            return .answered;
        }
        if (request.headers.find("traceparent")) |header| ctx.join_trace(header.value);
        return .next;
    }
};
```

`ctx.join_trace(traceparent)` puts the request into the trace of its caller. colibri never does it by
itself. The caller then chooses the trace, and whether the request is recorded, so join only a caller
that you trust. Join before you read `trace_context`. Text that is no `traceparent` changes nothing.

```zig
/// The span of a query to the database, which has a name of the program's own.
const QuerySpan = stdx.trace.Span(.{ .scope = .{ .name = "orders" }, .name = "find_order", .kind = .client });

fn read_order(_: *void, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const parent = ctx.trace_context();
    var span: QuerySpan = .start(&exporter.tracer, if (parent) |*context| context else null, clock_ns);
    // The database answers here.
    clock_ns += query_ns;
    span.end(&.{ .time = clock_ns }, .{ .@"db.system.name" = "postgresql" });
    try response.body().writeAll("two coffees\n");
    try response.end();
}
```

`ctx.trace_context()` is the parent of a span of your own, such as a query to a database. It is null
when the request has no span.

### Trace a request to another service

```zig
var span: client.RequestSpan = undefined;
span.start(&.{ .tracer = &exporter.tracer, .server_address = orders_host, .server_port = http_port, .now_ns = clock_ns });
const request: client.Request = .{
    .method = "GET",
    .path = path,
    .headers = &.{ span.header(), .{ .name = key_name, .value = key } },
};
```

```zig
span.end(&request, &response, clock_ns);
```

- Start the span just before `request`, and end it once the exchange has finished, or once you
  cancelled it.
- The span stays in place until then, because the header names its bytes.
- `header()` is the `traceparent` header. Send it only to a server that may know the IDs of your
  trace.
- `parent` names the span that the request is a part of, such as `ctx.trace_context()`. Without it the
  request starts a trace.

### Send the spans

```zig
const Exporter = colibri.TraceExporter(.{});
var exporter: Exporter align(@alignOf(Exporter)) = undefined;
```

```zig
try exporter.init(&.{
    // The collector of the same host: OTLP over HTTP, whose port is 4318.
    .collector = try colibri.TraceCollector.parse("http://127.0.0.1:4318"),
    .service = "orders",
    .random = &random,
    .cpu_features = cpu_features,
    .now_ns = clock_ns,
    .unix_ns = started_unix_ns + clock_ns,
});
```

`colibri.TraceExporter` holds the tracer that your spans go into, and `http`, a `.hosted` client. Drive
`http` on your loop, as in [Host colibri on your own loop](#host-colibri-on-your-own-loop). In each
round, call `poll` too:

```zig
if (exporter.poll(clock_ns, started_unix_ns + clock_ns)) |event| switch (event) {
    // A program writes these to its log.
    .failed => |failure| std.debug.print("the collector takes no traces: {t}\n", .{failure}),
    .recovered => std.debug.print("the collector takes the traces again\n", .{}),
    .dropped => |count| std.debug.print("{d} spans had no place, and are lost\n", .{count}),
};
```

- Turn `http` after `poll`, and before your loop waits. `poll` only hands it the request, so without
  that turn the spans stay where they are.
- `wait()` says when to call `poll` again at the latest.
- The collector is on the same host: `TraceCollector.parse` refuses each address but 127.0.0.0/8 and
  `[::1]`, because the connection has no TLS. The OpenTelemetry Collector listens on port 4318.
- The exporter looks for spans once a second. A collector that is away stops nothing: after five tries
  the spans are lost, and `poll` gives `.failed` once.
- To stop, call `stop`, then turn `http` until `stopped()`, then call `http.deinit`. The spans of the
  last second are lost.
- On a Rotor reactor of yours, pass `.reactor = .attached` to `TraceExporter`. Its `init` takes `.loop` and
  `.group` in place of `.now_ns`, as [an attached client](#share-one-rotor-reactor) does, and the ticks run
  `http`. Your program still calls `poll` between two ticks, and waits no longer than `wait()` says.
  The first argument of `poll` is then `reactor.now_ns()`, because the deadlines are on that clock.
  Give the reactor `Exporter.Client.operations_max` operations for it.
- `TraceExporterOptions` sizes the ring that holds the spans, 1 MiB by default, and the body of one
  request, 256 KiB. One thread has one exporter.

## The protocol modules

Use these modules for one version by itself: h11 or h2 with no TLS or your own TLS, or QUIC with
no HTTP. The `server` and `client` modules are built on the same calls.

## h11

One `h11.Connection` is one HTTP/1.1 connection. From
[`examples/h11_exchange/main.zig`](../examples/h11_exchange/main.zig), where `link` stands in for a socket,
a client writes a request head and sends its body from its own buffer:

```zig
const put_len = try client.write_request(&output, "PUT", "/upload", &.{
    .{ .name = "Host", .value = host },
    .{ .name = "Content-Length", .value = std.fmt.comptimePrint("{d}", .{upload.len}) },
});
try link.send(.client, output[0..put_len]);
try client.count_body(upload.len);
try link.send(.client, upload);
_ = try client.write_end(&output, &.{});
```

A server passes what arrived to `receive` and answers each request once it has read it:

```zig
const step = try server.receive(input, &.{});
if (step.event) |event| switch (event) {
    .request => |request| {
        std.debug.print("server: {s} {s}\n", .{ request.line.method, request.line.target });
        resource = resource_of(request.line.target);
        // A request without a body ends with its head, and no `end` event follows.
        if (ends_with_head(request.body)) {
            try respond(resource);
            answered += 1;
        }
    },
    .data => |data| try store(data),
    .end => {
        try respond(resource);
        answered += 1;
    },
    else => {},
};
// The event's slices point into the queue, so it is consumed only once they are used.
link.consume(.server, step.consumed);
```

An answer is a head, the body and the end, each written into the output buffer:

```zig
const head_len = try server.write_response(&output, 200, "OK", &.{
    .{ .name = "Content-Length", .value = std.fmt.comptimePrint("{d}", .{greeting.len}) },
});
const written = head_len + try server.write_body(output[head_len..], greeting);
_ = try server.write_end(output[written..], &.{});
try link.send(.server, output[0..written]);
```

- Call `receive(input, decoded)` until it consumes nothing and returns no event; pass
  `decoded` empty when the connection has no decoders.
- `count_body` sends the body from your buffer, and `write_body` copies it into the output
  ([decision 95](decisions/0095-h11-counts-body-bytes-the-caller.md)).
- A client pipelines, and stops after a request that is not idempotent until its final response
  arrives ([decision 88](decisions/0088-colibri-builds-http11-as-h11-client.md)).
- A server reads the next request only after it writes the final response to the current one
  ([decision 92](decisions/0092-how-an-h11-connection-runs.md)).
- When `receive` fails and `has_pending` is true, call `write_pending`, send its bytes, then
  close.
- Close the transport when `should_close` says so, and call `transport_closed` when it closes.
- Over TLS, call `attach_tls` once the handshake completes, and pass every record through
  `decrypt` and `encrypt`.

### The gzip and deflate transfer codings

No example places a decoder pool yet. Place one `h11.coding.Pool(.{})`, call `init()` once, and give
its `storage()` to each connection in `Options.decoders` ([decision
91](decisions/0091-how-h11-uses-stdxs-gzip-and.md)). `receive` then decodes into `decoded`, and each
`data` event is a slice of it, valid until the next call ([decision
98](decisions/0098-h11-decodes-a-coded-body-into.md)).

| Case | A server answers | A client |
| --- | --- | --- |
| No pool | 501 | refuses a coded response, and offers no coding in TE |
| Every decoder taken | 503 | |
| Corrupt body | 400 | |
| A feature stdx refuses | 501 | |

## h2

One `h2.Connection` is one HTTP/2 connection. Each side of
[`examples/h2_exchange/main.zig`](../examples/h2_exchange/main.zig) runs this round: read every frame, then
write colibri's pending frames, with the server's answer between:

```zig
const input = try link.receive(side);
var consumed: usize = 0;
for (0..frames_per_round_max) |_| {
    const received = try connection.receive(input[consumed..], link.now_ns(side));
    if (received.event) |event| handle(side, event, state);
    consumed += received.consumed;
    if (received.consumed == 0) break;
}
// Every slice an event carried points into the queue, so it is consumed only now.
link.consume(side, consumed);
// colibri's pending frames go first: a server's SETTINGS must be the first frame it sends
// (RFC 9113 §3.4). Any frame the answer made pending goes out after it.
var written = connection.write_pending(&output, link.now_ns(side));
if (side == .server and state.request_stream != null and !state.answered) {
    written += try answer(output[written..], state.request_stream.?);
    state.answered = true;
}
written += connection.write_pending(output[written..], link.now_ns(side));
try link.send(side, output[0..written]);
```

The server's answer writes the head, then a DATA frame header, then the content from its own
memory:

```zig
const head_len = try server.write_response(buffer, stream_id, 200, &.{
    .{ .name = "content-length", .value = std.fmt.comptimePrint("{d}", .{greeting.len}) },
}, false);
// The windows and the buffer hold the whole greeting, which `sendable_len` says before it is
// written. A program with more content than they hold writes what it says, and the rest after
// the peer's WINDOW_UPDATE.
std.debug.assert(server.sendable_len(stream_id, buffer.len - head_len, greeting.len) == greeting.len);
const frame = buffer[head_len..];
const data = try server.write_data_header(frame[0..h2.constants.protocol.frame_header_len], frame.len, stream_id, greeting.len, true);
std.debug.assert(data.consumed == greeting.len);
// The frame's data follows its header, before any other byte of the connection.
@memcpy(frame[data.written..][0..data.consumed], greeting[0..data.consumed]);
return head_len + data.written + data.consumed;
```

| Call | What it writes or returns | When |
| --- | --- | --- |
| `receive(input, now_ns)` | consumes at most one frame, returns at most one event | each time bytes arrive |
| `write_pending(output, now_ns)` | the preface, SETTINGS, acknowledgments, WINDOW_UPDATE, RST_STREAM, GOAWAY | when `has_pending` is true |
| `write_request` | a request head on a new stream | a client opens a stream |
| `write_response` | a response head | a server answers a stream |
| `write_data` | DATA, as much as the flow-control windows allow | content in colibri's output |
| `sendable_len` | the bytes `write_data` would send now | before a write; at 0, wait for WINDOW_UPDATE |
| `write_data_header` | the 9-byte header of the frame `write_data` would write | content in your own buffer ([decision 138](decisions/0138-h2-writes-a-data-frames-header.md)) |
| `write_trailers` | a trailer section that ends the message | after the final header section (RFC 9113 §8.1) |
| `reset_stream` | nothing; the next `write_pending` writes RST_STREAM | to end one stream ([decision 113](decisions/0113-a-rststream-the-caller-asks-for.md)) |
| `shutdown` | nothing; begins a graceful close | to close the connection |

- `connection.field_section()` holds the field section of a head or trailers event.
- `event.ended_stream()` names the stream an event ended.
- Send a frame's `consumed` bytes right after the header from `write_data_header`, before any
  other byte.
- Over TLS, the header and the content may go in one record through `encrypt_parts`
  ([decision 139](decisions/0139-a-provider-seals-a-frames-header.md)).

## TLS

The `tls` module runs the TLS 1.3 sessions of `stdx.crypto` behind the vtables h11, h2 and QUIC
take ([decision 174](decisions/0174-colibri-takes-chapulin-through-stdx-as.md)). From
[`tools/consumer/main.zig`](../tools/consumer/main.zig), a program makes one `stdx.crypto.Context`
when it starts:

```zig
pub fn main(init: std.process.Init) !void {
    // The random source of every TLS session: the operating system's entropy.
    var secure: SecureRandom = .{ .io = init.io };
    // The CPU features the program detects once, for its codecs (decision 169) and for TLS.
    const cpu_features: platform.CpuFeatures = .detect();
    // PSTATE.DIT on this thread, where the core has FEAT_DIT. Elsewhere the call changes nothing.
    _ = platform.set_data_independent_timing(cpu_features, true);
    // The program's one context, which each TLS value holds (decision 175).
    const crypto = stdx.crypto.init(cpu_features, secure.random());
```

Its random source wraps `io.randomSecure` and halts when a draw fails:

```zig
const SecureRandom = struct {
    io: std.Io,

    fn fill(pointer: *anyopaque, bytes: []u8) void {
        const self: *SecureRandom = @ptrCast(@alignCast(pointer));
        self.io.randomSecure(bytes) catch |err| std.debug.panic("no entropy: {t}", .{err});
    }

    fn random(self: *SecureRandom) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};
```

It converts its values once into a configuration, then starts a session and writes its
ClientHello:

```zig
const anchors = [_]tls.Anchor{.{ .subject = &empty_sequence, .spki = &empty_sequence }};
try tls_config.init(.{
    .trust = .{ .web_pki = .{ .anchors = &anchors, .server_name = "example.test" } },
    .alpn = &.{ "h2", "http/1.1" },
    .crypto = crypto,
});
try tls_client.start(&tls_config, now_seconds, null);
const hello = try tls_client.handshake(&.{}, &output);
```

- Each TLS value holds the one context ([decision
  175](decisions/0175-colibri-takes-the-programs-stdxcryptocontext-once.md)).
- The random source feeds every session secret, QUIC connection ID, token and grease value.
- Call `set_data_independent_timing` on each thread that runs TLS.
- Without the AES and DIT statement, a session offers TLS_CHACHA20_POLY1305_SHA256 alone.
- `handshake` takes the bytes the socket read, and writes what the session has to send the peer.
- An output of `tls.record.Client.handshake_output_len_min` bytes takes all a client has to send
  in one call.
- When `handshake` fails, send the first `failure_written()` bytes of the output, then close
  (RFC 9846 §6.2).
- Once the handshake completes, pass the session's `provider()` to the connection's `attach_tls`.
- Keep a configuration in place, and do not call its `init` again, while a session uses it. Each
  session reads the configuration's trust anchors.
- Each configuration takes at most `anchors_max` anchors and `protocols_max` ALPN protocols.
- The TLS stack bounds a run of KeyUpdates; a server's `Ended.reason` names it as the limit
  `key_updates`.

### Alerts and negotiated parameters

A program that finds an error after the handshake sends the alert with `fail`, then closes. Here
the handshake has not completed, so the call returns `error.NotConnected` and writes nothing:

```zig
if (tls_client.fail(.record_overflow, &output)) |_| return error.FailWrong else |failure| {
    if (failure != error.NotConnected) return error.FailWrong;
}
```

- `fail` writes at most `tls.record.alert_record_len` bytes; `tls.record.Server` has it too.
- A refused `fail` returns a `tls.record.FailError` and leaves the session as it was.

What the handshake selected is a `tls_provider.Negotiated`, null until the handshake completes
([decision 140](decisions/0140-a-handshakes-key-exchange-group-is.md)):

```zig
const provider = tls_client.provider();
if (provider.negotiated_parameters()) |chosen| {
    std.debug.print("consumer: group 0x{x:0>4}\n", .{chosen.group});
    return error.NegotiatedWrong;
}
```

- Each field is a codepoint: the version, the cipher suite and the group, such as 0x11EC for
  X25519MLKEM768.
- A `tls.quic.Client` answers `negotiated()` in place of `negotiated_parameters`.

### PEM files

From [`examples/server_exchange/main.zig`](../examples/server_exchange/main.zig), a server reads its
chain and key:

```zig
const chain = try tls.pem.chain(identity.chain_pem, &chain_der, &chain_space);
try tls.pem.key(crypto, identity.key_pem, chain[0], &key);
identities[0] = .{ .chain = chain, .key = &key };
```

From [`examples/client_exchange/main.zig`](../examples/client_exchange/main.zig), a client reads its CA
bundle:

```zig
const anchors = try tls.pem.anchors(identity.bundle_pem, &anchor_der, &anchor_space);
```

| Call | Returns | At most |
| --- | --- | --- |
| `tls.pem.chain(file, der, space)` | `tls.Identity.chain`, the end-entity first | `tls.constants.limits.certificate_chain_len_max` |
| `tls.pem.key(crypto, file, leaf, &key)` | fills a `tls.Key` and sets `key.scheme` | one key block |
| `tls.pem.anchors(file, der, space)` | `Trust.web_pki.anchors` | `tls.constants.limits.anchors_max` |

| Key block | `key.scheme` |
| --- | --- |
| P-256 under `PRIVATE KEY` (PKCS #8) or `EC PRIVATE KEY` (SEC 1) | `ecdsa_secp256r1_sha256` |
| RSA of two primes and exponent 65537 under `PRIVATE KEY` | `rsa_pss_rsae_sha256` |
| ML-DSA-87 under `PRIVATE KEY` (RFC 9881 §6) | `mldsa87` |

- Each call reads from memory the program filled, and does no I/O
  ([decision 141](decisions/0141-tlspem-reads-the-pem-files-an.md)).
- Keep the DER space and the slice space in place while a session uses them.
- A DER space of three quarters of the file's length holds its DER.
- `tls.pem.anchors` gives each root its certificate, and a client then checks it
  ([decision 216](decisions/0216-a-client-checks-the-certificate-of-a-root.md)). It refuses a chain to a root that has
  expired or is not a CA.
- The root must have a critical basicConstraints with `CA:TRUE`, and a keyUsage with `keyCertSign`. It must have no
  nameConstraints. An extendedKeyUsage, when present, must list `serverAuth`.
- `openssl req -x509` can leave the keyUsage out. For a CA of your own, add `-addext "keyUsage=critical,keyCertSign"`.
- When your program fills a `tls.Anchor` itself, set `certificate` for the same checks. With null, the client accepts
  the root at any date.
- When the file changes, drop the session tickets that you kept. Do the same when you upgrade from a colibri without
  these checks. A start with an old ticket returns `error.Refused`, and `error.TlsRefused` from a pool.
- After `error.Refused`, start the session again without the ticket. After `error.TlsRefused`, close the socket: the pool
  opens another connection, or ends the request with `.refused`.
- Each call skips text lines around its blocks (RFC 7468 §2 and §5.2).
- A call returns `error.Invalid` for a block of another label, an encrypted key, or more than the
  spaces hold.
- `pem.key` returns `error.Invalid` for a key that is neither P-256, RSA nor ML-DSA-87, or that the
  leaf does not carry.
- Decoding authenticates nothing: the operator placed the files.
- Call `key.wipe()` once no session uses the key, and wipe your copy of the file.

### Server identities

- `tls.Server.identities` holds at most one identity per scheme
  ([decision 147](decisions/0147-a-servers-identities-are-one-shape.md)).
- The server signs with ML-DSA-87 when the client offers it, then ECDSA P-256, then RSA-PSS.
- A `tls.Key` holds 7,488 bytes of key space, the size of an ML-DSA-87 key pair.
- `init` returns `error.IdentityRepeated` for two identities of one scheme.
- `init` returns `error.IdentityUnfilled` for a key with no scheme.
- `init` returns `error.IdentityUnavailable` for ML-DSA-87 on a target other than arm64 or x86-64.

### Client certificates

A server can ask its client for a certificate, and admit only the clients whose keys it knows
([decision 202](decisions/0202-a-server-knows-its-clients-by-pins.md)). It works over TCP, with
`tls.record` alone. From
[`examples/client_certificate/main.zig`](../examples/client_certificate/main.zig), the client trusts
the server's pin and presents its own certificate:

```zig
try client_config.init(.{ .trust = .{ .pins = .{ .pins = &known_servers } }, .crypto = crypto });
try tls.record.present(&client_config, try client_held.load(crypto, identity.client));
```

The server names the clients that it admits:

```zig
try tls.record.require_client(&server_config, &known_clients);
```

After the handshake, it reads which client is on the connection:

```zig
const host = server.client_pin_index() orelse return error.ClientUnknown;
```

- A `tls.Pin` is the SHA-256 of a key's DER SubjectPublicKeyInfo. The server judges no name, date or
  issuer of the certificate, and the client proves that it holds the key.
- Call `present` and `require_client` after the configuration's `init`, and before a session starts.
  Keep the pins, the chain and the key in place while a session uses them.
- `present` takes one identity for each scheme, ECDSA P-256 and RSA-PSS. It returns
  `error.IdentityUnavailable` for ML-DSA-87.
- `require_client` returns `error.NoPins` for an empty list.
- The client's `handshake` completes before the server judges the certificate. A client that the
  server refuses reads an alert from its first `decrypt_record`. So the client must not take a
  completed handshake for an admission.
- A client that presents needs space for its whole chain in the output of `handshake`. Without it,
  the handshake fails with `error.OutputTooSmall`.
- A server that asks issues no ticket and accepts none. Each connection proves the key again.
- `server.Engine`, `client.ConnectionPool` and QUIC have no such call.

### QUIC and the assertion hook

- A `tls.quic.Client` or `tls.quic.Server` hands `provider()` and `suite()` to the
  `quic.Connection`.
- A server that sends Retry packets mints and checks their tokens with a `tls.quic.Retry`,
  which holds the program's `stdx.crypto.Context` beside the key.

The crypto module defines `ch_assert_fail`, which panics by default ([decision
172](decisions/0172-colibri-asks-chapulin-once-and-chapulins.md)). A program that reports the
failure its own way declares `chapulinAssertFail` in its root file:

```zig
/// chapulin's module calls this when one of its assertions fails, in place of its own report
/// (decision 172). A program that declares no such function gets chapulin's panic.
pub fn chapulinAssertFail(condition: [*:0]const u8, file: [*:0]const u8, line: c_int) noreturn {
    std.debug.panic("this program stops: chapulin assertion failed: {s} ({s}:{d})", .{ condition, file, line });
}
```

## DNSSEC

From [`examples/dnssec_check/main.zig`](../examples/dnssec_check/main.zig), a resolver asks whether colibri
checks what a record names:

```zig
const algorithm = dnssec.algorithm(13) orelse return error.AlgorithmUnchecked;
const digest_type = dnssec.digest_type(2) orelse return error.DigestUnchecked;
```

It then streams an RRSIG's signed data into a hash and checks the signature:

```zig
fn check(crypto: stdx.crypto.Context, algorithm: dnssec.Algorithm, key: []const u8, signature: []const u8, data: []const u8) dnssec.Error!void {
    var hash = try dnssec.Hash.init(crypto, algorithm, key, signature);
    hash.update(data);
    var digest: [dnssec.constants.protocol.digest_len_max]u8 = undefined;
    try dnssec.verify(crypto, algorithm, key, hash.final(&digest), signature);
}
```

`dnssec` checks algorithms 8, 10, 13, 14 and 15, and digest types 1, 2 and 4, through
`stdx.crypto` ([decision 142](decisions/0142-dnssecs-signature-checks-are-a-module.md)).

- Both lookups return null for any other number, and for every number off arm64 and x86-64.
- Build the signed data yourself (RFC 4034 §3.1.8.1); colibri copies, allocates and reads none.
- Pass `key` as the DNSKEY's Public Key field, in RFC 3110's form for RSA.
- `Hash.init` takes the signature, because Ed25519 hashes it first (RFC 8080).
- `verify` returns `error.SignatureVerificationFailed` for a signature the key does not verify.
- `verify` returns `error.InvalidEncoding` for a key, digest or signature of the wrong form.
- colibri sets no floor on an RSA key's length; the resolver sets it.
- `dnssec.Hash.digest(crypto, digest_type)` starts a plain digest for a DS record (RFC 4034 §5.1.4)
  or one NSEC3 round (RFC 5155 §5).
- `crypto` is the program's one `stdx.crypto.init(features, random)`. It picks the code for the CPU,
  and no check draws random bytes from it.

## QUIC and h3

No example drives `quic.Connection` or `h3.Connection` directly yet.
[`src/testing/quic/udp/udp_peer.zig`](../src/testing/quic/udp/udp_peer.zig) is a whole endpoint
over UDP, and [`src/testing/quic/h3/`](../src/testing/quic/h3) holds an h3 server and client.

| `quic.Connection` call | What it does | Scratch |
| --- | --- | --- |
| `receive` | takes one datagram, with its ECN marking and source address | `quic.Connection.ReceiveScratch` |
| `send` | writes the next datagram colibri has to send, or returns null | `SendScratch(options)` with its `SendScratchOptions` |
| `deadline` | names the next instant the connection needs to run | |
| `on_instant` | runs what that instant is for | |

- Pass a `StreamProvider` to `send`; it gives colibri each stream's bytes as the windows allow.
- `SendScratch(.{})` holds the smallest maximum datagram size of RFC 9000 §14.1.
- Pass `packet_number_skips`, one `u64` drawn from your random source at start
  ([decision 123](decisions/0123-quic-skips-packet-numbers-in-its.md)).
- After each datagram, call `h3.Connection.receive` until it returns null.
- Use the h3 connection's `provider` around your stream provider; h3 serves its control and QPACK
  streams.
- `write_request`, `write_response`, `write_trailers` and `write_data_header` write h3 frames, and
  you send the content after them.
- Each h3 call that writes or reads a frame takes the instant.

To log a connection as qlog ([decision 102](decisions/0102-colibri-writes-qlog-when-its-caller.md)):

- Place a `qlog.Log` with `Log.init(buffer, cpu_features)`, and write its header with
  `Log.start`.
- Pass it as the `qlog` option of the QUIC connection and of the h3 connection.
- Write `log.bytes()` where you want, then call `log.clear()`.
- Use `quic.Connection.attach_log` for a connection that `init` already made.
- `tools/qlog_to_qvis.py` converts a log for qvis.

## Sizes

Every struct a program places has a size fixed at compile time. The table of
[Memory per connection](performance.md#memory-per-connection) gives each engine, pool,
connection and TLS session, and `zig build test` fails when it differs from the build.

- Your read and write buffers, and QUIC's scratch, come on top of those sizes.
- A client that decodes `zstd` or `br` places a `client.ZstdDecoderPool(count)` or
  `client.BrotliDecoderPool(count)` and calls its `init()` once
  ([decision 101](decisions/0101-the-client-and-server-code-content.md)).
- Each module's `constants.zig` names the limits that set the sizes.
