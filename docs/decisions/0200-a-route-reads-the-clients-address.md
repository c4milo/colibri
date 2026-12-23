# Decision 200: a route reads the client's address

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

**The owner has not ruled this decision.** Design §8 step 145 adopted it on 2026-12-23, and the
owner may change it or refuse it. It extends
[decision 72](0072-the-caller-names-the-peer-address.md) to TCP, and adds one system call to
the Rotor host of [decision 159](0159-colibriclient-and-colibriserver-take-a-host.md).

A server that limits requests by address, or that logs them, needs the client's address in its
routes. Over QUIC the program gives colibri the address of each datagram, and no route could read
it. Over TCP colibri never got it: `accept` took a socket's TLS choice alone. A program on
`.private` could not add it, since colibri accepts its sockets.

## The choices

1. **`ctx.client_address()` returns a `?server.Address`.** Each route, middleware hook and
   `error_handler` reads it the same way over h11, h2 and h3.
2. **The program gives a TCP client's address to `accept`.** `server.Engine.Accepted` gains
   `client_address`, null by default, and `server.Engine.client_address(connection)` gives it
   back. colibri compares and reads nothing of it.
3. **Over QUIC it is the last validated address.** RFC 9000 §9.3.1 lets a peer write the address of
   another host in its datagrams. A request in such a datagram counts for the address where the
   client was shown to be, until the client answers a PATH_CHALLENGE at the new one.
4. **A host completes an accept with `.accepted_from`.** It carries the address. `.accepted`
   stays, for a host that does not know the address, so each host that exists compiles and runs.
5. **`.private` calls getpeername(2) once for each socket that it accepts.** Rotor's accept gives
   no address, and Rotor has no call that asks for one. `src/colibri/rotor_host_address.zig` makes
   the call, as `rotor_host_entropy.zig` calls the system for entropy. When the system gives no
   address, the client is served and its address is null.
6. **Null means that the address is not known.** An address of no bytes gives null too. colibri
   puts no other address in its place.

Point 5 goes past the words of non-negotiable 1 in `CLAUDE.md`, which says that `.private` runs "on
Rotor's own calls". The owner's ruling decides whether those words change or the call moves to
Rotor. This decision changes no rule.

## What it beat

- **A call of Rotor, such as `rotor.sync.peer_address`.** It keeps every system call but the
  entropy's in Rotor. Rotor's decision 34 leaves the address of an accepted socket to the program
  that uses Rotor, so the call needs a ruling there first. The choice stays open: only
  `rotor_host_address.zig` changes if Rotor gets the call.
- **An address on `.accepted` itself.** Each host that exists would stop compiling.
- **The address on `server.Request`.** It is 24 bytes, copied for each request, and a connection's
  requests share one. The context asks the engine when a route asks the context.
- **The address of the active QUIC path.** A client could send requests in the name of a victim,
  and use up the victim's limit.
- **The address from `Forwarded` or `X-Forwarded-For`.** Any client can write them. The program
  knows whether a proxy that it trusts is in front, and colibri does not.

## What it costs

- Each TCP slot of an engine holds 24 bytes more, and each engine 16 more. `docs/performance.md`
  holds the sizes.
- A request context keeps its size: one pointer to the engine's state replaces the pointer to its
  instant.
- `.private` makes one more system call for each connection, and none for a request.
- A program that builds a `server.Engine.Accepted` or a `Completion.Result` compiles as before. One
  that names every member of `Completion.Result` in a `switch` must name `accepted_from`.
