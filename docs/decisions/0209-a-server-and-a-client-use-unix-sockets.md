# Decision 209: an `.attached` server takes connections that the program accepted, and a client connects to a Unix socket

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner approved a written design that needs these calls. The owner has not ruled the names and the choices below.
Design §8 step 163 adopts them.

Context:

- Programs of one computer often talk over Unix sockets. The file permissions of the path say who may connect, and no
  port is open to the network. gRPC names such a server `unix:<path>`.
- A program may also have one listener for each of its clients. The listener then says who the client is, and no
  message can claim another name.
- `colibri.Server` bound one IP address, and `colibri.Client` connected to IP addresses alone. A program on
  `.hosted` could use any socket, with an adapter of its own to Rotor
  ([decision 205](0205-a-server-and-a-client-join-the-programs-reactor.md)).

## The choices

1. **The program listens and accepts, and `add_connection(socket, user_data)` gives the socket to an `.attached`
   server.** The program keeps what only it knows: how many listeners there are, the permissions of each path, and how
   many connections each one may have. The server owns the socket after the call and closes it. After an error the
   socket is still the program's.
2. **`user_data` is a number of the program's, and a route reads it with `ctx.connection_user_data()`.** Rotor and
   io_uring use the same term for the same thing. `server.Engine.Accepted` has the field too, so a program on `.hosted`
   or on the engine gets the same. It is null for a connection of the server's own listener, for QUIC,
   and once the connection ended. A 0 there would name the program's first listener, and a route could take one client
   for another.
3. **`has_connection(added)` says whether the server still holds the socket.** A program that allows each listener one
   connection accepts the next one when it is false. The value that `add_connection` returns names one connection, and
   never a later one in the same slot.
4. **`Config.host = null` binds nothing.** The server then serves only what the program gives it. A server that binds
   an address may take added connections too. `port()` then has no port to return, and halts.
5. **`ClientConfig.unix_path` takes the place of `destination`.** Every connection of the client goes to that path. The
   client offers no HTTP/3, which runs over UDP. A path that is empty or too long for the system is
   `error.UnixPathInvalid` at `init`. `.private` has it too.
6. **TLS stays a choice of the program.** An added connection runs TLS when the server has an identity. With no
   identity it runs cleartext, as each other connection of the server does.
7. **`client_address()` is null for a Unix socket,** which has no IP address. It gives an address for a TCP socket that
   the program accepted.

## What it beat

- **`Config.unix_path` on the server.** One path gives no number for each listener, and its permissions, its removal
  and its bound of connections would each need an option.
- **A server for each listener.** Each one holds its engine and its buffers, so the memory grows with the listeners and
  not with the connections.
- **A header that names the client.** A client writes its headers, so it can claim to be another one.
- **The credentials of the peer (`SO_PEERCRED`).** They name a process and a user, and two clients can have the same
  user. A program can still read them before it calls `add_connection`.
- **A pointer in place of a number.** The program would have to keep it alive for as long as the connection runs. A
  number can be an index.

Cost: 16 bytes for each TCP connection of the server, and the path in each client.
