# Decision 202: a server knows its clients by the pins of their keys

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled on 2026-12-24 that two hosts of one operator identify each other with pinned TLS
certificates on both ends, and that colibri gets the change that this needs. **The owner has not ruled
the choices below.** Design §8 step 147 adopted them, and the owner may change or refuse each one.

A colibri server proved its identity, and its client could not. A program whose hosts connect to each
other must know which host opened a connection. chapulin already presents a client's certificate and
judges one, so colibri had only to pass the values.

## The choices

1. **A pin is the one test of a client.** `require_client` takes the SHA-256 of each
   SubjectPublicKeyInfo that the server admits, and the client proves that it holds the key (RFC 9846
   §4.5.2). The server judges no name, no date and no issuer. So a server session still holds no anchor
   and no revocation list, and its size does not change (design §8 steps 63 and 115).
2. **A server that asks always refuses a client with no certificate.** The alert is
   `certificate_required` (RFC 9846 §4.5.1.3). There is no setting that asks and then admits anybody.
3. **`client_pin_index` names the client.** It gives the index of the pin in the program's own list, so
   the program finds its host with no search. It gives null until the client proved its key.
4. **Two calls on a configuration, in `tls.record` alone.** `present` and `require_client` change a
   configuration that `init` made. `tls.Client` and `tls.Server` get no field, because QUIC, the engine
   and the pool read those values too, and would each hold a setting that they do not support.
5. **An output with no space for the certificate ends the handshake with no alert.** chapulin seals the
   record that does not fit, and the alert after it then has a sequence number that the peer cannot open
   (RFC 9846 §5.3). colibri gives the caller the whole records that fitted, and nothing after them.
6. **An empty list of pins gives `error.NoPins`,** and never a halt (decision 187).

## What it beat

- **Fields in `tls.Client` and `tls.Server`.** Each user of those values gets new errors, and a program
  could set a field that QUIC ignores. A server that ignores a request for certificates admits everyone.
- **A CA of the operator's.** A server then needs anchors, revocation lists, a clock and a rule that
  reads a host's name from a certificate. A pin needs none of them. A program that has hundreds of
  clients would want the CA, and no program has asked.
- **A secret that both hosts hold.** Each host could then claim to be any other host.
- **A header or a first message that names the host.** Nothing proves it.

## What stays unbuilt

Each one waits for a program that needs it: a client certificate over QUIC, the calls on
`server.Engine` and `client.ConnectionPool`, a CA for clients, a request that a client may leave
unanswered, and an ML-DSA-87 key for a client, which chapulin has no slot for.
