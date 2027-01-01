# Decision 214: the read timeout of a client is on by default

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled this on 2027-01-01. It amends [decision 206](0206-a-client-has-a-read-timeout.md), which left the limit off.

`client.Timeouts` already limited a TCP connect and a TLS handshake to 10 s each. A server that took the request and then
sent nothing had no limit, so a program that did not know `read_ns` could wait forever.

1. `client.Timeouts.read_ns` is 60 s by default, `client.constants.policy.read_timeout_ns`. nginx's `proxy_read_timeout`
   is the same limit with the same default.
2. Null still turns the limit off. A program needs null or a longer time when its server can be silent for 60 s after
   the whole request went out: a stream of events with long pauses, a gRPC response stream with no message for a
   while, or an answer that takes long. A request that waits for the program's next piece has no limit (decision 206).
3. All other rules of decision 206 stay. QUIC keeps its idle timeout, which is 30 s by default.

Alternatives that lost:
- No limit by default. Decision 206 chose it to keep quiet streams of events open in programs that exist. Such
  a program now gets `closed` after 60 s, and its author can set null. A program that waits forever gives no sign.
- A limit on the whole request. It ends a large download that works.
