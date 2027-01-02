# Design §8 step 178: the read timeout of a client is on by default, 2027-01-01

[Design §8, the build plan](../../design.md#8-build-plan)

[Decision 214](../../decisions/0214-the-read-timeout-of-a-client-is-on.md) sets `client.Timeouts.read_ns` to 60 s by default. It was
null. The new name is `client.constants.policy.read_timeout_ns`.

A program whose server can be silent for longer while a request is open must set `read_ns` to null or to a longer time.

Six examples that run a pool on their own loop now call `on_instant` at the end of each turn, after the reads. Two
others called it before they read the TCP socket, and now read first. Without that call, a pool never
applies its limits.

## Tests

`src/colibri/client_handshake_deadline_test.zig` has a server that takes a request and never answers, and a client with
the default limits. The request ends `closed` after 60 s.

## Mutations

Each one runs `zig build test-colibri`.

| Mutation | Result |
| --- | --- |
| `Timeouts.read_ns` is null by default | CAUGHT |
