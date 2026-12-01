# Design §8 step 89: records open and seal in the caller's storage, 2026-12-01

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 182](../../decisions/0182-a-provider-opens-and-seals-records.md)). The TLS vtable takes
chapulin v0.11.0's in-place calls. Each commit of the step passes `zig build test` alone.

## The names that change

- `tls_provider.VTable` and `tls_provider.Provider`:
  - `decrypt_record(context, input: []u8, plaintext: []u8)` takes `input` mutable.
  - `encrypt_record(context, output: []u8, plaintext_len: usize) SealError!usize` seals the
    plaintext at `output[record_header_len..]` and returns the bytes written.
- `h2.Connection.decrypt` and `h11.Connection.decrypt` take `input: []u8`.
- `h2.Connection.encrypt(target, output, plaintext_len, now_ns)` and
  `h11.Connection.encrypt(target, output, plaintext_len, now_ns)` return the bytes written.
- No program call changes. `server.Engine.receive` and `client.ConnectionPool.receive` already take
  `[]u8`.

## The commits

1. **A test of RFC 9112 §9.8 over chapulin.** The client runs an h11 response that runs until
   the close over `tls.record`'s session. It ends `response` after the server's close_notify,
   and `closed` without one. h11's tests held the rule over a provider of the tests alone.
2. **Records open in the input.** `decrypt_record` opens in the caller's input, and
   `tls.record` copies no record into `receive_buffer`, which then serves the handshake alone.
3. **Records seal in the output.** The server's h2 and h11 write into `Connection.output` past
   the records, and `output_stream` seals there. `TlsSession` drops `sealed`. The client copies
   its plaintext into the socket's output and seals there.

## What ran

Each commit records here what it ran, on what, and what it printed.
