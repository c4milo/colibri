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

- **Commit 1.** h11's secure close mutated, as always true and as true for any close over TLS:
  each `CAUGHT` by the new test against `zig build test-client`.
- **Commit 2.** `tls.record`'s `open` opens the record in the caller's input, and copies only its
  plaintext. `zig build test` passed on x86-64 Linux, Zig 0.16.0, with the step of the QPACK
  vectors left out, as in step 87.
  - The TCP trace run hashed `to_server` after the run, when the server had opened records in
    it. chapulin's handshake already opened its records there, so the pinned CRC covered the
    client's Finished flight decrypted. The run now hashes each send as it goes out, and pins
    `0x17d28c52` in place of `0xd0376fc1`. The tree of commit 1, hashed the same way, gives
    `0x17d28c52` too, so each of the 64 seeds sends the bytes it sent before.
  - Mutations, each `CAUGHT`: `open` copying no plaintext out; checking no room for it; reading
    one byte short of the record; reading a copy of the record; the run hashing no send; the run
    hashing the bytes the server read.
