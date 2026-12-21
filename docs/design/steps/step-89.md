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
- **Commit 3.** `encrypt_record` seals the plaintext where the caller wrote it, all of it or none.
  `zig build test` passed on x86-64 Linux, Zig 0.16.0, with the step of the QPACK vectors left
  out.
  - The server's h2 and h11 write into `Connection.output` a record's header past its records.
    `internal.room` gives them the plaintext whose records fit with a KeyUpdate's record free,
    and `internal.wrote` counts what they wrote. `output_stream` and `send_stream` seal that run
    where it lies, and the records go out from the output as cleartext bytes do. A
    `send_stream` with no room seals nothing, as before.
  - `TlsSession` drops `sealed`, so `server.Config.tls_buffer_len(1)` is 69,103 bytes where it
    was 118,271.
  - A send that takes every record frees their room, as a cleartext send does, and the engine
    polls the connection after it. Four tests of the engine held the old behaviour, a send that
    freed no room, and now hold this one.
  - The TCP trace run's census is unchanged, `0x17d28c52`. The endpoint check's census moves to
    `0x2709b090`, and its wire to `0xf19c1d0e`, the same in Debug and ReleaseSafe. Four seeds
    differ, each with a TLS peer. In seed 11 a response of 72,012 bytes went out as 49,161, 75,
    22,220 and 556; it now goes out as 49,121, 22,313 and 556, one record fewer. The old seal
    left the tail that the session's buffer did not hold for a record of its own.
  - The client copies its plaintext into the socket's output at `record_header_len` and seals
    it there. `encrypt_parts` copies a frame's head and data there, as before.
  - Mutations, each `CAUGHT`: `room` keeping no KeyUpdate's record free; `wrote` leaving no
    header before a run; a run starting at the records' end; `room` giving the whole rest of
    the output; a failed seal that does not stop the connection; a sealed run leaving the held
    WINDOW_UPDATE where it was; no close_notify after the last record; a send with no room
    sealing; a copy send sealing nothing; records in flight counted as unsent; a whole send over TLS
    freeing no room; the provider sealing past `writable_len`; the null provider moving its first
    record first; the client copying its plaintext over the record's header; h2 sealing no
    plaintext. Two were `NOT CAUGHT` at first, the held WINDOW_UPDATE and the null provider's
    order. So the test of the KeyUpdate's room now checks the first, and `null_provider_test.zig`
    seals three records in one call.
  - These passed: `tools/tls_accept.sh`, `tools/tls_handshake.sh`, `tools/tls_openssl.sh` with
    OpenSSL 3.5.4, `tools/h2spec.sh --tls`, `tools/h2_server_interop.sh --tls curl nghttp go`,
    `tools/h11_server_interop.sh --tls curl go`, `tools/h2_interop.sh --tls go`,
    `tools/h11_interop.sh --tls go`, `tools/large_transfers.sh`, `tools/h2_windows.sh` and
    `tools/deadlines.sh`.
  - `zig build examples`: 12 of 13. `colibri_shared_rotor` binds `::`, and the container has no
    IPv6, as step 87 found.
  - The server's `seals_per_send_max` limit had no reader then. The owner ruled on 2026-12-01 to
    remove it, and a commit after this step's does. The client's keeps its two loops.
