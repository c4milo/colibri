# Design §8 step 87: chapulin v0.11.0's TCP sessions, through stdx, 2026-11-30

[Design §8, the build plan](../../design.md#8-build-plan)

colibri pins stdx `3f506bc0`, whose `stdx.crypto` is chapulin v0.11.0 (`8f4615ea`). A TCP session
there holds no receive buffer and no send callback. `read` opens one record where it lies, and
`seal` seals the plaintext where the caller wrote it (chapulin's decisions 247 to 252). No public
name of colibri changes, and the bytes on the wire stay as they were.

- **The vtable stays.** Decision 8 fixes `tls_provider.VTable`. Its `decrypt_record` keeps the
  caller's input as it was and writes the plaintext apart from it, and decision 139 has
  `encrypt_parts` take two slices. So the provider of `tls.record` adapts:
  - `tls.record.Client` and `tls.record.Server` hold `receive_buffer`, `receive_len` bytes.
    chapulin uses it as the handshake buffer, and gives it back wiped when the handshake
    completes. Then `open` copies each record into it, has chapulin open it there, and copies the
    plaintext out. `plaintext_in_len` does not change: a record still opens into room for what
    follows its header.
  - `seal` copies the plaintext into the output at `plaintext_offset`, and `encrypt_parts` copies
    both parts there, once each. chapulin seals them where they lie.
  - These copies are the ones chapulin's old calls made inside the session: a record copied in
    and its plaintext copied out, and the plaintext copied into a record.
  - `open` refuses a record before the handshake completes, as chapulin did. The record would
    otherwise be copied into the buffer that the handshake still holds.
- **Room for a KeyUpdate.** chapulin's `seal` writes a KeyUpdate beside its records: the answer
  to a peer's request (RFC 9846 §4.7.3), or the change of an AES-GCM key whose records would
  pass `REC_AES_GCM_RECORDS_MAX` (RFC 9846 §5.5). The provider writes it in front of the
  records. chapulin's `writable_len` now counts no KeyUpdate, and no call says that one is unsent.
  So the provider keeps `key_update_record_len` bytes free when a seal may write one:
  - after `open` reads a record that carries no data, as a KeyUpdate's is, until the next seal.
    Every record after the handshake reaches `open`, since chapulin's `record_in` takes no
    record past the one that completes the handshake.
  - once half of `REC_AES_GCM_RECORDS_MAX` records went out under one AES-GCM key. The provider
    counts each seal's records from their headers, and starts again under the key a KeyUpdate
    installs.
  - Kept on every seal, the room changed what the simulator's checks send, and the test of
    decision 160 lost its one record. Kept as above, the checks give their pinned CRCs.
- **Memory.** A TLS session over TCP is 13,952 bytes smaller, since chapulin's session holds no
  record buffers (chapulin's decision 248). `tls.record.Client` takes 36,672 bytes where it took
  50,624, and `tls.record.Server` 27,856 where it took 41,808. docs/performance.md holds the
  table that `zig build bench-memory` prints.
- **The examples.** Each project pins stdx `3f506bc0` too, so that `--fork` builds one stdx
  (decision 181). A second commit moves each project's colibri pin to this step's commit, once
  that commit is on GitHub.
- **Not taken here.** chapulin's `input_end`, `ch_close_in`, fails a session whose input ends
  with no close_notify (chapulin's decision 252, RFC 9846 §6.1). The vtable has no call for it,
  and decision 8 makes a new member the owner's ruling.
- **Mutations, 16, each `CAUGHT`** against `zig build test-tls test-tls-keylog`: the room kept
  on no seal, and on every seal; `open` not noting that a KeyUpdate may be unsent; a seal that
  leaves it unsent; a seal that counts no record; a KeyUpdate that does not restart the count;
  ChaCha20 keeping room at half the limit; room only past half the limit; the count of the
  first record alone; the KeyUpdate dropped, and written after the records; the plaintext
  copied to the front of the output; `encrypt_parts` writing its data over the head's last
  byte; `open` handing over no plaintext, and copying one byte less of the record; and `open`
  reading before the handshake completed. That last one was `NOT CAUGHT` at first, so a test now
  requires the handshake's buffer to stay as it was. The room's tests are new, in
  `record_room_test.zig` and `record_keylog_test.zig`.
- **Run on x86-64 Linux, Zig 0.16.0,** on `012a59c3` with this step's commits:
  - `zig build test`: 4,486 of 4,488 passed, 2 skipped. The session could not fetch
    `qpackers/qifs`, so the run left out the step of the QPACK vectors, which reads no TLS.
  - `zig build test-tls test-tls-keylog -Dcpu=x86_64`, with no AES instructions: 184 of 184.
  - `zig build examples`: 12 of 13. `colibri_shared_rotor` binds `::`, and the container has no
    IPv6, as step 77 found.
  - These passed: `tools/tls_handshake.sh`, `tools/tls_accept.sh`, `tools/tls_openssl.sh` with
    OpenSSL 3.5.4, `tools/large_transfers.sh`, `tools/h2_windows.sh`, `tools/h2spec.sh --tls`,
    `tools/h2_server_interop.sh --tls curl nghttp go`, `tools/h11_server_interop.sh --tls curl
    go`, `tools/h2_interop.sh --tls go`, `tools/h11_interop.sh --tls go` and
    `tools/deadlines.sh`.
  - `tools/h2_interop.sh` and `tools/h11_interop.sh` first halted in the test client: its 64th
    pool ran past the pools' memory. The commit before this one places each pool at its
    alignment, which the smaller session made a different size.
  - The judge ran `bench/run.sh --h11 --h3` on 2026-12-01, `b5ea4045`, main with this step,
    against `v0.24.0`, in both jobs of run
    [46562898415](https://github.com/c4milo/colibri/actions/runs/46562898415) on the
    `ubuntu-24.04-arm` runner. Every h2 and h3 input stayed within the noise. `h11-tls-many` lost
    by user instructions in both jobs: 1.0131 and 1.0124 of the base, 19,086 and then 19,335 a
    request in the first job. `h11-tls-one` won by 0.9935 and 0.9936. The two copies of each record
    that `open` makes are the likely cost, which step 89 removes.
