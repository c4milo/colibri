# Design §8 step 98: a seal keeps room for a KeyUpdate only when it writes one, 2026-12-02

[Design §8, the build plan](../../design.md#8-build-plan)

colibri pins stdx `26bd6466`, whose `stdx.crypto` is chapulin v0.12.0 (`89d5695b`). Each TCP
session there holds `seal_room`. It answers the most plaintext one seal takes when its records and
the KeyUpdate record it writes share one buffer (chapulin's decision 253,
[chapulin#236](https://github.com/c4milo/chapulin/issues/236)). No public name of colibri changes.

- **The provider asks chapulin.** Step 87 had the provider guess when a seal may write a
  KeyUpdate. It kept `key_update_record_len` bytes free in two cases:
  - after `open` read a record that carried no data, until the next seal.
  - once half of `REC_AES_GCM_RECORDS_MAX` records went out under one AES-GCM key.

  `writable` now returns `seal_room`. chapulin counts the KeyUpdate's record only for a seal that
  writes one: the answer to a peer's request (RFC 9846 §4.7.3), or the change of an AES-GCM key at
  its limit (RFC 9846 §5.5). It reads the rule that its seal reads, so the room and the record
  cannot disagree.
- **What goes.** The provider's state loses `key_update_may_be_owed` and `records_sealed`, and
  `record_provider.zig` loses `record_count`. A record that carries no data and requires no
  answer no longer takes room from the next seal: a NewSessionTicket, or a KeyUpdate that asks
  for none.
- **The examples.** Each project pins stdx `26bd6466` too, so that `--fork` builds one stdx
  (decision 181). A second commit moves each project's colibri pin to this step's commit, once
  that commit is on GitHub.
- **Mutations, 4, each `CAUGHT`** against `zig build test-tls test-tls-keylog`: the room counts no
  KeyUpdate, as `writable_len` does; the room for a KeyUpdate kept on every seal; the KeyUpdate
  dropped; and the KeyUpdate written after the records.

## Check

`zig build test-tls test-tls-keylog`:

- `record_room_test.zig`: under AES-128-GCM, the client seals 2^24 - 1 records of one byte. The
  room of the next seal then holds one byte with the KeyUpdate's record, and none in one byte
  less. That seal writes both, and the seal after it keeps no room. This test replaces the one
  that set the provider's count by hand. Each AES-GCM key seals the same records at most, so one
  suite runs, and a host without the AES instructions skips it.
- `record_keylog_test.zig`: a KeyUpdate that asks for no answer leaves the next seal's room as it
  was. A KeyUpdate that asks for one keeps the room until a seal writes the answer, as before.

Run on x86-64 Linux, Zig 0.16.0:

- `zig build test`: 4,521 of 4,523 passed, 2 skipped.
- `zig build test-tls test-tls-keylog`: 188 of 188. With `-Dcpu=x86_64`, with no AES
  instructions: 186 of 188, and the AES-GCM test skipped in each.
