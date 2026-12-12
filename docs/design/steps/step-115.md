# Design §8 step 115: no TLS session holds a certificate revocation list, 2026-12-12

[Design §8, the build plan](../../design.md#8-build-plan)

[#178](https://github.com/c4milo/colibri/issues/178). colibri v0.28.0 takes chapulin v0.14.0
through stdx 0.10.0, and each TLS session grew. The owner ruled on 2026-12-12 for a limit of no
certificate revocation lists. No public name changes.

- **Where the bytes went.** `tls.record.Client` grew by 9,376 bytes, from 36,672 to 46,048. clang
  dumped the record layouts of chapulin's host TCP object at v0.12.0 and at v0.14.0, under the
  defines stdx builds it with. The layouts and the sizes of the Zig session split the growth:
  - 6,144 bytes: the 256 trust anchors of `anchors_max`. chapulin's `ch_trust_anchor` grew from
    32 to 56 bytes, for an anchor's certificate and its `CH_ANCHOR_RFC5280` flag (chapulin's
    decision 296).
  - 2,688 bytes: chapulin's handshake state. 2,616 of them are `x509_client_leaf_info`, where a
    server keeps the key of a client's certificate, up to an ML-DSA-87 key of 2,592 bytes
    (chapulin's decision 257). The object has both roles, so each session holds it, a client's
    too.
  - 272 bytes: chapulin's session and its copy of `ch_cfg`. The copy holds the fields that ask a
    client for a certificate, and the client's own certificates.
  - 256 bytes: 16 certificate revocation lists, chapulin's default `crls_max`, in each session.
  - 16 bytes: chapulin's Zig session around them.
- **Each server session** grew by the same C state, 2,960 bytes, and by the 256 bytes of lists.
- **Why no session needs a list.** chapulin checks a client's chain against the lists on a server
  that requests a certificate from its client (RFC 9846 §4.4.2). A colibri server requests none,
  and a client reads no list. chapulin's own `Server.check` passes 0.
- **The change.** `crls_max` is 0, a named limit. `config.limits_of` and
  `config.server_limits_of` give it to every session of `tls.record` and `tls.quic`.
- **Memory.** Each of the four session types takes 256 bytes less: `tls.record.Client` 45,792,
  `tls.record.Server` 30,864, `tls.quic.Client` 111,040 and `tls.quic.Server` 96,240.
  `server.Engine(.{})` goes from 49,798,176 to 49,794,080 bytes.
- **What colibri cannot remove.** The anchors' growth and the key of a client's certificate are
  chapulin's. colibri's `anchors_max` stays 256, the owner's limit of decision 141. A build
  option of chapulin that drops a server's state for a client's certificate would remove the
  2,616 bytes and the fields of `ch_cfg`.
- **The checks.**
  - A test of `tls.record` and one of `tls.quic` require both limits to hold no lists. The test
    of decision 137 pins `crls_max` at 0.
  - 3 mutations, each **CAUGHT** by `zig build test-tls`: `crls_max` at 16, which both tests
    catch; the client's limits without `crls_max`, which then takes chapulin's 16; and the
    server's limits without it.
  - `zig build test` passes on x86-64 Linux: 444 of 444 steps, and 4,602 of 4,604 tests with 2
    skipped.
