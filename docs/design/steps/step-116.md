# Design §8 step 116: chapulin v0.15.0 through stdx 2d37fbe, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

chapulin v0.15.0 holds three fixes and runs ML-DSA-87 and ML-KEM-768 faster. stdx pins it at
commit 2d37fbe (stdx's design §8 step 60), and colibri pins that stdx commit. The owner asked for
the bump on 2026-12-14. No public name changes.

- **What chapulin v0.15.0 changes for colibri.**
  - A QUIC seal refuses a packet number that is not above the last one its space sealed, and one
    of 2^62 or more (chapulin's decision 316, RFC 9000 §12.3). Before, a caller that sealed one
    number twice under one key repeated the AEAD nonce.
  - A server refuses a ClientHello whose binder count differs from its PSK count, and a retried
    ClientHello that adds a PSK (RFC 9846 §4.3.11 and §4.2.2). It sends illegal_parameter.
  - RSA-PSS verification refuses an even modulus.
- **Why no connection sees the new refusal.** `packet_build.plan` takes each number from its
  space with `next_number`, which spends it once, and no code resets a space. A seal that the
  suite refuses took no number in chapulin, so the seal after a key update keeps its number.
- **What a program that calls the suite sees.** chapulin answers the new refusal as it answers
  the confidentiality limit of RFC 9001 §6.6, and gives no call that tells the two apart. So the
  suite of `tls.quic` returns `error.ConfidentialityLimitReached` for both. The owner ruled on
  2026-12-14 for that answer, with no new name in `crypto.suite.SealError`. The alternatives it
  beat:
  - A count of the last number in colibri's suite, 24 bytes a session, which repeats chapulin's
    check.
  - A new result code of chapulin's, which needs a release of chapulin and one of stdx first.
- **Memory.** chapulin's `ch_quic` holds the next number of each space. `tls.quic.Client` goes
  from 111,040 to 111,072 bytes, and `tls.quic.Server` from 96,240 to 96,272. `server.Engine(.{})`
  goes from 49,794,080 to 49,794,592 bytes, and `client.ConnectionPool(.{})` from 597,200 to
  597,232. docs/performance.md holds the table.
- **The examples.** The five examples that pin stdx move with it, so a build with `--fork` takes
  one stdx.
- **The checks.**
  - `src/tls/quic/quic_packet_number_test.zig` seals a 1-RTT packet. A seal of the same number,
    and a seal of a lower one, must return `error.ConfidentialityLimitReached`. The next number
    must seal, and the server's space must take the number that the client's space refused.
  - 2 mutations, each **CAUGHT** by `zig build test-tls`: the pin of stdx 793beb4, which holds
    chapulin v0.14.0; and the refusal answered as `error.KeysUnavailable`.
  - `zig build test` passes on x86-64 Linux: 444 of 444 steps, and 4,604 of 4,606 tests with 2
    skipped.
  - `zig build examples` passes at the examples' new stdx pin: 16 of 16 steps.
