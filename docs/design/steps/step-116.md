# Design §8 step 116: chapulin v0.15.0 and its x86-64 kernels through stdx 0d5e710, 2026-12-14

[Design §8, the build plan](../../design.md#8-build-plan)

chapulin v0.15.0 holds three fixes and runs ML-DSA-87 and ML-KEM-768 faster. stdx pins it at
commit 2d37fbe (stdx's design §8 step 60). At commit 0d5e710 stdx also sets each x86-64 bit of
chapulin's description of the CPU (stdx's design §8 step 61), and colibri pins that stdx commit.
The owner asked for the bump on 2026-12-14, and for the AVX-512 kernels the same day. No public
name changes.

- **What chapulin v0.15.0 changes for colibri.**
  - A QUIC seal refuses a packet number that is not above the last one its space sealed, and one
    of 2^62 or more (chapulin's decision 316, RFC 9000 §12.3). Before, a caller that sealed one
    number twice under one key repeated the AEAD nonce.
  - A server refuses a ClientHello whose binder count differs from its PSK count, and a retried
    ClientHello that adds a PSK (RFC 9846 §4.3.11 and §4.2.2). It sends illegal_parameter.
  - RSA-PSS verification refuses an even modulus.
- **What stdx 0d5e710 changes for colibri.** On x86-64, stdx set chapulin's `avx2` and `vaes`
  bits alone. It now sets `avx512`, `avx512_ifma`, `bmi2_adx` and `bmi1` too, where the program's
  `CpuFeatures` hold the features. colibri changes no code: each TLS value takes the program's
  `stdx.crypto.Context`, and stdx maps its features (decision 175).
  - A session on such a CPU runs AES-GCM on the 512-bit registers, and ChaCha20, Poly1305 and
    RSA on AVX-512 IFMA.
  - It runs X25519, P-256 and RSA signing on MULX, ADCX and ADOX, and SHA-3 on ANDN and RORX.
  - A program that does not want a kernel clears its feature in the `CpuFeatures` value that it
    passes to `stdx.crypto.init`: `avx512` for AES-GCM, `avx512_ifma` for the IFMA kernels.
  - stdx's decision 87, as amended a fifteenth time, holds chapulin's figures. On some Intel
    CPUs the first record after a quiet period takes longer on the 512-bit registers.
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
- **Memory.** Two changes add bytes to each TLS session inside QUIC, and none to one over TCP.
  - chapulin's `ch_quic` holds the next number of each space: 32 bytes more a session.
  - stdx's `CpuFeatures` holds three more fields, and takes 32 bytes where it took 30. A
    `stdx.crypto.Context` holds three copies of it. A session takes 24 bytes more.
  - `tls.quic.Client` goes from 111,040 to 111,096 bytes, and `tls.quic.Server` from 96,240 to
    96,296. `server.Engine(.{})` goes from 49,794,080 to 49,795,056 bytes, and
    `client.ConnectionPool(.{})` from 597,200 to 597,336. docs/performance.md holds the table.
- **The examples.** The five examples that pin stdx move with it, so a build with `--fork` takes
  one stdx.
- **The checks.**
  - `src/tls/quic/quic_packet_number_test.zig` seals a 1-RTT packet. A seal of the same number,
    and a seal of a lower one, must return `error.ConfidentialityLimitReached`. The next number
    must seal, and the server's space must take the number that the client's space refused.
  - 3 mutations, each **CAUGHT**. `zig build test-tls` catches two: the pin of stdx 793beb4,
    which holds chapulin v0.14.0, and the refusal answered as `error.KeysUnavailable`.
    `zig build test` catches the third, the pin of stdx 2d37fbe, at the memory table's test.
  - `zig build test` passes on x86-64 Linux: 444 of 444 steps, and 4,604 of 4,606 tests with 2
    skipped.
  - `zig build examples` passes at the examples' new stdx pin: 16 of 16 steps.
  - Four checks pass on a Xeon that holds AVX-512 F, BW, VL and IFMA, VAES, VPCLMULQDQ, BMI1,
    BMI2 and ADX. Each endpoint detects the CPU, so each ran chapulin's kernels for them.
    - `tools/tls_handshake.sh`: colibri's client and Go's server, under TLS_AES_128_GCM_SHA256.
    - `tools/tls_accept.sh`: colibri's server and Go's client, under TLS_AES_256_GCM_SHA384 and
      x25519.
    - `tools/quic_loopback.sh`: one handshake and one stream.
    - `tools/quic_udp.sh`: 3,101,000 bytes byte for byte under TLS_AES_256_GCM_SHA384, and
      under TLS_CHACHA20_POLY1305_SHA256.
