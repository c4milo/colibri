# Design §8 step 149: colibri takes the stdx that encrypts stored data, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

stdx 656486d1 adds `stdx.crypto.xchacha20` and `stdx.crypto.certificate_request`. A program that needs
them beside colibri has to name the stdx that colibri names. That stdx holds a newer chapulin
(3d792714), whose calls changed. colibri itself calls nothing new.

## What a program must change

| Call | Change |
| --- | --- |
| `dnssec.Hash.init`, `dnssec.Hash.digest`, `dnssec.verify` | The first argument is the program's `stdx.crypto.Context`. |
| `tls.quic.Retry` | The new field `crypto` is the program's `stdx.crypto.Context`. |
| `tls.record.ClientConfig`, `tls.quic.ClientConfig` | Keep the configuration in place, and do not call `init` again, while a session uses it. A pool already does so. |
| `tls.constants.limits.server_anchors_max` | It is gone. It was 0. |

chapulin now picks the code for the CPU in these calls too, and it takes the CPU from the context, as a
session does (decision 175).

## What else changes

- **A client's sessions share one array of trust anchors.** Each TLS session held the 256 anchors of
  `anchors_max` before. Now `ClientConfig` holds them, and each session points at them (chapulin's
  decision 324). That is 14,336 bytes less in each session.
- **`server_anchors_max` is gone.** It was 0, and it told chapulin to give a server's session no
  anchors (step 63). chapulin's `Limits` has no such field now, because no session holds anchors.
- **A session has no room for its client's certificate by default.** It is 2,592 bytes, which a client's
  session never used.
- **A server over TCP asks for that room.** `tls.record.require_client` needs it, so `tls.record.Server`
  keeps it. `tls.quic.Server` has no such call, so its session gets smaller.

| Struct | Before | After |
| --- | ---: | ---: |
| `tls.record.Client` | 45,792 | 28,864 |
| `tls.quic.Client` | 111,096 | 94,360 |
| `tls.record.Server` | 30,864 | 30,880 |
| `tls.quic.Server` | 96,296 | 93,896 |

## Tests

- The DNSSEC tests make their context with a random source that panics, so a hash or a check that draws
  a byte fails them.
- A client that trusts two CAs completes a handshake with a chain to the second one. No test gave a
  client two anchors before.
- The bundle test reads the second anchor of a file too.

## Mutations

`zig build test-tls` or `test-dnssec` ran on each one. All six are CAUGHT:

- `tls.record.Server` asks for no room for its client's certificate.
- A client's sessions take one anchor less than the configuration holds.
- Each anchor of a configuration takes the name of the first one.
- The bundle reader gives the first anchor at each place.
- A Retry token lives one second longer than its server says.
- A SHA-384 digest of a DS record is a SHA-256.

The tests did not catch the third and the fourth at first. The two tests of a second anchor are new for
that reason.

## The review of 2026-12-26

Three reviews found no fault in what the code does. They changed this:

- docs/usage.md says how long a configuration has to stay as it is, because a session reads its anchors.
- `config.server_limits_of` is gone. `tls.record` adds the one length that its server needs.
- The size of an anchor is corrected: seven words, and not eight.

One proposal is not taken: a server over TCP that never calls `require_client` still holds the 2,592
bytes. To leave them out, the server's type needs an option, which is a change of its own.

## Checks met

Run in an x86-64 Linux container:

- `zig build test --summary failures` passes. It runs the lint, `router-check` and the comparison of
  `bench-memory` too.
- `zig build examples` passes, with this colibri in place of the pinned one.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- Each example pins the commit that holds the change (decision 181).

The tests did not run on macOS there, and `zig build verify` and the benchmarks did not run.
