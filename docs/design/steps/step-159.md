# Design §8 step 159: the usual words for names, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

The code called the free part of a buffer its room. It used heard, told and speaks for what a peer
sent, what a program knows and what a connection negotiated. A reader had to learn each word. On
2026-12-26 the owner asked for the terms that programmers know, in every library, and for a lint
rule that keeps the other words out.

## The change

The names a program reaches:

| Before | After |
| --- | --- |
| `quic.version.speaks` | `quic.version.is_supported` |
| `speaks_h2` of a TLS provider | `negotiated_h2` |
| `speaks` of a QUIC TLS provider | `negotiated` |
| `error.NoRoom` of the simulator's pipe | `error.NoSpaceLeft` |
| each other `room` | `space`, and `capacity` in `quic`, where a space holds packet numbers (RFC 9000 §12.3) |

No behaviour and no value of a limit changes. `needs_room` is a name of stdx, and `seal_room` a
name of chapulin: each changes with its pin. The proofs in `spec/lean` and the records of the
earlier steps keep their words.

The lint rule standard-terms, pepegrillo's, refuses such a word in a name. pepegrillo's pin moves to
the commit that has the rule.

## Checks

| Mutation | Result |
| --- | --- |
| a variable `silence_ns` in the canary tree | **CAUGHT**: `zig build lint` requires the finding |
