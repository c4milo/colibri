# Design §8 step 155: colibri takes the rotor that splits a long UDP send, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

Rotor 3fc6a58e splits a UDP send of up to 128 datagrams. Linux takes that many in one send, and loopback
hands them over whole. The Rotor before it held 64, so any program on the same machine could stop a colibri
server for h3 with one send. Every program that runs colibri on Rotor needs this version.

stdx 4af769c0 adds `stdx.crypto.cose`, which seals a secret that a program stores in the format of RFC 9052.
A program that needs it beside colibri has to name the stdx that colibri names. colibri itself calls nothing
new.

`zig build bench-memory` prints sizes that are up to 1,216 bytes larger, and docs/performance.md holds them.

## Tests

`zig build test` passes with both pins. The code of colibri did not change.
