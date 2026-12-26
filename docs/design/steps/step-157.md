# Design §8 step 157: colibri takes the stdx that signs a certificate, 2026-12-26

[Design §8, the build plan](../../design.md#8-build-plan)

stdx 65483339 has `stdx.crypto.certificate_request.sign_certificate`, with which a private authority
answers a request for a certificate. Its chapulin can also build `libssl` and `libcrypto` for a C program. A
program that needs either beside colibri has to name the stdx that colibri names. colibri itself calls
nothing new.

`zig build bench-memory` prints the sizes that docs/performance.md already holds.

## Tests

`zig build test` passes with the pin. The code of colibri did not change.
