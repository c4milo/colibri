# Design §8 step 164: colibri takes the stdx that makes root certificates, 2026-12-28

[Design §8, the build plan](../../design.md#8-build-plan)

stdx's `crypto.certificate_request` has two new calls, `sign_root` and `sign_intermediate`. With them a
program makes the certificates of its own private authority. This stdx pins chapulin 5da9be8f.

No name and no behaviour of colibri changes. A program that links colibri and this stdx has one
version of each.

## Tests

`zig build test` passes with the pin.
