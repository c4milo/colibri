# Design §8 step 162: colibri takes the stdx that signs a certificate for a client, 2026-12-27

[Design §8, the build plan](../../design.md#8-build-plan)

stdx's `crypto.sign_certificate` has a purpose: a server's certificate, by default, or a client's (RFC
5280 §4.2.1.12). In mutual TLS, a server that checks its clients refuses a certificate for servers. So
a private authority can now sign what a `colibri.Client` presents. This stdx pins chapulin eb371de9.

No name and no behaviour of colibri changes. A program that links colibri and this stdx has one
version of each.

## Tests

`zig build test` passes with the pin.
