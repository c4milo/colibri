# Design §8 step 161: colibri takes the chapulin with the usual names, 2026-12-27

[Design §8, the build plan](../../design.md#8-build-plan)

This stdx pins chapulin 86628717. Two names that step 159 left change with it: `seal_room` of a TLS
session is `seal_len_max`, and the status `needs_room` of a codec is `needs_space`. No public name of
colibri changes.

A client now takes a server that sends more than four certificates (RFC 9846 §4.5.1). `api.stripe.com`
sends five. chapulin still reads at most three of the first four, and no memory size changes.

## Tests

`zig build test` passes with the pin.
