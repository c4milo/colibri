# Design §8 step 174: colibri takes the stdx that has X-Wing, 2026-12-31

[Design §8, the build plan](../../design.md#8-build-plan)

stdx now has X-Wing, AES-256-GCM and ChaCha20-Poly1305, for programs that encrypt files. It pins a newer
chapulin, bfdb8eab. sapo uses this stdx too, so colibri takes that sapo, and a build fetches one stdx.

No name and no behaviour of colibri changes, because colibri uses none of the three. A few types take up to
704 bytes more, and [the table of their sizes](../../performance.md) has the new numbers.

## Tests

`zig build test` passes with the two pins.
