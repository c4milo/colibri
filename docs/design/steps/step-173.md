# Design §8 step 173: colibri takes the stdx that counts the work of a regular expression, 2026-12-31

[Design §8, the build plan](../../design.md#8-build-plan)

stdx now counts and limits the work of a regular expression, and says where a pattern is wrong. colibri uses
no regular expression. This stdx pins the same chapulin as before, 5da9be8f.

No name and no behaviour of colibri changes. A program that links colibri with other libraries that use
stdx needs one stdx for all of them.

## Tests

`zig build test` passes with the pin.
