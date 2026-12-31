# Design §8 step 173: colibri takes the stdx that limits the work of a regular expression, 2026-12-31

[Design §8, the build plan](../../design.md#8-build-plan)

stdx can now count and limit the work of a regular expression, and give the place of an error in a pattern.
It pins the same chapulin as before, 5da9be8f.

No name and no behaviour of colibri changes, because colibri uses no regular expressions. A program that links
colibri with other libraries that use stdx needs one stdx for all of them.

## Tests

`zig build test` passes with the pin.
