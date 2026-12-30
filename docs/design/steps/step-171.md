# Design §8 step 171: colibri takes the stdx that can write ASCII-only JSON, 2026-12-29

[Design §8, the build plan](../../design.md#8-build-plan)

stdx can now escape each character outside ASCII when it writes JSON, and it can write XML. It pins the
same chapulin as before, 5da9be8f.

No name and no behaviour of colibri changes. A program that links colibri with other libraries that use
stdx needs one stdx for all of them. A program that calls `json.encode_value` or `json.ValueEncoder` of this
stdx must name the characters that it escapes, in the new option `escapes`.

## Tests

`zig build test` passes with the pin.
