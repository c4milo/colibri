# Design §8 step 168: colibri takes the stdx that reads XML documents, 2026-12-29

[Design §8, the build plan](../../design.md#8-build-plan)

stdx has the new module `encoding.xml`, which reads XML documents as events or into Zig structs. This
stdx pins the same chapulin as before, 5da9be8f.

No name and no behaviour of colibri changes. A program that links colibri with other libraries that
use stdx needs one stdx for all of them. With this one, the program can read XML too.

## Tests

`zig build test` passes with the pin.
