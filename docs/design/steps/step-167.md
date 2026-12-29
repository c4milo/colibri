# Design §8 step 167: colibri takes the stdx that reads JSON documents, 2026-12-29

[Design §8, the build plan](../../design.md#8-build-plan)

stdx's `json` has the new call `parse_document`, and `uuid.Uuid` has `from_int`, `to_int` and
`parse_lowercase`. This stdx pins the same chapulin as before, 5da9be8f.

No name and no behaviour of colibri changes. A program that links colibri and this stdx has one
version of each.

## Tests

`zig build test` passes with the pin.
