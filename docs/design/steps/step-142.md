# Design §8 step 142: a websocket connection says it holds unsent frames, 2026-12-21

[Design §8, the build plan](../../design.md#8-build-plan)

Decision 191 gave `websocket.Connection` the check `owes()`: whether the connection holds a Pong
or a Close frame of its own that `write_pending` has not written. On 2026-12-21 the owner refused
`owes` and the examples' `write_owed` by name, and chose `has_unsent_frames`, as the server's
flag `has_unsent` reads. The name departs from the `X_due` form of
[issue 134](https://github.com/c4milo/colibri/issues/134), by the owner's choice.

## Goal

The check a program makes before `write_pending` says what it checks: whether the connection
holds frames it has not sent.

## The change

| Before | After |
| --- | --- |
| `websocket.Connection.owes` | `websocket.Connection.has_unsent_frames` |
| the fields `pong_owed`, `close_owed` and `close_owed_code` | `pong_unsent`, `close_unsent` and `close_unsent_code` |
| `write_owed` and `owed_frames_max` of `examples/websocket` and the test endpoints | `write_unsent_frames` and `unsent_frames_max` |
| the test support's `owed_of` | `unsent_frame_of` |

The comments of the module, its tests, the test endpoints, the hostile check and the example say
what the connection holds unsent where they said what it owes. So does the WebSocket section of
docs/usage.md.

`write_pending` keeps its name. The change moves no check.

## Who it breaks

A program that calls `owes()` no longer builds, and calls `has_unsent_frames()` in its place. The
change breaks a name, so it goes into the release after v0.29.1, whose notes list it, as issue
134's release did.

## Tests

The list of `websocket.Connection`'s public functions in `src/websocket/websocket.zig` names
`has_unsent_frames`, and fails when `owes` comes back. The websocket hostile driver calls
`has_unsent_frames`, and `hostile_calls.expect` fails when a driver leaves a public function of
its type uncalled (decision 187, design §8 step 114).

## Mutations

| Mutation | Result |
| --- | --- |
| `owes` back on `websocket.Connection`, beside `has_unsent_frames` | CAUGHT: in `zig build test-websocket` the list's test prints "public and not listed: owes", and in `zig build test-sim-run` decision 187's test prints "public function the driver does not call: owes" |

## Checks met

Run on the session's Linux container, on main's a2f654b6 with the change:

- `zig build test --summary line`: 495 of 495 steps, 4,898 of 4,900 tests passed, 2 skipped.
- `zig build lint`: it passes, with 15,530 functions scored and the highest at 15.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build examples`: each example passes. The websocket example prints "websocket: each
  message came back, a Ping got its Pong, and both sides closed with 1000".

## What it does not cover

Issue 134 left the verb `owe` and the suffix `_owed` until the owner rules on them. The word
stays in six public names of `quic.Connection`: `owe_close`, `owe_keep_alive`, `credit_owed`,
`data_credit_owed`, `count_credit_owed` and `keep_alive_owed`. It also stays in about 1,100 uses
of private names in 161 Zig files, such as h2's and h11's `write_owed`, and in the prose of 438
files. The examples' comments that say what a pool or an engine owes are among them.
