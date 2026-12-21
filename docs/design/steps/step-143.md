# Design §8 step 143: plain names for every "owe" name, 2026-12-21

[Design §8, the build plan](../../design.md#8-build-plan)

[Issue 134](https://github.com/c4milo/colibri/issues/134) and step 142 left the verb `owe` and the
suffix `_owed` in about 125 names and in the prose of about 500 files. The proposal of 2026-12-21,
"Plain names for every 'owe' name in colibri", gives each name one of five forms, and asks the
owner three questions. The owner ruled on them on 2026-12-21:

1. `owe_close` becomes `initiate_close`, as RFC 9000 §10.2 names the act.
2. The decision records and the design step records are reworded too. A commit of its own does it,
   after the commit that adds this record.
3. "Debt" is reworded too, with "owe".

## Goal

Each name says what a value holds or what a call does. Each comment says what colibri has to
send, has to report, or must do, in place of what it owes.

## The change

The five forms:

| Form | Meaning | Example |
| --- | --- | --- |
| `X_unsent`, `has_unsent_X()`, `queue_X()`, `write_unsent_X()` | bytes or frames to send, and the call that queues them | `quic.Connection.has_unsent_credit` |
| `X_unreported`, `has_unreported_X()`, `next_unreported_event()` | events to report to the program | the client's `next_unreported_event` |
| `X_due` | a frame that a timer or a count makes due | `ping_due`: a PING that a lone ACK or a keep-alive needs |
| `should_X()` | a decision that colibri takes | the engine's `should_send_retry` |
| `pending_first`, `write_pending()` | the order of writes | `H2FlowControl`'s `PendingFirst` |

The names a program reaches:

| Before | After |
| --- | --- |
| `quic.Connection.owe_close` | `quic.Connection.initiate_close` |
| `quic.Connection.owe_keep_alive` | `quic.Connection.queue_keep_alive` |
| `quic.Connection.keep_alive_owed` | `quic.Connection.has_unsent_keep_alive` |
| `quic.Connection.credit_owed` | `quic.Connection.has_unsent_credit` |
| `quic.Connection.count_credit_owed` | `quic.Connection.has_unsent_count_credit` |
| `quic.Connection.data_credit_owed` | `quic.Connection.has_unsent_data_credit` |
| `server.constants.limits.done_owed_max` | `server.constants.limits.done_unreported_max` |
| `qpack.constants.limits.decoder_instructions_owed_max` | `qpack.constants.limits.unsent_decoder_instructions_max` |

The fields of exported types, which a program does not read, as with step 142's fields:

| Before | After |
| --- | --- |
| `h11.Connection`'s `end_owed` and `handshake_owed` | `end_unreported` and `alert_unsent` |
| `h2.Connection`'s `handshake_owed` | `alert_unsent` |
| `hpack.Encoder`'s `empty_owed` | `empty_tables_first` |
| `qpack.Decoder`'s `owed` and `owed_len` | `unsent_instructions` and `unsent_instruction_count` |
| `quic.Connection`'s `probes_owed` | `unsent_probe_count` |
| `server.Response`'s `cut_owed` and `trailers_owed` | `cut_pending` and `trailers_unsent` |
| `tls.record.Client`'s `owed` | `handshake_unsent` |

Every other name is private. In all, 127 spellings change, with 2,249 uses in 283 files of
`src/`, `spec/`, `bench/`, `tools/` and `examples/`, the names of both tables included. The
proposal counted 126 names and 2,071 uses. Four files take a new name:

- `src/client/owed.zig` becomes `src/client/unreported_events.zig`;
- `connection_close_owed_test.zig` becomes `connection_close_error_test.zig`;
- `H2FlowControl_queue_stall_owed_first.cfg` becomes `H2FlowControl_queue_stall_pending_first.cfg`;
- `H2FlowControl_queue_stall_owed_first_slots.cfg` becomes
  `H2FlowControl_queue_stall_pending_first_slots.cfg`.

Three names of the TLA+ models are this step's own choice, since the proposal gives none:
`QuicConnectionIds`'s `owed` becomes `retireUnsent`, `H3Deadlines`'s `owed` becomes
`controlUnsent`, and `QuicKeys`'s value `"owed"` becomes `"unsent"`. `ServerDeadlines` names
the replies each side has not sent, as `acksOwed` becomes `acksUnsent`, and the deadline trace
writer of `src/sim/` writes those names, which `ServerDeadlinesTrace` reads.

About 2,150 lines of comments, doc comments, test names and documents are reworded. The renames and
the prose together change 482 files, and the decision and step records are 87 more. Each says what
colibri has to send, has to report, or must do. Where a comment no longer matched the code, it now
says what the code does: `connection_path_frames.Unreported` holds the token that `receive` gives
the program, and a stale name in `src/sim/constants_h3_deadline.zig` became
`Timeouts.validate_units`.

These stay as written:

- the RFCs in `docs/rfcs/`, and the "Joe owes €100." that `multipart_reader_test.zig` quotes from
  RFC 7578 §4.5;
- the records whose subject is a rename: the table of old names in step 45, the names of steps 51
  and 139, and step 142 with its design §8 row;
- four names in the records of steps 21, 98 and 118 that a later step removed, so they have no new
  name: `owing`, `owes_handshake`, `key_update_may_be_owed` and `still_owed`;
- a test's print that step 17 quotes, and the file name of decision 116, which links use;
- the comments that record the old names of issue 134 (`qpack.zig`, `space.zig`) and of step 142
  (`websocket.zig`);
- CLAUDE.md, whose two lines with "owes" and "owed" are the owner's rules.

The library's code changes in its names alone. The step adds two tests, which Tests describes.

## Who it breaks

A program that calls one of the six `quic.Connection` functions, or reads one of the two limits,
no longer builds. It calls the new name in its place. The change breaks names, so it goes into
the release after v0.29.1, whose notes list the first table.

## Tests

The list of `quic.Connection`'s public functions in `src/quic/connection/connection.zig` names the
six new names, and fails when an old one comes back. The QUIC hostile driver calls each of them,
and `hostile_calls.expect` fails when a driver leaves a public function of its type uncalled
(decision 187, design §8 step 114).

No test listed the names of a module's limits. Decision 137's test pins the value of each limit,
so an old name that comes back beside the new one, with the same value, passed every test. This
step adds a test to `src/qpack/constants_limits.zig` and to `src/server/constants_limits.zig`
that lists each limit by name with `core.public_names.expect`, as a root's list does. A limit
added or renamed in either file now fails that test until the list names it.

## Mutations

The two rows that say "with the new test" were run on the final tree. The other three were run on
the renames alone, before the comments changed and before the new tests.

| Mutation | Result |
| --- | --- |
| `owe_close` back on `quic.Connection`, beside `initiate_close` | CAUGHT: in `zig build test-quic` the list's test prints "public and not listed: owe_close", and in `zig build test-sim-run-quic` decision 187's test prints "public function the driver does not call: owe_close" |
| `decoder_instructions_owed_max` back in `qpack/constants_limits.zig`, beside `unsent_decoder_instructions_max`, before the new test | NOT CAUGHT: `zig build test-qpack` passes, 109 of 109 tests |
| the same, with the new test | CAUGHT: the new test prints "public and not listed: decoder_instructions_owed_max", 109 of 110 tests pass |
| `done_owed_max` back in `server/constants_limits.zig`, beside `done_unreported_max`, before the new test | NOT CAUGHT: `zig build test-server` passes, 902 of 903 tests, 1 skipped |
| the same, with the new test | CAUGHT: the new test prints "public and not listed: done_owed_max", 902 of 904 tests pass, 1 skipped |

## Checks met

Run on the session's Linux container, on fa7a3d6c with the change:

- `zig build test --summary line` on each of the 16 commits before the records, by itself, from
  `quic` to `sim`: 495 of 495 steps on each. At `sim` 4,902 of 4,904 tests passed, 2 skipped.
- The same on the whole change over main's b68a30bc: 495 of 495 steps, 4,902 of 4,904 tests passed,
  2 skipped.
- `zig build lint`, which `zig build test` runs: it passes, with 15,532 functions scored and
  the highest at 15.
- `zig build fmt` and `bash tools/doc_snippets.sh`: both pass on each commit.
- `zig build examples`: 17 of 17 steps. No example calls a name of the first table.
- `tools/examples_fetch_check.sh`: it failed in CI from step 142 on, since the websocket example
  calls `has_unsent_frames` and the examples pinned 80b0bdb4, which lacks it. The pin of every
  example moved to 3ef66878, which holds the call, and each project then fetched it and passed.
- `zig build tla` on the 93 configurations of the twelve models whose names changed: 39 hold and 54
  are violated, each as its first line expects.
- The seven trace checks: 32 of 32 traces for `tools/deadline_trace.sh` and
  `tools/h3_deadline_trace.sh`, 64 of 64 for `tools/h3_trace.sh`, `tools/h2_trace.sh`,
  `tools/pool_trace.sh` and `tools/tcp_trace.sh`, and 72 of 72 for `tools/client_trace.sh`.
- `tools/h11_calls_replay.sh`: the code follows the model on 2,000 walks of seed 1797886707.
- `go -C bench/websocket/load test ./...`: it passes.
- On real sockets, each passes: `tools/tls_handshake.sh`, `tools/tls_accept.sh`,
  `tools/quic_loopback.sh`, `tools/quic_udp.sh`, `tools/qif_interop.sh`,
  `tools/websocket_interop.sh`, and `tools/h2_interop.sh`, `tools/h2_server_interop.sh`,
  `tools/h11_interop.sh` and `tools/h11_server_interop.sh` with `--tls go`.

These checks were not run:

- `zig build lean`, since the container has no lake. One Lean file changed, in its doc comments
  alone.
- `tools/quic_aioquic.sh`, whose aioquic client needs IPv6. The container has none, and the script
  stops at the client's first socket.
- The other interop scripts, h2spec and h3spec, and `zig build verify`.

## What it does not cover

The limits of the other modules have no list of their names yet, so an alias of one of
them passes every test.
