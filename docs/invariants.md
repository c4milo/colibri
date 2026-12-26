# Invariants

[docs/decisions.md](decisions.md) answers "why is it built this way". This document answers "what
must a change never break". CLAUDE.md's non-negotiable 8 gives each entry the kind of check its
claim allows, and the index below names it:

- **Runtime**: an assertion or a simulator invariant. A violated one halts, and in the simulator
  with the seed and the byte offset that produced it.
- **Source**: a lint rule, a type check, a comptime assert or a build check, for a property of
  the source that no running program can observe.
- **Peer input**: an error path, and the tests, corpus cases or fuzz properties that prove it.
  An assertion never guards peer input (INV-24).

Each entry has four fields. **Claim** is the invariant. **Mechanism** is what makes it true.
**Check** is what would catch a violation, graded on this scale, strongest first:

1. *type system* — a violation does not compile.
2. *comptime assert* — the property is pinned when the program is built; a violation fails the
   build with the assert's own message.
3. *structural arithmetic* — the property holds by construction, and there is no code path that
   could break it without rewriting the construction.
4. *runtime assertion* — asserted on every execution, in production, at a contract point that
   peer input cannot reach (see INV-24).
5. *simulator invariant* — checked after every step of every seed, so a violation names the seed
   that produced it.
6. *golden corpus* — a named mutation of the corpus must produce a named verdict; a mutation that
   no test fails is recorded `NOT CAUGHT` and is a missing test.
7. *lint rule* — a structural or syntactic rule over the tree; catches any violation, deliberate or
   not, that the rule can express.
8. *convention* — code review is the only check.

**Violation** is what a breaking change looks like, so review can recognize one. An entry whose
Check is grade 7 or 8 is a weaker entry, and the scale says so.

The invariants whose build-plan step has landed are implemented; the rest are not. Each entry names
the build-plan step (design §8) that lands its check.

## Index

| Invariant | Claim | Check |
| --- | --- | --- |
| [INV-1](#inv-1) | colibri never allocates | Source |
| [INV-2](#inv-2) | colibri performs no I/O | Source |
| [INV-3](#inv-3) | every write is inside the caller's buffer | Runtime |
| [INV-4](#inv-4) | no source reads a clock | Source |
| [INV-5](#inv-5) | colibri draws only from the source its caller passes, and reads no uninitialised memory | Source |
| [INV-6](#inv-6) | a connection is a pure function | Runtime (simulator) |
| [INV-7](#inv-7) | validation precedes interpretation | Peer input |
| [INV-8](#inv-8) | every loop over peer-supplied counts is bounded by a named limit | Runtime |
| [INV-9](#inv-9) | a declared length is checked against the bytes present | Runtime |
| [INV-10](#inv-10) | every byte of a field block is decoded, even when the result is discarded | Runtime |
| [INV-11](#inv-11) | the dynamic table's accounted size equals the sum of its entries | Runtime |
| [INV-12](#inv-12) | the three Huffman decode errors are rejected | Peer input |
| [INV-13](#inv-13) | stream identifiers are monotonic per parity and never reused | Runtime |
| [INV-14](#inv-14) | exactly one field-block reassembly is in progress | Runtime |
| [INV-15](#inv-15) | flow-control windows stay in range, and a send window may be negative | Runtime |
| [INV-16](#inv-16) | GOAWAY's last-stream-id never increases | Runtime |
| [INV-17](#inv-17) | a packet number is never reused in its space | Runtime |
| [INV-18](#inv-18) | the anti-amplification limit holds, and it is the server's | Runtime |
| [INV-19](#inv-19) | flow-control limits are non-decreasing offsets, never credits | Runtime |
| [INV-20](#inv-20) | colibri holds one path, and refusing a migration emits nothing | Source |
| [INV-21](#inv-21) | a level is protected only while its keys are available | Runtime |
| [INV-22](#inv-22) | a version-independent parse reads only RFC 8999 fields | Source |
| [INV-23](#inv-23) | colibri holds no secret | Source |
| [INV-24](#inv-24) | no assertion is reachable from peer input | Peer input |
| [INV-25](#inv-25) | a suite that cannot protect Initial packets is a configuration error | Tests; see INV-25 |
| [INV-26](#inv-26) | `quic` imports no HTTP module | Source |
| [INV-27](#inv-27) | a connection error and a stream error are distinct types | Source |
| [INV-28](#inv-28) | an error's wire code is chosen in one place per protocol | Source |
| [INV-29](#inv-29) | a framed stream byte is in one place | Runtime |
| [INV-30](#inv-30) | every request ends once, before its connection | Runtime |
| [INV-31](#inv-31) | the engine's deadline is the soonest of its connections' | Runtime |
| [INV-32](#inv-32) | a match reads each node of its table at most once | Runtime |
| [INV-33](#inv-33) | the sent table says which stream ranges in the ring are live | Runtime |
| [INV-34](#inv-34) | a CRYPTO byte in flight stays in its level's send window | Runtime |
| [INV-35](#inv-35) | the stream table holds a slot for each stream the peer may still open | Runtime |

## Allocation and ownership

### <a id="inv-1"></a>INV-1 — colibri never allocates

- **Claim.** colibri never allocates. Every buffer a connection uses is inside a struct the caller
  owns, sized at comptime from `constants.zig`; or inside memory the caller owns, sized by
  `memory_bytes` from options the caller passes (decision 35 as amended); or was handed in by the
  caller for the duration of one call.
- **Mechanism.** No module takes, holds or names an `Allocator`, and no source under `src/`
  references `std.heap` (decision 35). The caller owns every struct colibri defines and places it
  where it chooses. The connection struct's size is a comptime constant, so `@sizeOf` gives its
  total memory use.
- **Check.** Lint rule (`tools/lint/heap.zig`: no parameter whose type names `Allocator` on any
  function in `src/`, `init` included, and no reference to `std.heap` or to the allocators of
  `std.testing`) at step 0, with the `init` exception removed when decision 35 was ruled; plus
  `zig build bench-memory`, whose test in `zig build test` fails when a struct's size differs from
  the table in [`docs/performance.md`](performance.md#memory-per-connection) (design §8 step
  13b).
- **Violation.** A "temporary" growable buffer for an oversized field section, so the static
  memory table silently stops being true. Or an `init` that takes an allocator "only once".
- See [decisions 31, 34](decisions/0031-the-workload-colibri-intends-to-win.md) and [35](decisions.md#memory).

### <a id="inv-2"></a>INV-2 — colibri performs no I/O

- **Claim.** No colibri source opens, reads, writes, polls or closes anything. It has no file
  descriptors, no sockets, no threads and no timers.
- **Mechanism.** The module graph gives no module access to `std.posix`, `std.fs`, `std.net`,
  `std.Thread` or `std.time`. Every function that would block returns the I/O it needs instead.
- **Check.** Lint rule (`tools/lint/io.zig`, an import denylist over `src/` excluding
  `src/testing/`, which design §9 makes a place a socket may be opened, and 17 exact paths of
  `src/colibri/`). The 17 paths are the eight files of colibri's Rotor adapter of `.private` and
  `.attached`, which decisions 150 and 205 make the other place, and nine tests of the two kinds on
  loopback. The rest of
  `src/colibri/` is the driver, which does no I/O (decision 159 as amended on 2026-11-10). Step 0.
- **Violation.** A convenience helper that takes a socket "just for the test server" and is written
  in a library module instead of in `src/testing/`.
- See [decision 6](decisions/0006-colibri-owns-no-io.md).

### <a id="inv-3"></a>INV-3 — every write is inside the caller's buffer

- **Claim.** colibri never writes outside the bounds of the slice it was given, and it never
  reads past the end of the bytes it was told are present.
- **Mechanism.** All output goes through one bounds-checked writer and all parsing through one
  bounds-checked reader. No raw pointer arithmetic exists outside those two files, but one form:
  the difference of two addresses, compared with a length, asks whether one slice lies in
  another. The slice that it then takes is checked by the language. `router_copy.moved` and the
  ring of `server.Response` use it (the owner's ruling of 2026-11-14, decision 163).
- **Check.** Lint rule (`tools/lint/peer_index.zig`: no index or slice bound that reads a value
  a `Reader` produced, followed through one function, outside the reader and writer), plus
  a runtime assertion at every reader and writer entry that the cursor is within the slice, plus
  fuzzing of every parser. Step 1.
- **Violation.** A parser that reads a length, then slices with it, and checks the length
  afterwards.

## Determinism

### <a id="inv-4"></a>INV-4 — no source reads a clock

- **Claim.** Every instant colibri uses arrived as a parameter from the caller. No source file
  reads the wall clock or a monotonic clock.
- **Mechanism.** `std.time` is not in any module's import set, and every function needing an
  instant takes a `now_ns: u64` parameter. RFC 9002 reads `now()` at nine sites across five entry
  points, and all nine are parameters on those five.
- **Check.** Lint rule (`tools/lint/determinism.zig`), plus the simulator's replay check, which
  fails if two runs of one seed differ by a byte. Steps 0 and 10.
- **Violation.** An idle-timeout helper that reads the monotonic clock "because the caller would
  only pass the same value anyway".
- See [decision 7](decisions/0007-time-is-a-value-the-caller.md).

### <a id="inv-5"></a>INV-5 — colibri draws only from the source its caller passes, and reads no uninitialised memory

- **Claim.** colibri holds no generator and reads no uninitialised memory. Each unpredictable
  value comes from the random source of the `stdx.crypto.Context` its caller put in the TLS
  values (decision 175). The server's engine draws its grease values, connection IDs, stateless
  reset tokens and `PATH_CHALLENGE` data from it, and the intervals between the 1-RTT packet
  numbers each QUIC connection skips (decision 123). A TLS session draws from it. From design §8
  step 21c a client's channel draws its connection IDs and grease value from it, and from step
  20e its skip intervals. A connection in cleartext draws nothing.
- **Mechanism.** No source file outside `src/testing/` names `std.Random`, `std.crypto.random`
  or a clock. A file that needs the source's type names it as `stdx.crypto.Context`'s field. A
  function that draws reads the source of the context in its configuration's TLS values. No value
  that is `undefined` is read before it is written.
- **Check.** Lint rule (`tools/lint/determinism.zig`, a denylist of `std.Random` and the clocks),
  plus the simulator's replay check. Step 0. No rule audits `undefined`, so its half of the claim
  is a convention (grade 8).
- **Violation.** A connection-ID generator inside `src/quic/`, which would make every QUIC seed
  irreproducible and would also be the wrong place to make a security decision.

### <a id="inv-6"></a>INV-6 — a connection is a pure function

- **Claim.** A connection's output bytes and state transitions are a pure function of its
  configuration, the bytes it has been fed, and the instants it has been given, in order.
- **Mechanism.** INV-1, INV-2, INV-4 and INV-5 together leave no other input. No branch reads a
  pointer value, an address, or a hash of one. One form is allowed: a branch may compare the
  difference of two addresses with a length, to ask whether one slice lies in another. A slice
  that is not empty lies in another only when it was cut from it, so the answer follows from the
  bytes and not from where they lie (the owner's ruling of 2026-11-14, decision 163).
- **Check.** Simulator invariant: every check runs each seed twice and requires the two runs to
  produce byte-identical output, byte-identical traces and the same outcome, on macOS and Linux
  and in both optimization modes. Steps 2 and 8.
- **Violation.** Iterating a hash map whose order depends on a pointer, then writing frames in
  that order.
- See [decision 30](decisions/0030-the-deterministic-simulator-is-the-check.md).

## Parsing

### <a id="inv-7"></a>INV-7 — validation precedes interpretation

- **Claim.** A frame, packet or representation is validated in a fixed order, and the first
  failure returns the error named for that step. No field is interpreted before the checks that
  make interpreting it safe have passed.
- **Mechanism.** Each parser states its check order as a numbered list in its doc comment and
  implements exactly that order, in the shape stompy's `obi-formats` §1.3 uses. Length and type
  checks precede payload reads; a payload is never read before the header that describes it has
  been fully accepted.
- **Check.** Golden corpus: an invalid case per check step, each naming the verdict it must
  produce, plus a mutation per step that must be `CAUGHT`. Steps 1, 4, 7.
- **Violation.** Reading a `SETTINGS` payload to see whether it is worth range-checking the frame
  length first.

### <a id="inv-8"></a>INV-8 — every loop over peer-supplied counts is bounded by a named limit

- **Claim.** No loop's trip count is controlled by a peer without a named constant capping it.
- **Mechanism.** Every such loop reads its bound from a `constants.zig` value, never from a
  literal and never from the peer's value alone. The RFCs leave most of these bounds to the
  implementation and say so: RFC 9000 §13.2.3 on ACK ranges, §12.3 on duplicate-detection state,
  §7.5 on CRYPTO buffering, §5.1.1 on issued connection IDs; RFC 9113 §6.10 with §10.5 on
  CONTINUATION count; RFC 7541 §7.4 on integer and string lengths; RFC 9113 §10.5.1 and RFC 9110
  §5.4 on field-section size.
- **Check.** Lint rule (`tools/lint/unbounded_loop.zig`), plus a runtime assertion per loop that
  the trip count stayed at or below its named limit, plus fuzzing. Steps 1, 4, 9.
- **Violation.** `while (reader.remaining() > 0)` over a peer-controlled buffer with no counter.

### <a id="inv-9"></a>INV-9 — a declared length is checked against the bytes present

- **Claim.** Every length or count read off the wire is compared against both its protocol
  maximum and the bytes actually available, before any use.
- **Mechanism.** The reader's `take(n)` returns an error rather than a short slice, and no caller
  may construct a slice from a peer length by any other route.
- **Check.** Type system (the reader returns an error union that cannot be ignored), plus golden
  corpus cases that truncate every length-bearing structure by one byte. Step 1. Each read of the
  bounded reader asserts that its offset stays within the bytes present
  (`src/core/reader.zig`), so a length checked too late halts.
- **Violation.** A varint decoder that returns a value without reporting how many bytes it
  consumed, so the caller guesses.

## Field compression

### <a id="inv-10"></a>INV-10 — every byte of a field block is decoded, even when the result is discarded

- **Claim.** When colibri refuses a field section for exceeding its own limit, it still runs every
  byte through the decoder so the dynamic table stays synchronised with the peer's.
- **Mechanism.** The size limit is enforced on the *emitted* fields, not on the input, and the
  decode loop has no early return that skips input. RFC 9113 §4.3 makes a decode failure a
  connection error of `COMPRESSION_ERROR`, and RFC 9113 §10.5.1 states there is no hard limit on
  field block size while still requiring the block to be processed to keep connection state
  consistent.
- **Check.** Runtime assertion that the decoder consumed exactly the block's length on both the
  accept and the refuse path, plus a golden corpus case that overruns the limit mid-block and
  then sends a second block depending on the first's table mutations. Steps 3 and 11.
- **Violation.** An early `return error.FieldSectionTooLarge` in the decode loop, which
  desynchronises the table and turns the next request into a `COMPRESSION_ERROR` that looks like
  the peer's fault.

### <a id="inv-11"></a>INV-11 — the dynamic table's accounted size equals the sum of its entries

- **Claim.** The table's tracked size is always exactly the sum over its entries of
  `name_len + value_len + 32`, measured on the unencoded strings, and never exceeds the capacity
  in force.
- **Mechanism.** One insert path and one evict path, each adjusting the accounted size in the same
  statement that moves the entry. The formula is RFC 7541 §4.1 and RFC 9204 §3.2.1, identical in
  both, and is written once, in one shared function (decision 11).
- **Check.** Runtime assertion recomputing the sum on every insert and evict, plus the
  `http2jp/hpack-test-case` and `qpackers/qifs` vectors, plus a mutation of the 32-byte constant
  that must be `CAUGHT`. Steps 3 and 11.
- **Violation.** Accounting the Huffman-encoded length instead of the unencoded one, which passes
  every round-trip test against itself and fails against every other implementation.

### <a id="inv-12"></a>INV-12 — the three Huffman decode errors are rejected

- **Claim.** A Huffman-coded string is rejected, per RFC 7541 §5.2, when its padding is strictly
  longer than 7 bits, when the padding is not the most significant bits of EOS, or when a complete
  EOS symbol appears inside the data.
- **Mechanism.** One decoder, shared by HPACK and QPACK (RFC 9204 §4.1.2 adopts RFC 7541 Appendix
  B without modification). EOS is `0x3fffffff`, thirty set bits. The two padding rules reduce to
  run-of-ones arithmetic on the tail; the third does not, and must be a symbol-boundary check
  inside the decode loop. A run of thirty ones can occur with no EOS present — Appendix B's symbol
  204 ends in five ones and symbol 22 begins with twenty-nine, so `0xCC 0x16` encodes to a run of
  thirty-four — and a decoder that scans for a run rejects legal input.
- **Check.** Golden corpus with one case per condition and a mutation per condition that must be
  `CAUGHT`, plus fuzzing. Step 1.
- **Violation.** Treating a trailing run of ones as benign padding regardless of length, which
  accepts a stream every conformant peer rejects.

## HTTP/2

### <a id="inv-13"></a>INV-13 — stream identifiers are monotonic per parity and never reused

- **Claim.** A stream identifier, once used, is never used again on that connection; identifiers a
  peer opens are strictly increasing; and every identifier below the watermark for its parity is
  closed, whether or not colibri ever held a record for it.
- **Mechanism.** Two watermarks, one per parity, and a fixed slot pool. "Closed" is the implicit
  default below the watermark rather than a stored record, which keeps a 31-bit identifier space
  from becoming a 31-bit table (RFC 9113 §5.1.1). The pool does keep the most recent closes, so
  §5.1 can decide a late frame by how its stream closed, and an open drops the oldest of them when
  it needs the slot. This is the shared slot-pool structure of decision 14.
- **Check.** An identifier at or below the watermark that the table holds no record for is a
  connection error of `PROTOCOL_ERROR`; one whose record the table still keeps takes the verdict
  §5.1 gives for the way it closed. Neither is an assertion, because a peer supplies the value
  (INV-24). The runtime assertion is on colibri's own bookkeeping: that a watermark never
  decreases. Plus a simulator invariant checked after every step, and the h2spec cases for §5.1.1.
  Step 4.
- **Violation.** A hash map keyed by stream identifier, which one frame can grow by 2^31 entries.

### <a id="inv-14"></a>INV-14 — exactly one field-block reassembly is in progress

- **Claim.** At most one field block is being reassembled on a connection at a time, and no frame
  of any type, from any stream, may be processed while one is.
- **Mechanism.** A single `?{stream_id, origin}` slot on the connection. RFC 9113 §4.3 requires
  field blocks to be a contiguous sequence with nothing interleaved, which makes
  one slot sufficient rather than a per-stream buffer.
- **Check.** An interleaved frame or an orphan CONTINUATION returns a connection error of
  `PROTOCOL_ERROR` (RFC 9113 §4.3) — not an assertion, because a peer produces both (INV-24). The
  h2spec §4.3 cases and a golden corpus case interleaving a PING inside a block prove it.
  The runtime assertion is on colibri's own bookkeeping: the reassembly byte count never exceeds
  `(continuation_count_max + 1) * frame_size_max`, one HEADERS or PUSH_PROMISE frame and at most
  `continuation_count_max` CONTINUATION frames, each at most `frame_size_max`. Step 4.
- **Violation.** A per-stream reassembly buffer, which is both unnecessary and a memory
  amplification path.

### <a id="inv-15"></a>INV-15 — flow-control windows stay in range, and a send window may be negative

- **Claim.** Both windows are *signed* quantities in `[-(2^31 - 1), 2^31 - 1]`. A send window goes
  below zero when a reduction in `SETTINGS_INITIAL_WINDOW_SIZE` exceeds the data already
  sent, and RFC 9113 §6.9.2 requires tracking that. A receive window goes below zero for the mirror
  reason: RFC 9113 §6.9.3 says a receiver that reduces its initial window "MUST be prepared to
  receive data that exceeds this window size". A `WINDOW_UPDATE` that would push a window above
  `2^31 - 1` is an error, not a clamp.
- **Mechanism.** Both windows are `i64` with a runtime range assertion on colibri's own arithmetic.
  The settings sweep iterates the whole fixed stream array, which is why the array is directly
  iterable rather than a map (decision 13).
- **Check.** Runtime assertion on the range after every adjustment; simulator invariant after every
  step; h2spec §6.9 cases; a mutation making either window unsigned that must be `CAUGHT`. Step 4.
- **Violation.** A `u32` send window, which turns a legal settings reduction into a wrap and then
  into sending far more data than the peer allowed.

### <a id="inv-16"></a>INV-16 — GOAWAY's last-stream-id never increases

- **Claim.** Successive GOAWAY frames colibri sends carry non-increasing last-stream-id values,
  and colibri never processes a stream above a last-stream-id a peer sent it.
- **Mechanism.** One stored value per direction. colibri's own setter asserts the new value is not
  greater; a peer's second GOAWAY carrying a larger value is a connection error of
  `PROTOCOL_ERROR`, never an assertion (RFC 9113 §6.8, INV-24).
- **Check.** Runtime assertion in colibri's setter, a connection error on the receive path, plus a
  simulator invariant and the h2spec §6.8 cases. Step 4.
- **Violation.** Sending a second GOAWAY with a fresh high-water mark after a graceful shutdown
  began, which withdraws the guarantee the first one gave.

## QUIC

### <a id="inv-17"></a>INV-17 — a packet number is never reused in its space

- **Claim.** Within one packet number space, colibri never sends two packets with the same packet
  number, and the number never decreases. The three spaces are independent.
- **Mechanism.** One monotonic counter per space (RFC 9000 §12.3), incremented in the same
  statement that commits the packet to the sent-packet table. A retransmission carries new frame
  content under a new number; frames are never retransmitted whole (RFC 9000 §13.3).
- **Check.** Runtime assertion in the send path, plus a simulator invariant over every seed's
  packet log. Step 9.
- **Violation.** Re-sending a buffered packet verbatim after a loss, which reuses its number and
  breaks the AEAD nonce construction.

### <a id="inv-18"></a>INV-18 — the anti-amplification limit holds, and it is the server's

- **Claim.** As a server, before it has validated the client's address, colibri never sends more
  than three times the number of bytes it has received from that address. As a client establishing
  a connection, colibri is not limited: RFC 9000 §21.1.1.1 says the limit "does not apply to
  clients when establishing a new connection", and §8.1 says why — the client chose the
  Destination Connection ID the server's Initial keys derive from, so a packet it can read at all
  came from the address it sent to. A path validated later by RFC 9000 §8.2.3 is unlimited in
  either role.
- **Mechanism.** Two counters per unvalidated path, checked before every datagram is returned to the
  caller (RFC 9000 §8). The check is on the datagram, not on the frame, because the limit counts
  bytes on the wire. `Path.init` takes how the path begins and the connection answers it from the
  role, so the exemption is decided once rather than at each send.
- **Check.** Runtime assertion before every send on an unvalidated path, plus a simulator
  invariant, plus the interop runner's `amplificationlimit` case. Step 9.
- **Violation.** Counting QUIC frame bytes instead of whole datagram sizes, or counting after the
  send rather than before. Also applying the limit to a client, which leaves it unable to send its
  first Initial at all: a fresh client has received nothing, so three times nothing is nothing, and
  the assertion in `Path.on_datagram_sent` halts on the first datagram.

### <a id="inv-19"></a>INV-19 — flow-control limits are non-decreasing offsets, never credits

- **Claim.** `MAX_DATA` and `MAX_STREAM_DATA` values colibri sends never decrease, and a received
  value that decreases is ignored rather than applied. A stream's final size, once known, never
  changes.
- **Mechanism.** QUIC flow control is a high-water mark and not a credit counter (decision 13),
  so the state is one offset per direction per scope and the update is `@max`. The final size is
  written once through a function that asserts it was unset or equal.
- **Check.** Runtime assertion in both setters, plus a simulator invariant, plus the golden corpus
  case that re-sends a lower `MAX_STREAM_DATA`. Step 9.
- **Violation.** Treating `MAX_DATA` as an increment, which is the h2 habit and silently doubles
  every limit.

### <a id="inv-20"></a>INV-20 — colibri holds one path, and refusing a migration emits nothing

- **Claim.** A connection holds exactly one path for its life, so colibri never initiates a
  migration and never sends anything on a path it did not already have. When a peer migrates,
  colibri emits nothing in response to the migration itself: no Stateless Reset and no
  CONNECTION_CLOSE. What it may send on the one path it holds is RFC 9000 §8's limit, which is
  [invariant 18](#inv-18--the-anti-amplification-limit-holds-and-it-is-the-servers).
- **Mechanism.** `Connection` holds one `Path` and no way to name a second, so a send has no
  other path to choose. No Stateless Reset can be reached from a connection, which is what §9
  forbids as an answer: "Generating a Stateless Reset or closing the connection would allow third
  parties in the network to cause connections to close by spoofing or otherwise manipulating
  observed traffic." `stateless_reset.write` exists, because RFC 9000 §10.3 answers a datagram no
  connection could be found for, and it takes no `Connection` — a migration is something that
  happens to a connection, so a function that cannot see one cannot be called from there. The
  shape is what holds the rule, not the absence of the capability.
- **Check.** A test that `Connection` holds one path and that no function takes a second; a test
  that no function in `src/quic/stateless_reset.zig` takes a `Connection`; a simulator invariant
  that a connection's output is always attributable to the one path it holds.
  The interop runner's `rebind-port` and `rebind-addr` cases are what show a refusing endpoint
  still works, and `connectionmigration` is a case colibri exits 127 on, by decision 21. Step 9.
- **Violation.** A `MIGRATION_REFUSED`-shaped error code, which does not exist in RFC 9000 §20.1
  and would let a third party close connections by spoofing traffic.
- **Why this is not about detecting a migration.** Every rule in RFC 9000 §9 turns on observing an
  address: an endpoint acts "if it detects any change to a peer's address", a server waits until
  it sees "a non-probing packet from that address", and a client discards packets "from an unknown
  server address". Non-negotiable 1 gives colibri no socket, so it never learns an address and
  never compares two, and it therefore cannot tell a migrated datagram from any other. Detecting
  one, and dropping it, is the caller's. This entry used to claim colibri did that, and to name a
  path handle the type system would check — a mechanism for choosing between several paths, which
  decision 21 leaves colibri without.
- See [decision 21](decisions/0021-connection-migration-no-to-initiating-it.md).

### <a id="inv-21"></a>INV-21 — a level is protected only while its keys are available

- **Claim.** colibri calls `seal` and `open` at an encryption level only after the suite said that
  level's keys are available in that direction, and never after colibri discarded them. Once a
  level is discarded nothing is sent at it and nothing received at it is opened. After the TLS
  provider fails, the suite may drop a level's keys itself, and colibri asks it before every
  `send` and `receive` ([decision 84](decisions/0084-after-the-tls-provider-fails-the.md)): a level it no longer holds is lost, and
  nothing is sent or opened there either.
- **Mechanism.** The connection holds one state per level and direction: none, available,
  discarded, lost. Both call sites assert it. RFC 9001 §4.9 says when the state moves to discarded: the
  Initial keys when a client first sends a Handshake packet and when a server first processes
  one (§4.9.1), the Handshake keys when the handshake is confirmed (§4.9.2).
  [Decision 48](decisions/0048-the-suite-holds-every-key-and.md) leaves every key with the suite, so this
  state is all colibri knows about one. The rule this entry used to hold, that the
  header-protection key is installed once and survives a key update (RFC 9001 §5.4, §6.1), is
  now the suite's to keep, and the null suite models it: a key update changes what its tag is
  computed under and leaves its mask alone.
- **Check.** Runtime assertions at the two call sites (step 9). The null suite answers
  `KeysUnavailable` for a level it never installed or has discarded, and the QUIC simulator
  treats that answer as a violation rather than a lost packet (steps 7 and 8). The interop
  runner's `keyupdate` case is what shows a real suite keeps the header-protection key (step 9).
- **Violation.** Acknowledging an Initial packet in the Initial space after the first Handshake
  packet went out, which a peer that has discarded its Initial keys can never read.

### <a id="inv-22"></a>INV-22 — a version-independent parse reads only RFC 8999 fields

- **Claim.** Before the QUIC version is known, colibri reads only: bit 0x80 of the first byte; for
  a long header, the 32-bit version at offset 1, the DCID length byte, up to 255 DCID bytes, the
  SCID length byte, up to 255 SCID bytes. It reads exactly one packet per datagram at that layer
  and stops.
- **Mechanism.** Two files. `src/quic/packet/invariant.zig` implements RFC 8999 alone and has no
  access to any version-1 constant; the version-1 reader is a separate file that the invariant
  reader never calls. RFC 8999 §5 scopes the invariants to the *first* packet in a datagram, and the
  Length field that makes coalescing parseable is a version-1 field (RFC 9000 §12.2), so the
  invariant layer cannot find the second packet and must not try.
- **Check.** A comptime block in `src/quic/packet/packet_header.zig` reads the invariant file's
  source and fails the build when it imports anything but `std` and `core`, or names the version 1
  connection-ID maximum; it replaces the lint rule this entry first planned, because a build
  that fails cannot be skipped. Golden corpus cases carry connection IDs longer than 20 bytes
  under an unknown version, which must parse rather than fail, and a corpus mutation moves the
  same bytes to version 1, where the version 1 reader must drop them. Step 7.
- **Violation.** Applying RFC 9000's 20-byte connection-ID maximum in the invariant reader, which
  RFC 9000 §17.2.1 forbids from influencing whether a Version Negotiation packet is sent.

### <a id="inv-29"></a>INV-29 — a framed stream byte is in one place

- **Claim.** Every stream byte colibri has framed is in exactly one of three places: one packet
  in flight, the lost-range table, or acknowledged. The FIN is the same. So a stream's count of
  acknowledged bytes never counts one twice, and "Data Recvd" (RFC 9000 §3.1) is entered once
  every byte and the FIN are acknowledged, and not before.
- **Mechanism.** A lost packet's record leaves the sent table (RFC 9002 Appendix A.10) as its
  range enters the lost table. Framing a lost range again puts it in one new packet and takes it
  out of the table. An acknowledgment takes the record out of the sent table, so a late
  acknowledgment of a packet already declared lost finds nothing to count. A probe carries new
  bytes or a PING and never a stream range already in flight (RFC 9002 §6.2.4 permits either).
  CRYPTO bytes are not stream bytes and keep no acknowledged count: at the Initial and
  Handshake levels the second probe repeats the first one's (decision 64 as amended). INV-34
  covers them.
  [Decision 57](decisions/0057-the-caller-keeps-a-streams-unacknowledged.md) is why colibri resends exact ranges rather than
  rewinding a stream, which would put a byte in two packets at once.
- **Check.** Runtime assertion: `Outgoing.on_acknowledged` asserts that the acknowledged count
  never passes the framed offset, and `acknowledged_end` (decision 78) asserts that its answer,
  read off the packets in flight and the lost table, never passes that count. A simulator
  invariant that each stream's acknowledged count
  equals its final size at "Data Recvd" lands with the QUIC connection check (design §8 step 9e,
  piece 10). Step 9e.
- **Violation.** A probe that resends bytes still in flight, or a rewind to the lowest lost
  offset: either puts one byte in two packets, and acknowledging both counts it twice.

### <a id="inv-33"></a>INV-33 — the sent table says which stream ranges in the ring are live

- **Claim.** Every extra stream range of a live application-level record lies in the ring between
  its tail and its head, and the tail is the start position of the oldest record the sent table
  holds. No range a live record names is ever written over, and a range no record names is
  reused only once every older record has left.
- **Mechanism.** A packet writes its extra ranges at the head, in the order packets are sent, and
  its record holds the head's position before them and their count, which may be none
  ([decision 131](decisions/0131-a-packet-carries-up-to-16.md)). A record
  leaves its slot only when the oldest end of the sent table reaches it, so the tail moves in the
  same order. A packet whose ranges would pass the tail carries one STREAM frame.
- **Check.** Runtime assertion: the ring asserts, when it takes ranges, that the new head does
  not pass the tail, and that each record's ranges lie between the tail and the head when they
  are read. Tests in `src/quic/recovery/` fill the ring, acknowledge and lose
  records out of order, and read each record's ranges back. Step 26.
- **Violation.** A tail that moves past a record still held. A later packet then writes over that
  record's ranges, and its loss resends another stream's bytes.

### <a id="inv-34"></a>INV-34 — a CRYPTO byte in flight stays in its level's send window

- **Claim.** Every CRYPTO byte that a packet in flight carries is in its level's send window,
  at or above `send_base`. So `on_lost` can always frame a lost CRYPTO byte again, as RFC 9000
  §13.3 requires "until all data has been acknowledged".
- **Mechanism.** The window forgets bytes only when it is full, and then only bytes below two
  bounds. The first is the lowest Offset of a CRYPTO frame in a packet still in flight at the
  level, which `connection_crypto.write_crypto` reads from the sent table. The second is
  `sent_len`. `on_lost` moves `sent_len` down to a lost packet's Offset, and each new packet's
  Offset is at or above `sent_len`. So a byte below both bounds was last carried by a packet
  the peer acknowledged.
- **Check.** Runtime assertion: `CryptoStream.forget_acknowledged` asserts that the smaller of
  the two bounds is at or above the old `send_base`. So no packet in flight holds a byte that
  the window forgets. Tests in `src/quic/connection/connection_crypto_window_test.zig` lose
  packets of a flight longer than the window, by a PTO and by the packet threshold, and require
  each resend to carry the flight's own bytes. A packet below `send_base` closes the connection
  with `CryptoForgotten`, which peer input cannot reach while this invariant holds. Step 33e.
- **Violation.** A window that forgets every byte it framed when it is full. A PTO before the
  peer's first ACK then declares lost a packet whose bytes are gone, and the handshake fails.

### <a id="inv-35"></a>INV-35 — the stream table holds a slot for each stream the peer may still open

- **Claim.** The streams that the table holds, and the streams the peer may still open of both
  kinds, are together `streams_per_connection_max` at most. So a peer's stream inside the count
  this endpoint advertised always finds a slot (RFC 9000 §3.2, §4.6).
- **Mechanism.** `Streams.init` holds the two advertised counts to the table together, the
  bidirectional count first. Each kind then promises its count, less the peer's streams of that
  kind that are open: a closed stream's slot stays promised, because a MAX_STREAMS frame gives it
  back ([decision 130](decisions/0130-a-quic-connections-client-may-hold.md)). `open_local`
  returns `error.Full` when the free slots are the promised slots alone
  ([decision 189](decisions/0189-an-advertised-stream-count-keeps-its-slots.md)). A peer's
  open takes one promised slot, and a close of either side's stream frees one.
- **Check.** Runtime assertion: `Streams.promised` asserts the sum on each `open_local`. Tests
  in `src/quic/stream/stream_table_test.zig` fill the table with this endpoint's own streams,
  then open each stream the peer was promised, before and after a close of each side's stream.
  The h3 hostile check runs the seed whose driver took a promised slot (design §8 steps 118
  and 120). A peer's stream that finds no slot would close the connection with INTERNAL_ERROR,
  which peer input cannot reach while this invariant holds. Step 120.
- **Violation.** An `open_local` that takes each free slot. With the table full of this
  endpoint's own streams, the peer's next stream inside its count closes the connection.

## What the caller supplies

### <a id="inv-23"></a>INV-23 — colibri holds no secret

- **Claim.** colibri never holds a private key, a traffic secret, a packet protection key or an
  IV, in either mode, so it has nothing to wipe and nothing to leak.
- **Mechanism.** Neither vtable has a member that takes or returns one. In record mode the
  provider keeps the whole key schedule (decision 8). In QUIC mode the secrets of RFC 9001 §4.1.4
  go from the provider to the suite inside the caller's code, and the suite seals and opens whole
  packets ([decision 48](decisions/0048-the-suite-holds-every-key-and.md)). What colibri keeps from a
  handshake is public on the wire or meant for the application: the ALPN name, the transport
  parameters, the connection IDs.
- **Check.** A test in `src/crypto/suite.zig` compares the vtable's member names with the
  thirteen decisions 48, 55 and 108 list, so a member added "to export a secret" fails until the
  list is changed on purpose, beside the decision that forbids it. Decision 55's two are the
  precedent for how that is done: an address validation token needs a key and an expiry, so it
  went to the suite and the list moved with it. Decision 108's `switch_version` takes a version
  and returns no key. Step 7. Step 9's `resumption` case is where a
  session ticket first appears, and it stays with the provider.
- **Violation.** A vtable member that returns a traffic secret so colibri can write a key log.
  The interop runner wants one (design §9), and it comes from the provider. Caching a resumption
  secret across connections "to make reconnects cheap" is the same violation, and is also 0-RTT,
  which decision 20 rules out.

### <a id="inv-24"></a>INV-24 — no assertion is reachable from peer input

- **Claim.** Bad peer input produces an error value and a closed connection, never an abort.
  Assertions guard programmer error only: contract points, state-enum validity, and arithmetic
  colibri controls.
- **Mechanism.** Parsers return error unions. Assertions run at function entry and exit on values
  colibri computed, never on values it just read off the wire.
- **Check.** Fuzzing every parser to exhaustion with abort-on-panic, which is the direct test of
  this claim, plus convention on where an assert may be written. Steps 1, 4, 9. The hostile check
  of the simulator calls a connection as its peer and as its program at once, and each call must
  return ([decision 187](decisions/0187-a-hostile-check-drives-each-connection.md), design §8
  step 105).
- **Violation.** `assert(frame_len <= max_frame_size)` on a value read from the wire, which turns
  a conformance test into a crash.

### <a id="inv-25"></a>INV-25 — a suite that cannot protect Initial packets is a configuration error

- **Claim.** A suite that refuses `install_initial_keys` ends the connection with a configuration
  error the caller sees, distinct from every protocol error, and nothing is sent to the peer. A
  client learns it when the connection is constructed; a server learns it at the first Initial
  packet, which is the first moment it has the Destination Connection ID the keys derive from
  (RFC 9001 §5.2).
- **Mechanism.** RFC 9001 fixes Initial packets (§5, §5.2), the header protection used before a
  suite is selected (§5.4.1, §5.4.3) and the Retry tag (§5.8) to AES whatever TLS negotiates, so a
  suite without AES cannot start a connection at all.
  [Decision 48](decisions/0048-the-suite-holds-every-key-and.md) leaves colibri unable to see what a suite
  carries, so the one call that shows it is the check. A suite that lacks the AEAD or
  header-protection algorithm TLS goes on to negotiate (§5.3, §5.4.1) fails the same way at the
  first Handshake packet, with the same error class.
- **Check.** A unit test per refusal, with a suite that refuses, once the connection exists
  (step 9). The error set of `install_initial_keys` carries the refusal from step 7.
- **Open, for the owner.** The claim no longer matches the code's shape, so no assertion holds it:
  - The server learns a refusal as `error.TlsRefused`
    (`src/server/quic/quic_connection_internal.zig`), and the client installs its keys outside
    `quic`.
  - After a Retry, `quic` reports a refusal as `InitialKeysRefused`, which
    `connection_error_code` gives the code INTERNAL_ERROR, as if a CONNECTION_CLOSE were due
    (`src/quic/connection/connection_datagram.zig`).
- **Violation.** Reporting the refusal as a handshake failure, which sends the peer a
  CONNECTION_CLOSE for the caller's own misconfiguration and looks like an attack in the log.
- See [decisions 9 and 48](decisions/0009-packet-protection-is-a-second-caller.md).

### <a id="inv-26"></a>INV-26 — `quic` imports no HTTP module

- **Claim.** `src/quic/` never imports `http`, `h2`, `h3`, `h11`, `websocket`, `hpack` or
  `qpack`, and contains no identifier naming an HTTP concept.
- **Mechanism.** The module graph in `build.zig` gives `quic` only `core`, `wire`, `crypto`,
  `tls_provider` and `qlog`, and `qlog` imports stdx's `json` and `platform` alone. A module can
  import only what the build gives it, so a forbidden import does not compile.
- **Check.** Type system, by way of the build graph — and the check that proves it is that the QUIC
  simulator builds and runs with no HTTP module in the graph at all. A lint rule covers the
  identifier half. Steps 0 and 8.
- **Violation.** A stream-type constant for h3's control stream inside `src/quic/`, which is how a
  transport quietly becomes an HTTP transport.
- See [decisions 3, 5](decisions/0003-quic-is-a-module-inside-colibri.md).

## Errors

### <a id="inv-27"></a>INV-27 — a connection error and a stream error are distinct types

- **Claim.** The two error classes never coerce into one another. A function that can only produce
  a stream error cannot return a connection error, and the compiler says so.
- **Mechanism.** Two Zig error sets per protocol, and the escalation from stream to connection is
  an explicit function with the RFC section that justifies it cited on the line. The cases that
  need this are three: RFC 9113 §4.2 makes a frame-size error a *connection* error when it appears
  in a frame that could alter connection state; RFC 9114 §4.1 makes a `DATA` frame before any
  `HEADERS` a *connection* error rather than a stream error; and an undefined pseudo-header makes a
  message malformed (RFC 9113 §8.3), which §8.1.1 makes a *stream* error, which makes
  refusing extended CONNECT free (decision 19).
- **Check.** Type system, plus h2spec and h3spec, which assert the exact error code and level per
  case. Steps 4 and 12.
- **Violation.** One `ProtocolError` set for both, so an unexpected `:protocol` closes the
  connection instead of the stream, and every extended-CONNECT client sees colibri as broken.

### <a id="inv-28"></a>INV-28 — an error's wire code is chosen in one place per protocol

- **Claim.** Each protocol has exactly one function mapping an internal error to a wire error
  code, and no other site writes a numeric error code.
- **Mechanism.** Each protocol names its codes once, as constants beside the RFC's code table:
  RFC 9113 §7 for h2, RFC 9114 §8.1 for h3, RFC 9000 §20.1 for QUIC transport
  (`src/quic/error_code.zig`), RFC 9204 §6 for QPACK, and RFC 9001 §4.8's rule that a TLS alert
  becomes `0x0100 + AlertDescription`.
- **Check.** The magic-numbers lint rule (`tools/lint/magic_numbers.zig`) reports an integer
  literal greater than 1 written inline, so a code above 1 must be a named constant. It cannot see
  an inline `0x00` or `0x01`. Plus golden corpus cases naming the expected code per error. Steps 4,
  9, 12.
- **Violation.** A hand-written `0x02` at a call site. It is `INTERNAL_ERROR` in h2 and
  `CONNECTION_REFUSED` as a QUIC transport code, and it is not an h3 error code at all — h3's
  space starts at 0x0100, and RFC 9114 §8.1 makes an unrecognised code equivalent to `H3_NO_ERROR`,
  so the literal silently means "no error" in h3.

## The engine

### <a id="inv-30"></a>INV-30 — every request ends once, before its connection

- **Claim.** Each request the engine reports with `request` ends with exactly one `finished`,
  whose result is `sent` or `cancelled` (decision 126), and no event of the request follows it. A connection's `ended` comes after
  the ending of every request it carried, and no event of the connection follows `ended`.
- **Mechanism.** Each slot keeps a table of its open requests, from the `request` event to the
  ending. An entry leaves the table only when its ending is reported, and the engine drops
  every event of a number the table does not hold. After the program's `cancel`, the engine has a
  cancelled `finished` with the reason `program` to report. A connection that stops with requests
  open has one with the reason `closed` to report for each, after the endings it has not reported
  yet: QUIC's `stop` keeps its ring of unreported endings, so a response the peer acknowledged
  before the stop still ends `sent`.
  `ended` comes once the table is empty, and the slot's generation then advances, so every id of
  the connection names nothing ([decision 119](decisions/0119-how-one-endpoint-serves-tcp-and.md)).
- **Check.** Runtime assertion: `end` in `src/server/engine/engine_state_quic.zig` and in
  `engine_state_tcp.zig` asserts that the connection stopped and its table is empty when it
  reports `ended`. Simulator invariant: the h3
  deadline check requires every request its application read to have a `finished` when its run
  ends. The tests in `engine_state_test.zig` cover a word carried to the ending,
  the program's own cancel, a failure, a failed send and an acknowledged response that outlives a
  stop. Step 21b.3 for QUIC, 21b.4 for TCP, and 21b.5's check over seeds.
- **Violation.** A stop that drops the endings its connection had not reported, so a program that
  frees a request's state on `finished` holds it forever, and keeps bytes QUIC no longer reads. Or
  an event of a request after its `finished`, which a program that freed the request's state reads
  after it freed it.

### <a id="inv-31"></a>INV-31 — the engine's deadline is the soonest of its connections'

- **Claim.** `deadline_ns` returns the soonest instant any connection the engine holds wants
  `on_instant` at, and `on_instant` fires each connection whose instant has come, and no other.
  Neither reads every slot.
- **Mechanism.** A binary min-heap holds each slot's deadline, ordered by the instant and then by
  the slot. Every call that can change a slot marks it stale: an `accept`, input routed to it, an
  answer, a cancel, `set_deadlines`, `send_stream`, `transport_closed`, `shutdown`, a slot
  `receive` polls, each slot `send_datagram` asks, and a deadline it fires. A poll that
  `output_stream` noted as empty returns before it marks the slot, and changes nothing (design §8
  step 140).
  `deadline_ns` and `on_instant` first read each stale slot's deadline from that slot's
  connection alone. A connection's deadlines move only inside a call to it, so a slot no call
  changed keeps the deadline the heap holds.
- **Check.** Runtime assertion: `on_instant` asserts that each slot the heap gives it still wants
  the instant the heap held. The tests that run through the engine compare `deadline_ns` with
  the soonest deadline of every slot after each call to `receive` their fixtures make: the QUIC
  ones in `quic_engine_test_support.check_deadline`, and the TCP ones in
  `engine_tcp_test_support.check_deadline`. Step 21b.3 for QUIC, 21b.4 for TCP, and 21b.5's
  check over seeds, which compares the two after every call.
- **Violation.** A call that changes a connection and marks nothing, such as a poll that reads an
  event whose arrival starts a deadline. The program then sleeps past that deadline, and a peer
  holds the connection longer than decision 110 allows.

## The router

### <a id="inv-32"></a>INV-32 — a match reads each node of its table at most once

- **Claim.** `match` reads each node of its table's trie at most once. It reads each byte of the
  path once, before the walk, and it reads no byte of a path longer than `path_len_max`. So the
  table, which the program declares at compile time, and `path_len_max` bound its work. How the
  segments of a path branch does not change the bound.
- **Mechanism.** Each node has one parent. The walk keeps a stack of frames, one for each level,
  and each frame records the child kind it tried last: the literal, the parameter or the
  wildcard. A segment matches one literal edge at most. So the walk pushes each node once at
  most, and backs up past each node once at most. The check of the path is one loop over its
  bytes, which `path_len_max` bounds (INV-8, [decision 122](decisions/0122-serverroutes-matches-a-method-and-a.md)).
- **Check.** Runtime assertion: the walk's loop runs at most `walk_steps_max`, a bound that the
  build computes from the node count. The code after the loop asserts that it is unreachable.
  Tests in `src/server/router/router_test.zig` run every order of a table and a deep table whose
  last level fails. The fuzz test runs paths of every shape. Step 21e.5 for the check of the
  path and `path_len_max`, and step 21e.7a for the walk's bound.
- **Violation.** A back-up that tries a child kind again. A path built to fail at the last level
  then makes the walk exponential in the table's depth.
