# Design §8 step 129: CI holds the instructions of a WebSocket echo, 2026-12-19

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 193](../../decisions/0193-websocket-has-a-benchmark-a-chart-and-a-gate.md)). Step
128 measures a message on the judge, at each release. This step fails a commit that makes a
message cost more, in the CI of each push.

## Goal

`zig build instructions` counts the instructions of six cases of `websocket.Connection`, and
fails when one moves more than 2% from `bench/instructions.zon`. `tools/ci.sh` runs it.

## Why a count

A time on a hosted runner moves with the runner: two jobs of one run of `bench.yml` gave one
value 9% apart (decision 185, rule 5). The count of instructions of a program that opens no
socket and reads no clock is the same on each run. So a bound of 2% holds what a bound on a
time cannot.

## The public names

None in the library, and no file of the library changes. The build gains two steps,
`instructions` and `instructions-rewrite`.

## The cases

`bench/websocket/websocket_count.zig` runs one case a given number of times:
`websocket_count <case> <rounds>`.

| Case | One round |
|---|---|
| `echo-64` | A server reads a masked binary message of 64 bytes and writes its echo |
| `echo-16k` | The same for 16,384 bytes |
| `echo-text-1k` | The same for a text message of 1,024 bytes, whose UTF-8 the server checks |
| `echo-deflate-1k` | The same 1,024 bytes compressed: the server inflates them and compresses the echo |
| `client-64` | A client writes a masked binary message of 64 bytes and reads its echo |
| `handshake` | A server reads an upgrade request's fields and derives its Sec-WebSocket-Accept |

- The first, second and fourth cases are the three inputs of step 128, with no socket and no
  engine.
- Each case runs once before the counted rounds, and compares what it wrote with what it must
  write. So a count never holds an echo that failed.
- The program is built ReleaseSafe for the baseline CPU of its architecture, and each coder
  and the UTF-8 check take `CpuFeatures.none()`. So each machine of one architecture counts
  the same code.

## The tool

`tools/instructions.zig` configures pepegrillo's `instructions` tool, which counts each case
under cachegrind in three runs and takes the cost of one round from their difference.

- The threshold is 2%. A count that grows past it fails, and so does one that falls past it:
  the commit that moves a count writes the baseline anew with `zig build
  instructions-rewrite`, and says why.
- The baseline names its counter, its Zig release and its target: cachegrind 3.26.0, Zig
  0.16.0 and `x86_64-linux`. The tool refuses to judge a count under another, and exits 2.
- `build/instructions.zig` builds `core`, `http`, `websocket` and stdx with no `crypto` for
  the counted program, apart from the modules of `zig build test`.
- `zig build test` builds both programs and runs the tool's three tests of the baseline. It
  counts nothing, since most hosts have no cachegrind.

## Where it runs

- `tools/ci.sh` runs `zig build instructions` on x86-64 Linux where valgrind is on the path,
  and writes a skipped row elsewhere. When a case moves, the report holds the counts as they
  stand, as a diff of the baseline.
- The push job of `ci.yml` runs on Ubuntu 26.04, whose package is valgrind 3.26.0. The job
  installs it beside h2load.

## What the gate does not hold

- The engine's part of a tunnel: `server.Engine`, the h11 connection and the test route. The
  judge holds those (step 128).
- arm64. The baseline is x86-64's, since the push job that runs every check is x86-64.
- A cost that is no instruction: a cache miss or a system call. The cases make no system
  call.

## Checks met

2026-12-19, on a virtual machine of 4 cores of an Intel Xeon at 2.30 GHz, x86-64, Linux 6.18.

- `zig build instructions-rewrite` under Ubuntu 26.04's valgrind 3.26.0, unpacked from its
  package, wrote the baseline. For one round: `echo-64` 1,026 instructions, `echo-16k` 22,481,
  `echo-text-1k` 2,717, `echo-deflate-1k` 104,436, `client-64` 993 and `handshake` 3,910.
- `zig build instructions`: exit 0, each of the six cases within 2.0%.
- The same counts came from valgrind 3.22.0, this machine's own.
- `zig build test-tools`, `zig build lint` and `zig build fmt`: pass.

CI's push job had not run this step when this entry was written. Its first run confirms the
counts on a hosted runner.

## Mutations

| Mutation | Against | Result |
|---|---|---|
| The mask loop of `src/websocket/frame/frame.zig` reads each byte once more | `zig build instructions` | CAUGHT: `echo-64` +26.2%, `echo-16k` +291.6%, `echo-text-1k` +151.3%, `client-64` +31.7% |
| The baseline names another case | `zig build test-tools` | CAUGHT |
| The baseline names another target | `zig build test-tools` | CAUGHT |
| The baseline's `echo-16k` costs less than its `echo-text-1k` | `zig build test-tools` | CAUGHT |
