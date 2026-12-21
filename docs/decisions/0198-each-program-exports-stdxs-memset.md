# Decision 198: each program that links stdx exports stdx's vector `memset`

[All decisions](../decisions.md) · Section: [Performance](../decisions.md#performance)

**Ruled by the owner on 2026-12-21, through the question prompt**, with the answer "stdx's memset
in all". No decision recorded the `memset` that 4267c63 gave two programs on 2026-09-30, so this
decision records it and replaces it.

## The fault

Zig 0.16's compiler_rt `memset` stores one byte at a time on Linux, and it serves every `memset`
of a program:

- each `@memset` whose length is known only at run time;
- each fill of a large `undefined` local in a safe build;
- chapulin's C code.

On the judge, a cleartext h2 connection cost 857,000 instructions under it, and 305,000 under a
vector `memset` (docs/performance.md, "Pitfalls this tree has paid for"). Since 4267c63,
`src/testing/memset.zig` exported colibri's own vector `memset` from `http-server` and `quic-udp`,
the two programs that colibri times. Each other program of the tree, the examples among them,
kept the byte loop.

stdx gives the same function as `platform.memset`, beside `platform.memset_applies`, which holds
on Linux under Zig 0.16 alone (stdx's decision 41 as amended).

## The ruling

1. **Each program whose build links stdx exports stdx's `memset` from its root file.** The root
   file is the file that declares `pub fn main(`. It holds this block:

   ```zig
   comptime {
       // Zig 0.16's memset stores one byte at a time on Linux, so the program exports stdx's
       // vector memset in its place (stdx's decision 41 as amended).
       if (platform.memset_applies) @export(&platform.memset, .{ .name = "memset" });
   }
   ```

   33 roots hold it:
   - six programs of `src/testing/` and the simulator's `src/sim/run_main.zig`;
   - `src/colibri/loop_check_test.zig`, the one root of `zig build colibri-loop-check` and
     `zig build colibri-hosted-check`;
   - five programs of `bench/`;
   - the four programs of `tools/consumer/` and `tools/consumer_hosted/`;
   - the 16 programs of the examples.
2. **colibri deletes `src/testing/memset.zig`.** `http-server` and `quic-udp` export stdx's
   `memset` as each other program does.
3. **Each program links one stdx.** A second stdx would define stdx's exported symbols twice. A
   program whose module had no `stdx` import gets it in its build:
   - `bench-memory`, `websocket_count` and `consumer-private` take the stdx that their graph
     already links.
   - The probes of `bench/call/` and `bench/router/`, `bench/router/competitors/colibri/` and ten
     examples add stdx to their `build.zig.zon`, at the commit that colibri pins. Each build asks
     for it with colibri's options, so Zig gives both requests one stdx.
4. **The library exports no `memset`.** A library that exports it collides with its program's
   export.
5. **The `memset-export` lint rule checks each root** (`tools/lint/memset_export.zig`). Each file
   of `src/`, `bench/`, `tools/` and `examples/` that declares `pub fn main(` holds the export.
   The rule leaves out the 17 programs whose build links no stdx: the two http.zig competitors,
   `src/testing/qif.zig`, the tools on pepegrillo, the generators, the vector tools and the corpus
   tool.

`bench/run.sh` names the `memset` that each server links: stdx's, colibri's own in a base tree
before this decision, or compiler_rt's.

## What it beat

- **Keep colibri's own `memset` in the two timed programs.** Each other program, the examples
  among them, kept the byte loop. A program that copies an example copies that cost too. colibri
  also kept a copy of a function that stdx holds and tests.
- **Export colibri's own `memset` from each program.** An example reaches no file of
  `src/testing/`, so colibri would need a public name for it, or a copy in each example. Each copy
  would stand beside the one that stdx holds and tests.

## What it costs

- Each example names stdx in its `build.zig.zon`, so a bump of stdx moves the pin of each
  example too.
- `websocket_count`, the program of `zig build instructions`, now runs stdx's `memset`. Its
  case `echo-deflate-1k` fell from 104,510 to 57,970 instructions a round (-44.5%). Of the other
  nine cases, `handshake` rose by 9 instructions (0.2%), and no other case moved. Cachegrind
  3.26.0 counted both builds for x86-64's baseline CPU, under Rosetta 2 on an Apple M1 Pro.
  There, the build before this decision came within 0.4% of `bench/instructions.zon` in each
  case. The file now holds 57,970 for `echo-deflate-1k`, and its other cases stay as they were.
