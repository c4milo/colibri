# Design §8 step 138: sapo proves `wire.varint` and the h11 head scanner, 2026-12-20

[Design §8, the build plan](../../design.md#8-build-plan)

[Decision 197](../../decisions/0197-sapo-proves-the-zig-code-under-cbmc.md) adopts sapo, a
bounded model checker for Zig. The owner ruled it on 2026-12-20. This step adds the step
`zig build verify`, the first proofs in `spec/sapo/`, and the section of `tools/ci.sh` that runs
them on each push.

## Goal

A proof that covers the Zig code that runs, for each input up to a bound, and not a sample of the
inputs. It fails when the code it proves is broken, and CI runs it on each push. It changes no
public name and no code of the library.

## The build

- `build.zig.zon` pins sapo at commit `89f49a0`, as a lazy package.
- `build/verify.zig` adds the step `verify`. It requests sapo after the guard that stops a
  dependent, as `build.zig` requests pepegrillo. It gives each proof file of `spec/sapo/` to
  sapo's `add_proofs`, with the library modules that the file imports.
- sapo's build takes `cbmc` and `kissat` from the path. Where the path holds no `cbmc`, it fetches
  the bundle of the host: x86-64 or arm64 Linux, or arm64 macOS.
- `zig build verify -- <part>` proves only the proofs whose names hold the part. It is not part of
  `zig build test`.
- The lint, the cognitive complexity score, file-length and `zig build fmt` read `spec/sapo/`.
- `tools/ci.sh` runs the step in the section "sapo proofs", and its report holds each proof's
  line.

## The proofs

`spec/sapo/wire_proofs.zig` proves the variable-length integer of RFC 9000 §16. Its loops unwind
10 times, one pass more than its longest input.

- `proof_encode_then_decode_gives_the_value`: each value of 62 bits, written at each length that
  carries it, decodes to that value and that length. `decode` takes each byte written.
- `proof_decode_then_encode_gives_the_bytes`: any 0 to 9 bytes decode to an integer whose
  encoding is the bytes taken, or to an error that takes no byte.
- `proof_encoded_len_minimal_gives_the_fewest_bytes`: the length carries the value, and the next
  shorter length does not.

`spec/sapo/h11_proofs.zig` proves `h11.message.Scanner` on each request input of up to 16 bytes.

- `proof_a_request_head_ends_at_an_empty_line`: the scanner reads only its input, and a head that
  it finds lies in the input and ends with two CRLF (RFC 9112 §2.1).
- A stub replaces the private `line_content_len` of `src/h11/message/message_scan.zig`. It gives
  any count of bytes up to the input's length and up to its cap. The real function gives one of
  these counts, so the property holds for the scanner too.
- A first stub also assumed that the bytes it skips hold no CR and no LF. That proof took 62 s and
  514 MiB. The stub without the assumption proves the same property in 27 s and 381 MiB.

Each proof also checks each safety check that it reaches: each overflow, each index, each
`unreachable` and each assertion of `wire` and `h11`.

## Mutations

Each mutation ran against `zig build verify -- <part>`, where the part names the proofs that it
breaks: `encode_then_decode`, `gives`, `minimal` or `request_head`. Each one made the step exit 1.

| Mutation | Result |
|---|---|
| `value_mask` is `0x7f`, so `decode` keeps a length bit | CAUGHT, an assertion of `decode` |
| `encode_with_len` shifts the length bits by 5 | CAUGHT, by two proofs of the integer |
| `encoded_len_minimal` compares with `<` in place of `<=` | CAUGHT, an `unreachable` |
| `decode` reads lengths 1, 2, 3 and 4 | CAUGHT, by two proofs of the integer |
| `encode_with_len` writes the least significant byte first | CAUGHT, by two proofs |
| `end_line` ends the head at the leading empty line | CAUGHT, an assertion of `span` |
| A bare LF ends a line | CAUGHT, `the head ends with two CRLF` |
| `scan` reads past the input, to `head_max` | CAUGHT, `[index_out_of_bounds]` |
| The second line that is not empty ends the head | CAUGHT, `the head ends with two CRLF` |
| A CR that no LF follows ends a line | CAUGHT, `the head ends with two CRLF` |

## Checks met

2026-12-20, on a virtual machine of 4 cores of an Intel Xeon at 2.10 GHz, x86-64, Linux 6.18,
with Zig 0.16.0 and CBMC 6.11.0 from the path, `/usr/bin/cbmc`.

- `zig build verify`: the four proofs print `PROVED`, in 28 s with the build cached.

  ```text
  sapo: proof_encode_then_decode_gives_the_value: PROVED in 1.11 s, 321 checks, 68 MiB
  sapo: proof_decode_then_encode_gives_the_bytes: PROVED in 1.18 s, 372 checks, 70 MiB
  sapo: proof_encoded_len_minimal_gives_the_fewest_bytes: PROVED in 0.38 s, 8 checks, 41 MiB
  sapo: proof_a_request_head_ends_at_an_empty_line: PROVED in 26.64 s, 676 checks, 381 MiB
  ```

- `zig build verify -- minimal`: one proof, and the line `no proof of spec/sapo/h11_proofs.zig
  matches minimal`. The step exits 0.
- `tools/ci.sh (x86-64 Linux)` of the workflow `CI`, run 50689112345, on main at `46e0565`, on
  GitHub's `ubuntu-26.04` runner: the section `sapo proofs` passed in 1:10 of wall time, the
  compile included. The workflow installs no cbmc, so sapo's build took the CBMC
  6.11.0 of its bundle.

  ```text
  sapo: proof_encode_then_decode_gives_the_value: PROVED in 1.26 s, 321 checks, 61 MiB
  sapo: proof_decode_then_encode_gives_the_bytes: PROVED in 1.13 s, 372 checks, 60 MiB
  sapo: proof_encoded_len_minimal_gives_the_fewest_bytes: PROVED in 0.35 s, 8 checks, 39 MiB
  sapo: 3 of 3 proofs gave the result they expect
  sapo: proof_a_request_head_ends_at_an_empty_line: PROVED in 28.25 s, 676 checks, 375 MiB
  sapo: 1 of 1 proofs gave the result they expect
  ```

- `zig build lint` and `zig build fmt`: pass. A file of 520 lines in `spec/sapo/` got no finding
  until file-length read the folder.
- `zig build test --summary all`, on main at `f3ce618` with this step: 495 of 495 steps succeed,
  and 4,884 of 4,886 tests pass, with 2 skipped. This step adds no test.

## What it does not cover

- **Inputs past each bound.** The integer has at most 9 bytes of input, and a head at most 16.
- **`line_content_len`.** The stub replaces it, so its vector path keeps its tests and its fuzz
  property.
- **The errors of the scanner.** A scanner that takes a bare CR or a bare LF as the end of a line
  fails the proof, as the mutations show. The error that each refusal returns, and the limit of a
  start line, keep their tests and their corpus cases.
- **A response head, and every other module.** A proof of another module joins `spec/sapo/` and
  `build/verify.zig` in a step of its own.
