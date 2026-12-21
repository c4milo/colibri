# Decision 197: sapo proves the Zig code of colibri's modules under CBMC, from `spec/sapo/`

[All decisions](../decisions.md) · Section: [Tooling](../decisions.md#tooling)

**Ruled by the owner on 2026-12-20**, who asked to adopt sapo in colibri and took each proposed
answer through the question prompt. It amends
[decision 77](0077-lean-4-proves-the-pure-arithmetic.md), which refused to prove the Zig code
itself because no verifier for Zig existed. The Lean proofs stay.
[Design §8 step 138](../design/steps/step-138.md) builds it.

[sapo](https://github.com/c4milo/sapo) is a bounded model checker for Zig. A proof is a Zig
function that takes its inputs from `sapo.any`. sapo compiles it to C with Zig's C backend.
CBMC then checks the proof for every value of those inputs, up to the bounds of its loops. Each
safety check that the proof reaches is a property too: an overflow, an index out of bounds, an
`unreachable` and each assertion.

A test and a fuzz property take samples of the inputs. A Lean proof covers a definition that
follows a Zig function. A sapo proof covers the Zig code that runs, for each input up to a bound.

## The rulings

1. **The proofs live in `spec/sapo/`, beside `spec/tla/` and `spec/lean/`.** Each proof file
   imports the library modules that it proves, as a program does, so a proof calls what a program
   calls. A private function whose loop makes the formula too large is replaced in a proof with
   `sapo.stub_private`, which names the function by its path.
   - This beat `pub const proofs` in a file of each module, where stdx keeps its proofs (stdx's
     decision 97). Those proofs reach private functions. But each library file that names them
     imports sapo, and the package ships them.
   - It also beat `tools/proofs/`, where stdx kept them first. colibri's formal specifications
     live in `spec/` (decision 67).
2. **`tools/ci.sh` runs `zig build verify` on each push.** The job `tools/ci.sh (x86-64 Linux)`
   runs it, and its report has a section for the proofs. sapo's build takes `cbmc` from the path.
   Where the path holds none, it fetches the bundle of CBMC and Kissat for the host: x86-64 or
   arm64 Linux, or arm64 macOS.
   - This beat a run where `cbmc` is on the path alone, as stdx runs its proofs. No runner
     installs CBMC, so CI would run no proof.
   - It also beat a run by hand alone.
3. **Each root build requests sapo.** colibri's build requests sapo lazily, after the guard that
   stops a dependent, as it requests pepegrillo. So `zig build verify` always exists, and a
   dependent never fetches sapo. A build on a host with no `cbmc` on the path fetches the bundle
   once: 6 to 8 MB.
   - This beat a step that only `-Dverify` adds, as stdx's `-Doracles` adds its oracles.

## The first proofs

`spec/sapo/wire_proofs.zig` proves `wire.varint`, the variable-length integer of RFC 9000 §16:

- `encode_with_len` and then `decode` give back each value of 62 bits, at each length that
  carries it.
- `decode` of any 0 to 9 bytes gives an integer whose encoding is the bytes that it took, or an
  error that takes no byte.
- `encoded_len_minimal` gives a length that carries the value, and no shorter length does.

`spec/sapo/h11_proofs.zig` proves `h11.message.Scanner` on each request input of up to 16 bytes,
which hold a start line, a field line and the empty line. The scanner reads only its input, and a
head that it finds ends with two CRLF (RFC 9112 §2.1).

A stub replaces the private `line_content_len` in that proof. It gives any count of bytes up to
the input's length and up to its cap. The real function gives one of these counts, so a property
that holds for each of them holds for the scanner. Without the stub, CBMC held 12 GB at 16 bytes
and gave no result (sapo's decision 49).

## What it leaves out

- Inputs past the bound of each proof.
- The code that a stub replaces. The vector path of `line_content_len` keeps its tests and its
  fuzz property.
- The other modules. A proof of another module joins `spec/sapo/` and `build/verify.zig` in a
  step of its own.
- The checks that non-negotiable 8 asks of each invariant. A sapo proof stands beside the tests,
  the corpus cases and the fuzz properties, and replaces none of them.

## What it costs

- `build.zig.zon` pins sapo by commit and hash, as a lazy package. sapo brings the stdx that its
  own manifest pins, for its driver.
- The lint, the cognitive complexity score, file-length and `zig build fmt` read `spec/sapo/`.
- On 4 x86-64 cores, on 2026-12-20, `zig build verify` took 28 s with the build cached. The h11
  proof took 27 s and 381 MiB.
