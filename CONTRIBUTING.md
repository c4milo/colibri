# Contributing

colibri holds a high bar because it runs inside other programs' hot paths and reads bytes from
strangers. This page is the contributor's summary. [CLAUDE.md](CLAUDE.md) holds the full rules,
and a change follows them whoever writes it.

## Before you start

Read the three documents a change must not contradict:
- [`docs/design.md`](docs/design.md): the module graph, the wire formats, and the numbered build
  plan. Cite its sections by number, for example "§8 step 4".
- [`docs/decisions.md`](docs/decisions.md): every numbered decision, with the alternatives it
  beat. If a change would do something a decision rejected, raise it in an issue first.
- [`docs/invariants.md`](docs/invariants.md): the numbered invariants, each one a runtime
  assertion.

Open work and what comes next are [GitHub issues](https://github.com/c4milo/colibri/issues).

## Setup

colibri needs Zig 0.16.0 and nothing else to build and test. After cloning:

```sh
zig build hooks
zig build test
```

`zig build hooks` points git at `.githooks`. Before each push, the hook checks the commit
messages, the format and the lint. `zig build test` runs
the lint first, then every module's tests and the golden corpus. The first build fetches the
packages `build.zig.zon` pins: stdx, which the library links, and pepegrillo, sapo, Rotor and the
QPACK vectors, which the tooling and the tests use. stdx brings chapulin, the TLS stack, as
`stdx.crypto`, so colibri pins no chapulin of its own.

Some checks need more:
- the TLS checks need a Go toolchain, which mints the test identity and runs the Go peers;
- `zig build tla` needs Java, and `zig build lean` needs a Lean toolchain;
- `zig build verify` needs CBMC on the path, except on x86-64 and arm64 Linux and arm64 macOS,
  where sapo's build fetches it;
- the conformance and interop scripts in `tools/` need the tools each one names.

`tools/ci.sh` runs every check whose tools it finds, and says which it skipped.

## The rules a change keeps

- **No I/O, no heap, no clock.** colibri holds no `Allocator`, and reads no clock or random
  source. The caller owns every buffer and passes every instant, and the lint refuses a breach.
  - The one exception: the `.private` kind of `colibri.Server` and `colibri.Client` binds sockets
    and runs Rotor's loop in `src/colibri/rotor_host*.zig` (decisions 150 and 159).
- **The public API comes first.** A module's root, `src/<module>/<module>.zig`, is the one place a
  name becomes public, and a test lists its names with `core.public_names.expect`. A new public
  name goes on that list in the commit that adds it, with an example in `examples/` and an entry in
  [`docs/usage.md`](docs/usage.md).
- **Every limit is named.** A limit lives in its module's `constants.zig`, never inline. Every
  loop is bounded.
- **Every RFC rule is cited.** A check that exists because an RFC requires it carries the RFC and
  the section in a comment on the line that makes it. Cite the RFC that states the rule. Read the
  copies in [`docs/rfcs/`](docs/rfcs), never a summary or another implementation's source.
- **Peer input fails closed.** A malformed byte, a short buffer or a limit reached returns an
  error value. Assertions are for programmer error, at contract points.
- **Parsing goes through the bounds-checked reader**, and output through the writer. No raw
  buffer arithmetic outside them.
- **Small pieces.** A function scores at most 15 on cognitive complexity, and a source file stays
  at or under 500 lines, tests included. Split rather than raise a limit.
- **Plain names.** Names spell words out; the RFCs' own terms keep the RFCs' spelling. The
  protocols are h11, h2 and h3.

## Tests are proved by mutation

A test must fail when the code it covers is broken. When you add or change a check:

1. Break it on purpose, and confirm a test fails.
2. Report each mutation as `CAUGHT` or `NOT CAUGHT`, in the commit body or in the step's entry
   in `docs/design/steps/`.
3. A `NOT CAUGHT` means a test is missing. Write it.

A new reader of a peer's bytes also gets a fuzz property and, where inputs longer than two
bytes matter, cases in the simulator's input checks.

## Commits

Commits are [Conventional Commits](https://www.conventionalcommits.org/):
`type(scope)!: description`, where `!` marks a breaking change.
- The type is one of `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci` or `chore`.
- The scope, when present, is a module or an area: `h11`, `h2`, `h3`, `quic`, `hpack`, `qpack`,
  `wire`, `http`, `tls`, `crypto`, `core`, `server`, `client`, `qlog`, `dnssec`, `colibri`, `sim`,
  `golden` or `bench`. Another scope gets a warning, not a refusal, because
  [`docs/design.md`](docs/design.md) §3 holds the module graph.
- The description is imperative and lowercase, with no period, and the subject line fits in 72
  columns.
- The body says why, in at most 4 paragraphs and 150 words, with lines of at most 100 columns.
  Reasoning that outlives the commit goes in `docs/`.
- A commit message and a pull request description name no AI tool. They carry no
  `Co-Authored-By` trailer for one and no "Generated with" line.

`zig build lint-commits` checks every commit since `origin/main`. Stage files by path, never with
`git add -A`.

## Ask first

Open an issue before you:
- change a named limit;
- add a dependency, or an edge to the module graph, above all one into `quic`, which must never
  import an HTTP module;
- weaken an assertion or an invariant to make a test pass;
- build something `docs/decisions.md` says colibri does not build.

## Security

Do not report a vulnerability in an issue. [SECURITY.md](SECURITY.md) says where to send it.
