# colibri rules

colibri is an HTTP/1.1, HTTP/2 and HTTP/3 library — client and server — written from the RFCs,
named for the hummingbird. Home: github.com/c4milo/colibri.

It is a standalone library. stompy is its first consumer and will vendor it the way it vendors
chapulin. colibri must never depend on stompy, must never name stompy in its source, and must
never take a design decision that only makes sense inside stompy. stompy's workload informs what
colibri measures (docs/design.md §11); it does not inform what colibri's API looks like.

## Read before changing behaviour

- `REVIEW.md`, before you review a pull request or ask for a review: who reviews what, and what stops
  a merge.
- pepegrillo's performance method, which every performance change follows: `zig build guide`
  installs its folder, at the commit `build.zig.zon` pins, to `zig-out/docs/performance/`, starting
  at `performance.md`; then `docs/performance.md`, colibri's appendix to it: its instruments, its
  admission rule, its baselines and the pitfalls it has paid for.
- `docs/design.md` — the module graph, the wire formats, and the numbered build plan. Each step
  names the check that proves it. Cite sections by number in commits and comments ("§8 step 4").
- `docs/decisions.md` — numbered decisions, each with the alternatives it beat.
- `docs/invariants.md` — numbered invariants, each one a runtime assertion.

All three record decisions with the alternatives they beat. If you are about to do something a
document rejected, say so and stop — do not reverse it in code.

## Non-negotiables

The architecture depends on every rule in this section.

1. **colibri owns no I/O.** No socket, no file descriptor, no `poll`, no thread. Frames and heads
   are written into storage the caller owns and parsed out of bytes the caller has already read.
   Every function that would block instead returns a value naming the I/O it needs. Do not
   make a syscall in this repository. Decision 150 makes one exception: the `.private` kind of the
   `colibri` module binds and runs the loop on Rotor's own calls, in `src/colibri/rotor_host*.zig`
   alone (decision 159). The `.attached` kind does its I/O there too, on the reactor that the program
   owns and ticks (decision 205). Every other module stays as this rule says.
2. **chapulin is colibri's crypto, and colibri holds no key.** The library links chapulin as its
   TLS stack and its packet protection (decision 94, which amends decisions 8, 9, 10 and 48;
   design §8 step 16 carries the move). colibri reads it as `stdx.crypto`, from the stdx commit
   `build.zig.zon` pins, and pins no chapulin of its own (decision 174). The two vtables `tls_provider.Provider` and `crypto.Suite` stay inside colibri, with
   two implementations: chapulin's, and the null ones in `src/sim/`, which are test-only, are never
   packaged, and are what let one seed replay. chapulin holds every private key, traffic secret
   and packet protection key; colibri never holds one and never chooses a cipher suite.
   Randomness is the consumer's: chapulin is built `RAND=session`, and each session, each engine
   and each pool draws from the random source of the `stdx.crypto.Context` in its TLS values and
   from nothing else (decision 175). chapulin's module defines `ch_assert_fail`, which a program
   may replace with `chapulinAssertFail` in its root file (decision 172). `colibri.Server` alone
   draws from the operating system when its program passes no context (decision 150 ruling 9).
3. **Time is a value the caller passes, never a clock read.** Every function that needs the
   current instant takes it as a parameter. RFC 9002's pseudocode reads `now()` at nine sites —
   eight in loss recovery (Appendix A) and one in the congestion controller (Appendix B.6) — and
   all nine become parameters on five entry points (design §8 step 10). No source file may import
   a clock. `tools/lint/determinism.zig` enforces it.
4. **TigerStyle.** Zero heap: no `Allocator` anywhere in `src/`, tests included. The caller owns
   every struct and buffer. colibri exposes their sizes as comptime constants, or, for a count
   the caller sets at run time, through a pure `memory_bytes(options)` function (decision 35 as
   amended). Every loop and queue bounded. Every limit named in
   a `constants.zig` and never written inline. Assertions on in production, roughly two per
   function, covering positive and negative space.
5. **Determinism.** One seed replays byte-identically across hosts and build modes. Nothing on a
   protocol path may read the clock, the PRNG, uninitialised memory, or a pointer value. A
   connection's output is a pure function of (its configuration, the bytes it was fed, the
   instants it was given).
6. **Formats are versioned from the first commit.** Every internal on-disk and cross-process
   structure colibri defines carries a version and a size. The wire formats are the RFCs' and
   cannot be versioned by us, so our own structures must carry a version and a size.
7. **The simulator precedes the protocol it tests.** Do not write connection code before the
   deterministic harness that can drive it. For QUIC this is the hardest part, and design §8
   steps 2 and 8 settle it: the simulator is built against what the caller supplies — `io` is
   the caller's, time is a parameter, crypto is a vtable — so it exists before there is a
   protocol to drive.
8. **Invariants are code.** Give every numbered invariant in `docs/invariants.md` a check that
   halts or refuses a violation, and name it in the invariant's entry:
   - An invariant a running program can observe gets at least one runtime assertion or simulator
     invariant. A violated one halts with the seed and the byte offset that produced it.
   - An invariant about the source, such as an import, a type or a call no file makes, gets the
     lint rule, type check, comptime assert or build check that refuses a violation. No running
     program can observe it.
   - An invariant about peer input gets its error path and the test, corpus case or fuzz property
     that proves it, never an assertion (INV-24).
9. **Every RFC rule cited by section, in the code.** A check that exists because an RFC demands
   it carries the RFC and the section in a comment on the line that does the checking. A reader
   must be able to go from any validation to the sentence that requires it. Cite the RFC that
   *states* the rule, not the one that inherits it: h2's lowercase-field-name rule is RFC 9113
   §8.2, with its receive-side check in §8.2.1 — not RFC 9110.
10. **Read the RFCs, never a summary and never another implementation's source.** RFC 9113
    obsoletes RFC 7540 and RFC 9846 obsoletes RFC 8446 — do not read either older document, and
    do not cite it. An obsoleting revision renumbers, so a section number carried over from the
    older one may name a different rule or none at all; find the section that states the rule and
    cite that. The copies to read are in `docs/rfcs/`, unmodified from rfc-editor.org, with
    `docs/rfcs/SHA256SUMS` to show they stay that way. There are four exceptions to RFCs alone:
    qlog, written from the three Internet-Drafts pinned in `docs/rfcs/qlog/` until they publish
    (decision 102), a query's `name=value` pairs, written from the WHATWG URL Standard pinned
    in `docs/rfcs/whatwg/` (decision 127), BBRv3, written from the Internet-Draft pinned in
    `docs/rfcs/bbr/` (decision 134), and the escapes of a form part's name and file name, written
    from the section of the WHATWG HTML Standard pinned in `docs/rfcs/whatwg/` (decision 177).
    Decision 154 allows one reading of quic-go's congestion controller, to explain one gap the
    judge measured, and no change cites it.

## Tests are proved by mutation

A test must fail when the code it covers is broken. When you add a check, break it on purpose and
confirm a test fails. Report the result as `CAUGHT` or `NOT CAUGHT` per mutation, in the commit body
or the step's entry in design §8. A `NOT CAUGHT` means a test is missing; write it.

When a mutation shows a rule no test guards, commit the mutant: `src/golden/mutations.zig` carries
the corpus mutations, and each one names the verdict it must produce. The framework for this
exists — never propose a second one.

## The public API is written first

A module's public API is what a program that depends on colibri calls and names. Nothing else is
reachable from outside the module (decision 115). A function that is public by accident becomes
one a dependent calls, and removing it later breaks that dependent, so decide the API before the
code that serves it.

- **The list comes before the code.** A step that adds a module, or a type a program holds,
  names the type's public functions and the root's exports in its entry in design §8. Its first
  commit holds the tests that list them, with `core.public_names.expect`, beside the type and
  beside the root. The test fails until each name exists, and fails again when one is added.
- **The example comes with the call.** A step that adds a call a program makes shows it in
  `examples/` and in docs/usage.md. The example is where a type with no name, a call a program
  cannot reach and a rule the caller must know show up, so write it before the step is done.
- **The root is the module's API file, and it exports names, never files.** Zig has no
  visibility between file-private and `pub`, so `src/<module>/<module>.zig` is the one place a
  name becomes public. A `pub` in any other file means only that another file of the module may
  call it. A line such as `pub const frames = @import("frames.zig");` exports every `pub` of that
  file, the ones its neighbours call too, so a root holds no such line beside `constants`, and
  `error_code` in `quic`. The `root-exports` lint rule refuses one.
- **No public name repeats itself.** A type named after its file is exported under its own
  name: `h2.Connection` and `http.Field`, never `h2.connection.Connection`. A function or a
  constant keeps the namespace of its file: `http.field.validate_name`. A function named after
  its file is exported under its own name: `server.Router`, never `server.router.Router`.
- **Every root reads in one order.** The modules it re-exports, `constants`, the private `files`
  struct that imports each file, each type under its own name, each function or constant under
  the namespace of its file, the test that lists the names, and last the test block that
  references each file so its tests run.
- **A struct's `pub fn`s are a program's calls,** for each type the root exports. Zig makes a
  function `pub` so that another file can call it, and a type that passes 500 lines is split over
  files. A function the type's other files call is therefore a free function that takes the
  type's pointer, in a file the root does not export, such as `connection_internal.zig`. Never
  make a method of an exported type `pub` to call it from another file. A type the root does not
  export, such as the connection an engine's slot holds, has no program's calls: its `pub`
  methods are the calls its module's other files make.
- **A type may hold a declaration alias of a call in another file** (decision 158 ruling 8). The
  alias names a function of another file of the module, as in
  `pub const decrypt = connection_tls.decrypt;`. A program then calls `connection.decrypt(...)`,
  and each file stays under 500 lines. The alias is a call a program makes, so it goes on the
  type's list. A call that only the module's own files make stays a free function, and the root
  does not export its file.
- **A check calls what a program calls.** The simulator, the corpus and `src/testing/` use the
  public API. A check that must read what a program does not reads a field, or the root exports
  that one name with a comment that says which check calls it.
- **A new public name is a design change.** It goes on its list in the commit that adds it, and
  the step's entry in design §8 says which program needs it. Never add one to make a test or
  another file compile.

Every library module follows these rules. A name code outside a module needs and the root lacks
is added to the root and to the list in its test, which prints the name that differs.

## Conventions

- Zig 0.16. One library, no binary, plus test-only entry points named in design §9.
- Names are settled — use them exactly: **h11**, **h2** and **h3** for the protocols (never
  "HTTP2"), **stream** for both h2 streams and QUIC streams with the protocol always named when
  both are in scope, **provider** for a caller-supplied vtable, and **endpoint** for one side of
  connections, as RFC 9000 §1.2 uses it. `server.Engine` is a server's endpoint, which takes part
  in many connections.
- The `server` and `client` APIs name each HTTP concept once, the same for h11, h2 and h3, with the
  word programmers know (decision 126): **header** and **headers**, **request body** and
  **response body**, **bytes**, **timeouts**. The protocol modules, and every comment that cites
  an RFC, keep that RFC's terms: **field line** and **field section** (RFC 9110 §5.2) and
  **content**. All prose and every comment say **bytes**, never octets. Only a quotation of an
  RFC, an ABNF rule such as `OCTET` or `dec-octet`, and a name in the code keep the RFC's word
  (decision 126 as amended on 2026-11-27).
- Names spell words out. `field_section_size`, not `fss`. No vowel-dropping. Domain vocabulary
  the RFCs use stays as the RFCs spell it (`alpn`, `aead`, `hkdf`, `psk`, `dcid`, `scid`,
  `pto`, `rtt`, `ack`). One-letter names only for loop indices. `_len` always counts bytes.
- Use the standard term. Before you name a thing, look up its term in an RFC, nginx, PostgreSQL or
  the operating system: `idle_timeout_ns`, and not `silence_ns`. Make up a word only when no term
  exists. The lint rule `standard-terms` refuses the words that it knows, and a review asks about
  each new name.
- Functions stay at cognitive complexity 15 or less, scored by `tools/cognitive_complexity.zig`.
  `test` blocks are scored under the same limit. Split the function; never raise the threshold.
- A hand-written source file stays at or under 500 lines, its tests included, enforced by
  `tools/lint/file_length.zig`. Split the file rather than raise the limit, and name every piece
  after the file it came from: `hpack.zig` becomes `hpack_decode.zig`, `hpack_table.zig`, and so
  on, keeping the original name as the entry point.
- Four or more files sharing a prefix move into a subdirectory named for it, the pieces keeping
  their full names: `src/quic/packet/packet_header.zig`.
- All parsing goes through a bounds-checked reader and all output through a bounds-checked
  writer. No raw buffer arithmetic outside them. Never assume host endianness; the wire is
  network byte order in h2 (RFC 9113 §2.2) and in QUIC (RFC 9000 §1.3), and colibri reads and
  writes it byte by byte.
- Operational errors — bad peer input, short buffers, a limit reached — return error values and
  fail closed. Assertions are for programmer error only, placed at contract points, never in a
  per-byte path that parses hostile input.
- An assertion states what colibri's own code checked before it. An order of a program's calls,
  and an order of a peer's bytes, are not that: each one returns an error value, or the call does
  nothing. A halt that either one reaches is a bug of colibri (decision 187). The exceptions are
  the halts a decision rules, such as the nine of decision 159. An assertion on the path of a
  public call that rests on an earlier call names that call in a comment, and a hostile check's
  driver makes the two in the other order.
- Write all prose in active voice with plain words, following Google's Technical Writing One and
  Two: short sentences with one idea each, terms defined before use, lists for list-like content,
  strong verbs, no rhetorical flourishes or metaphors. Write it in ASD-STE100 Simplified Technical
  English too: descriptive sentences of 25 words or fewer and procedural ones of 20 or fewer, one
  topic in each sentence, simple tenses, one word for one meaning, no -ing form used as a noun or a
  modifier, and no noun cluster of more than three words.
- Name what literally happens. The failure mode is a vague spatial metaphor standing in for a
  plain verb: a value "reaches" a buffer instead of being written, a limit becomes a "seam"
  instead of the constant it is. Before an abstract word, ask what literally happens and write
  that.
- One name per thing, and it is the name in the code. Never invent prose shorthand for something
  a field or constant already names.
- Every GitHub issue reference carries its full URL
  (`https://github.com/c4milo/colibri/issues/1`), never the bare hash-and-number form. Markdown
  may keep the short form as the link label; Zig and shell comments spell the URL out.
- Every Markdown file is GitHub-flavored Markdown and must render on GitHub as written: real list
  markers only (no bare `3b.` lines, which GitHub folds into the paragraph above; nest them as
  list items), pipes inside a table cell escaped as `\|`, fenced code blocks with a language, no
  definition lists, no LaTeX.

### Commits

- A commit message is a Conventional Commit: `type(scope)!: description`, with the scope and the `!`
  optional. The type is one of a closed set — `feat`, `fix`, `docs`, `test`, `refactor`, `perf`,
  `build`, `ci`, `chore` — and a scope, when present, holds lowercase letters, digits and hyphens.
  The scope allows digits because `h2` and `h3` are the two commonest scopes, and a rule admitting
  letters alone would refuse them. Scopes track the module graph: `h2`, `h3`, `quic`, `hpack`,
  `qpack`, `wire`, `http`, `tls`, `crypto`, `core`, `sim`, `golden`, `bench`, `h11`, `server`,
  `qlog`, `client`, `dnssec`, `websocket`, `s3`, `sigv4`, `colibri`. A scope outside that set is a warning rather
  than a refusal, because the set grows when the graph does and docs/design.md §3 is the authority
  on it, not the linter.
- The description is imperative, starts with a lowercase letter, and ends without a period: write
  `add the huffman decoder`, never `Adds the Huffman decoder.` The subject line stays at or under
  72 columns.
- Exactly one blank line separates the body from the subject. A body line stays at or under 100
  columns and the body stays at or under 4 paragraphs and 150 words. The diff shows the what, so
  the body says why. Reasoning that outlives the commit belongs in `docs/`: state the why in a
  sentence and name the document.
- Stage by explicit path. Never `git add -A` and never `git add .`
- Mutation results belong in the body when a commit adds or changes a check.
- A commit message and a pull request description name no AI tool. They carry no `Co-Authored-By`
  trailer for one, no `Claude-Session` trailer and no "Generated with" line. The owner ruled it on
  2026-11-21, and the rule overrides a tool or a harness that asks for one.
- The owner, Camilo Aguilar, is the author and the committer of every commit. A session sets
  `git config user.name` and `git config user.email` before its first commit, to the name and
  the email that the owner's commits on main carry:
  `git log -1 --author='Camilo Aguilar' --format='%an <%ae>' origin/main` prints them. The owner
  ruled it on 2026-11-29, and the rule overrides a tool or a harness that sets another identity.
- A session holds no key of the owner's, so it signs no commit. Where its harness signs each
  commit with a key of its own, the session runs `git config commit.gpgsign false` first (the
  owner's ruling of 2026-11-29).
- A comment, a review, a reply or an issue that a session posts on GitHub names no AI tool either.
  The one exception is a cloud session whose harness ends each comment with such a line: that
  session posts its comment with the line.

## Layout

- `build.zig` stays short: build options and the module graph. Helpers belong in `build/`.
- `src/<module>/` is one Zig module, declared in `build.zig` with its imports listed. The package
  exports one of the twenty library modules, `colibri`, whose root names the nineteen others. So
  a dependent calls `dependency.module("colibri")`, and reaches each module as `colibri.<name>`
  (decision 170). The simulator, the corpus and `src/testing/` are not library modules. A module
  can only `@import` what `build.zig` gives it, so the dependency direction is enforced by the
  build and not by review. The graph is design §3 and the rest of the design depends on it — read it before
  adding a module or an edge.
- The one edge that must never exist: **`quic` may not import `http`, `h2`, `h3`, `h11`,
  `websocket`, `hpack` or `qpack`.** QUIC knows nothing about HTTP (decision 5). The QUIC simulator runs with no HTTP module
  in the graph at all, and that is the check that proves the boundary.
- Each module owns its `constants.zig`, which exports one file for each group of decision 137:
  `constants_protocol.zig` for what the RFCs fix, `constants_limits.zig` for the bounds colibri
  chose, `constants_policy.zig` for the other values colibri chose, and one file for each
  algorithm's parameters. A new constant goes into the file of its group. A limit two modules
  share belongs in `src/core/constants_limits.zig`. A comptime assert stays with the constant it
  pins.
- Tests belong in the file they test. Fixtures and corpora belong beside the module that reads them.
  The one exception is the TLS test identity, which the tests of several modules read: it lives
  once in `src/testing/testdata/`, a test-only module no packaged module imports, beside the
  openssl commands that made it. Each example over TLS has an identity of its own (decision 181).
- `src/testing/` holds the test-only entry points of design §9. It is excluded from the packaged
  library and is one of two places permitted to open a socket. The other is the Rotor adapter
  of `.private` and `.attached`, `src/colibri/rotor_host*.zig`, with the tests of the two kinds on
  loopback (decisions 150, 159 and 205). Every endpoint there does its I/O
  without blocking: Rotor's one system call per tick, and no other call that waits (decisions 46,
  58 and 83).
- `examples/` holds a Zig project for each example, which a project that depends on colibri could
  be (decision 181). Each `build.zig.zon` fetches colibri by URL and hash, as `zig fetch --save`
  writes it, and each program imports `colibri` alone, as a dependent does (decision 170). They
  run on Rotor's loop over the in-memory links of `examples/harness/`, a package each depends on
  by path, and every one opens no socket except three. `examples/colibri_server/` and
  `examples/colibri_attached_rotor/` bind loopback through `colibri` (decisions 159 and 205), and
  `examples/colibri_unix_socket/` listens on Unix sockets (decision 209). Each
  example over TLS has an identity of its own in its `tls/` folder, which
  `tools/h2_interop/tls_identity.go` minted. A project keeps its files at its folder's root, beside
  its `build.zig`, since the lint reads a `src/` folder as the library's.
- `src/golden/` holds the byte-exact corpus with a manifest naming each file's length, checksum
  and expected verdict.
- `tools/` is developer tooling, run by `zig build lint` and never linked into the library. Its rule
  implementations come from pepegrillo, a lazy Zig package in `build.zig.zon` (decision 36);
  `tools/` holds colibri's configuration of each rule and the rules only colibri has.
- `docs/` is the design set. `bench/` holds benchmarks with their scripts and their committed
  baselines.
- Each decision is a file of its own, `docs/decisions/NNNN-slug.md`, and `docs/decisions.md` is
  their index. Each step of design §8 is a file of its own, `docs/design/steps/step-<id>.md`, and
  §8 in `docs/design.md` is their index. A new decision or step gets its file and a row in its
  index, in the commit that adds it, so GitHub renders every page.
- `spec/` holds the formal specifications: one directory per TLA+ model in `spec/tla/`, and Lean
  proofs, when there are any, in one Lean project in `spec/lean/` (decision 67). Every project
  that uses pepegrillo keeps them this way. `spec/sapo/` holds sapo's proofs, one file for each
  module that they prove, each of which imports its modules as a program does (decision 197).

## Performance

colibri runs inside other people's hot paths, so cost is part of the design and not a later pass.
The discipline is [Abseil's performance hints](https://abseil.io/fast/hints.html), applied to this
tree. Design §11 holds the method and the numbers.

- **Measure; do not assume.** A performance claim carries a number, the command that produced it
  and the machine it ran on. `bench/` holds the baselines; macOS publishes no number (decision 32).
- **Know the order of magnitude before optimizing.** A cache reference, a main-memory read, a
  syscall and a network round trip are orders of magnitude apart. Say which of the four a change
  moves, and by how much.
- **Cross the caller's boundary in bulk.** One call reads a whole frame; one call writes every
  unsent reply. A per-byte entry point is a per-byte cost.
- **The hot path allocates nothing**, which non-negotiable 4 already requires. What is left to
  judge a change on is syscalls, copies, cache misses and branches.
- **Lay out structs for the cache.** Keep the fields one function touches together, hold hot
  mutable fields apart from read-only ones, use the smallest integer that holds the value, and
  index a fixed array rather than follow a pointer.
- **No two threads write one cache line.** colibri is single-threaded per connection; the
  endpoints of §9 give each core its own state and share nothing.
- **Fast path first, slow path in its own function**, so the common case stays small enough to
  inline and the rare case costs nothing to skip.
- **Precompute what cannot change.** The Huffman and static tables are generated at build time,
  and a value that is the same on every call is computed once, outside the loop.
- **Nothing counts, samples or logs on the per-frame path.** A statistic that costs a branch per
  frame has a price; drop it or sample it outside the loop.
- **A rewrite that only reads better is not a performance change.** Name the cost it removes.

## Ask before

- Changing a named limit: a value in a `constants_limits.zig`, whose test pins it (decision 137).
- Adding a dependency. The library has one: stdx, whose `crypto` is chapulin, which it links for
  TLS and packet protection (decisions 94 and 174), whose gzip and deflate decoders h11 imports, whose zstd and
  brotli decoders the client imports, whose JSON module qlog imports (decisions 90, 91, 101
  and 102), and whose DEFLATE coder and UTF-8 check `websocket` imports (decision 191). stdx's `platform` detects the CPU's features: a program calls
  `CpuFeatures.detect()` once and depends on stdx itself to do it, and passes the value to each
  configuration and to `stdx.crypto.init`, whose `Context` each TLS value and `colibri.Server`'s
  configuration hold (decision 175). colibri never detects. The package does not export stdx
  (decision 97 as amended).
  It has no allocator at all (decision 35). `server` imports stdx's `json` module too (decision
  151), `colibri` imports stdx for the `crypto.Context` its server's configuration takes
  (decision 175), and `colibri` imports Rotor for the loop of its `.private` and `.attached` kinds,
  in `src/colibri/rotor_host*.zig` alone. Rotor is lazy: a dependent fetches it only when it
  passes `.rotor = true` (decisions 150, 159 and 205). Six more are ruled for the
  tooling and the tests, and the library imports none of them except as above: pepegrillo, the
  tooling `tools/` builds on (decision 36); Rotor, the loop `src/testing/`'s endpoints and
  `examples/` run on (decisions 58, 83 and 96); TLC, the TLA+ model checker `zig build tla` runs through pepegrillo (decision 67);
  `qpackers/qifs`, the QPACK vectors `tools/qpack_vectors.zig` decodes (decision 75); the Lean
  toolchain, which `zig build lean` runs through pepegrillo (decision 77); and sapo, the model
  checker that `zig build verify` runs on `spec/sapo/` (decision 197).
- Weakening an assertion or an invariant to make a test pass.
- Removing or renaming a name on a public list (decision 115). A dependent builds against it.
- Adding an edge to the module graph, and always before adding one into `quic`.
- Implementing anything docs/decisions.md §"What colibri does not build" says no to.

## Commands

Everything below exists. Change this section when a step adds or renames a command.

- Build: `zig build`. `-Drelease` builds ReleaseSafe; ReleaseFast and ReleaseSmall are not
  offered, because assertions stay on in production.
- Guide: `zig build guide` installs pepegrillo's guides from the commit `build.zig.zon` pins:
  the performance method to `zig-out/docs/performance/` and the API guide to
  `zig-out/docs/api.md`. pepegrillo's `add_guide_step` adds the step.
- Lint: `zig build lint` — cognitive complexity over `src`, `tools`, `bench`, `build/`,
  `examples`, `spec/sapo` and `build.zig`, then the `tools/lint` rules: heap, io, determinism
  (no clock, no PRNG, outside
  `src/testing`), testing-clock (no clock in `src/testing`, decision 63), unbounded-loop,
  relative-import, module-graph, magic-numbers, markdown GFM, file length, rfc-citation
  (a validation branch with no RFC section comment), peer-index (invariant 3) and
  static-alignment (a global states `align(@alignOf(T))`, which Zig 0.16's x86_64 backend needs
  to place it right), global-state (no library `var` that every thread shares; a fixture
  several test files share lives in a `*_test_support.zig` file) and root-exports (a library
  module's root exports no file but `constants`, and lists what it exports in a test; decision
  115) and rotor-import (only `colibri`, `testing`, `testing_client`, `testing_udp` and `example`
  get Rotor, only through `lazyDependency`, and only `src/testing/` and
  `src/colibri/rotor_host*.zig` import it; decision 159; an example's build is its own project's,
  decision 181), type-function-suffix (a public type
  function is named for its thing, never `...Of`) and kept-options-pointer (an `init` copies
  what it keeps of a `*const` options parameter; decision 158 ruling 2) and slow-std (no
  `std.mem.copyForwards` or `std.mem.copyBackwards`, which copy one byte a step in Zig 0.16;
  `@memmove` in their place, design §8 step 55) and memset-export (each program whose build
  links stdx exports stdx's vector `memset` from its root file, and a new program that links no
  stdx joins the rule's `excluded_programs`; decision 198), dependency-pins (each project of the
  tree pins the version of a package that the root `build.zig.zon` pins) and standard-terms (no name has
  a word for which a standard term exists). The io rule exempts `src/testing/` and,
  of `src/colibri/`, the Rotor adapter and the tests of `.private` and `.attached` on loopback. Every rule
  `tools/lint/main.zig` registers runs, and a canary tree in `build/lint.zig` proves it. A third
  run over the files rotor-import allows must exit 0. The
  rules read `bench/`, `build/`, `examples/`, `spec/sapo/`, `src/`, `tools/` and `docs/`, and
  the Markdown
  files at the repository root, which `lint_rule_files` in `build.zig` names. A new one joins
  that list. Both walks pass pepegrillo's `--skip-directory zig-pkg`, so a package that a
  person's build fetched into an example's folder is not read (decision 181).
- Test: `zig build test` — depends on `lint`, then every module's unit tests and `golden-check`.
  `zig build test-<module>` runs one target's tests with nothing else in the graph, which is what
  a mutation is measured against.
- Fuzzer: `zig build test-<module> -Dfuzz --fuzz=<runs>` runs the module's fuzz properties under
  Zig's fuzzer. `build/fuzz.zig` gives it Zig 0.16.0's test runner with one line fixed, and
  `zig build test` keeps Zig's own runner (decision 144). `tools/ci.sh` does not run it. On
  x86-64 Linux it needs `-Drelease` too: Zig's own backend builds Debug there and writes no
  coverage map, and the run stops with "pcs_len was zero".
- Line coverage: `tools/line_coverage_check.sh` runs `zig build line-coverage`, which builds each
  library module's tests in Debug with LLVM and runs them under kcov 43 through pepegrillo's
  `coverage` tool (`build/line_coverage.zig`, `tools/line_coverage.zig`). It prints each module's
  share of lines that the tests run, and the total. kcov runs on Linux alone: the script uses the
  host's kcov 43, or else an ubuntu:26.04 container, which needs Docker. `tools/ci.sh` runs it on
  Linux and skips it on another host. On each push to main whose checks pass, the job
  `line coverage badge (x86-64 Linux)` writes the total to `.github/badges/coverage.json` on the
  orphan branch `badges`, which the README's badge reads
  (https://github.com/c4milo/colibri/issues/167). It runs no check. It and `Bench`'s job
  `bench/chart_release.py (x86-64 Linux, release)` are the two jobs that may write to the
  repository (decision 185).
- Golden corpus: `zig build golden-check` checks the embedded corpus against the constructors;
  `zig build golden` regenerates `src/golden/` and refuses a directory carrying a `FROZEN` marker.
- Route tables: `zig build router-check` compiles `tools/fixtures/router_refused.zig` once for each
  refusal of `server.Router`, and requires each compile to fail with the message of that refusal
  (`build/router_check.zig`, decision 122). The case `accepted` must compile. `zig build test` runs
  it.
- colibri's kinds: `zig build colibri-loop-check` builds `src/colibri/loop_check_test.zig` once
  for each case (`build/colibri_loop_check.zig`, design §8 step 44d). A `.hosted` server and client
  must compile and run with no socket. `run`, `fetch` and `port` on `.hosted`, and `turn` and
  `complete` on `.private`, must fail to compile with colibri's message. Nine programs must halt
  with SIGABRT and colibri's message: a stray completion, `deinit` of a `.hosted` object before
  `stopped()`, a handler or a route that calls `turn`, `complete` or `run` inside a turn, and a
  handler that calls `fetch` (decision 159, rules 6, 2 and 4). It builds
  `src/colibri/rotor_host_attached_loop_check_test.zig` for the cases of `.attached` the same way
  (decision 205): the calls that it refuses, `deinit` before `stopped()`, a call
  after `deinit`, a reactor with no place for an operation, and a server for h3 alone with no identity. `zig build test` runs it.
  `zig build colibri-hosted-check` builds five cases of the two files against `colibri` with no Rotor, as
  a dependent that passes no `.rotor = true` gets it (`build/colibri_hosted_check.zig`, design §8
  step 44k). `hosted_init` must compile and run. A `.private` and an `.attached` server
  and client must fail to compile with colibri's message. `zig build test` runs it.
- Route cross-check: `zig build router-hidden-check` runs two test binaries apart from `zig build
  test-server` (`build/router_check.zig`, the owner's rulings of 2026-10-14). `router-hidden`, from
  `src/server/router_hidden_check.zig`, runs `src/server/router/router_hidden_test.zig`, which
  compares the check of hidden routes with a brute force on small tables. `router-quota`, from
  `src/server/router_quota_check.zig`, runs `src/server/router/router_quota_test.zig`, a table of
  257 routes whose quota must count its longest segment. Each compile takes about a minute, and
  the step compiles the two in parallel. Measure a mutation of the check of hidden routes against
  this step. `zig build test` runs it, and fails when it does not run a step whose name ends in
  `-check` (`build/check_steps.zig`).
- Generated tables: `zig build huffman-table` regenerates `src/wire/huffman_table.zig` from RFC
  7541 Appendix B, `zig build static-table` regenerates `src/hpack/static_table.zig` from its
  Appendix A, and `zig build qpack-static-table` regenerates `src/qpack/static_table.zig` from
  RFC 9204 Appendix A; `zig build test` fails when a committed table differs from what its RFC
  yields.
- Vectors: `zig build hpack-vectors` decodes every story of the vendored
  `src/hpack/hpack-test-case/` and round-trips `raw-data/` through the encoder (decision 38).
  `zig build qpack-vectors` decodes every encoded file of the `qifs` package, fetched on the
  first build (decision 75). `zig build test` runs both.
- Simulator: `zig build sim -- --<check>-seed <hex>` runs one seed and prints its trace;
  `zig build sim -- --<check>-check [seeds]` runs the check over `[0, seeds)` and prints the census.
  Every check is also a test inside its module, so `zig build test` runs them, silently. The QUIC
  checks but the hostile one have no command line of their own: `zig build test-sim-run-quic` runs them, in a module
  with no HTTP module in its graph (decision 5), and each one's census is pinned in its test.
  The h2 window check, `src/sim/h2_window_check.zig`, moves 32 MiB between a colibri client and
  server over a simulated round trip of 50 ms at 1 Gbit/s, on its own clock, and each transfer
  must end within its count of round trips (design §8 step 84).
  The h2 hostile check, `src/sim/h2_hostile_check.zig`, calls one h2 connection as its peer and
  as its program at once, and each call must return (decision 187, design §8 step 105).
  `--h2-hostile-check` prints each seed before it runs it, so the last line before a halt names
  the seed. The QUIC hostile check, `src/sim/quic_hostile_check.zig`, does the same for one QUIC
  connection, whose peer's packets the driver seals itself (design §8 step 106).
  `--quic-hostile-seed` and `--quic-hostile-check` run it from `sim`, and its test runs in
  `zig build test-sim-run-quic`. The h3 hostile check, `src/sim/h3_hostile_check.zig`, does the
  same for one h3 connection over an honest QUIC layer (design §8 step 107), with
  `--h3-hostile-seed` and `--h3-hostile-check`. The engine hostile check,
  `src/sim/engine_hostile_check.zig`, does the same for one `server.Engine` and several peers
  over TCP in cleartext (design §8 step 108), with `--engine-hostile-seed` and
  `--engine-hostile-check`. The h11 hostile check, `src/sim/h11_hostile_check.zig`, does the same
  for one h11 connection, a server's or a client's (design §8 step 109), with
  `--h11-hostile-seed` and `--h11-hostile-check`. The pool hostile check,
  `src/sim/pool_hostile_check.zig`, does the same for one `client.ConnectionPool` and its
  servers over TCP in cleartext (design §8 step 110), with `--pool-hostile-seed` and
  `--pool-hostile-check`. The pool secure hostile check,
  `src/sim/pool_secure_hostile_check.zig`, does the same for one `client.ConnectionPool` over
  TLS on TCP and over QUIC, with its choice between the two (design §8 step 111), with
  `--pool-secure-hostile-seed` and `--pool-secure-hostile-check`. The engine secure hostile
  check, `src/sim/engine_secure_hostile_check.zig`, does the same for one `server.Engine` whose
  peers speak h11 and h2 over TLS and h3 over QUIC (design §8 step 113), with
  `--engine-secure-hostile-seed` and `--engine-secure-hostile-check`. The websocket hostile
  check, `src/sim/websocket_hostile_check.zig`, does the same for one `websocket.Connection`, a
  server's or a client's. A second connection of the other role reads each frame that it writes
  (design §8 step 122), with `--websocket-hostile-seed` and `--websocket-hostile-check`.
  The tunnel flood check, `src/sim/tunnel_flood_check.zig`, floods the websocket tunnels of one
  `server.Engine` while sends take random lengths, and requires that the program's memory of
  echoes never fills (decision 196, design §8 step 136), with `--tunnel-flood-seed` and
  `--tunnel-flood-check`.
  Each hostile check's driver must call each public function of its type, or name it with the
  reason in `src/sim/hostile_calls_test.zig`, or for QUIC in
  `src/sim/quic_hostile_calls_test.zig`: `src/sim/hostile_calls.zig` holds the test (design §8
  step 114). `zig build sim -- --hostile-from <hex>` runs 4,096 seeds of each hostile check, and
  of the tunnel flood check, from that seed, and `tools/hostile_seeds.sh [first seed]` runs it in
  ReleaseSafe from the clock in seconds. The nightly job runs the script, and `tools/ci.sh` runs
  it only with `CI_TLA=all`.
- Conformance: `tools/h2spec.sh [--tls]`, `tools/h3spec.sh`, `tools/interop.sh` —
  each starts the test-only endpoint of design §9 and runs the pinned suite version.
  `tools/h2spec.sh` runs the suite in cleartext twice: against the server with `--h2`, which
  speaks h2 alone, and against the server naming no version (decision 117), which reads the case
  that sends an invalid preface as h11 (RFC 9113 §3.3). With `--tls` it also runs `h2spec -t -k`
  against the h2 server's `--tls` mode, which needs Go to mint the identity. `tools/h3spec.sh` fetches
  h3spec once and checks it against a pinned SHA-256. It needs the `SUITE=aesgcm` object, because
  h3spec offers AES suites alone, and runs the server with `no-ecn`, because h3spec's client does
  not parse an ACK frame that carries ECN counts. `tools/h3load.sh [requests] [port]` runs `h2load --h3`
  from an image `tools/h3load/Dockerfile` builds from pinned tags; it needs Docker.
  `tools/h2_interop.sh [--tls] [go] [nghttpd] [h2o] [caddy]` runs the test-only h2 client
  (`zig build http-client`) against other implementations' servers in cleartext, and with `--tls`
  over TLS too, through the client's `--tls <anchor-prefix> --seconds <unix-seconds>` mode; it
  needs `go`, `docker` and `python3`. `tools/h2_server_interop.sh [--tls] [curl] [nghttp]
  [go]` runs curl, nghttp and Go's client against the test-only h2 server the same way;
  it needs `go` and `docker`. With `--tls` each also runs a handshake colibri refuses, the client
  pinning another root and a Go client offering TLS 1.2 alone to the server, and requires Go to
  read colibri's alert. Over TLS the server takes `--seconds <unix-seconds>` and then issues
  session tickets: each server script requires a new connection of Go's client to resume, and
  one to a server without `--seconds` to run a full handshake (decision 161). Both endpoints
  take `--h11`: in cleartext it makes them speak h11, and over TLS it makes them offer
  `http/1.1` alone instead of `h2` and then `http/1.1`. The
  server takes `--h2` for h2 alone the same way. With neither, the server in cleartext names no
  version and speaks h2 when a connection's first bytes are h2's preface and h11 otherwise
  (decision 117), as the h11 and h2 server scripts run it. The
  server takes `--h3-port <port>`, the UDP port each TLS connection advertises h3 on, and nghttp
  must read one ALTSVC frame naming it over TLS and none in cleartext (design §8 step 17b).
  `tools/h11_interop.sh [--tls] [go] [h2o] [caddy]` and `tools/h11_server_interop.sh [--tls] [curl]
  [go]` run the same peers over h11: the client against Go's, h2o's and Caddy's servers, and curl
  and Go's client against the server, where curl also offers no ALPN over TLS and must read an
  Alt-Svc line naming h3 over TLS and none in cleartext. `tools/h11_server_interop.sh curl` also
  posts to a route that answers 405 at the head (decision 160): curl must read each 405 with a body
  under the bound and past it. A python3 client on the host then keeps writing past the bound. It
  must read the whole 405 and the end of the data with no reset, a later write must be
  acknowledged, and a write after that must fail at the server's close. The script needs python3.
  Against Go the client also runs 8 GETs
  through one pool with `--tcp-connections 8`, which must open 8 connections (decision 125).
  Both endpoints also take `--coded` (decision
  101): the server codes its answers in gzip or deflate, and each server script requires curl
  with `--compressed` and Go's client to read gzip; the client offers br, zstd, gzip and deflate
  and decodes each, and each client script runs it against Go's server with `-gzip`, h2o's
  `compress`, which answers in br, and Caddy's `encode`, which answers in zstd. With `--tls` all
  four also send colibri a record that does not authenticate once the handshake is complete, from
  `tools/h2_interop/forged_record.go` as a client and as a server, and require Go to read
  colibri's `bad_record_mac` (RFC 9846 §5.2). None is part of
  `zig build test`. CI runs each of them on every push, except `tools/interop.sh`, which it runs
  every Monday, and `tools/h3load.sh`, which only a person runs. A person runs each before calling
  a step done.
- CI: `[CI_TLA=all] tools/ci.sh [report.md]` runs every check above that exists, except
  `tools/interop.sh` and `tools/h3load.sh`, and writes the report, with the wall time of each
  section; the workflow `CI`, `.github/workflows/ci.yml`, runs it on each push to main and on each
  pull request to main (decision 47 as amended on 2026-11-22). By default it skips the TLA+ models
  and the trace checks below, and the report has a row that says so; with `CI_TLA=all` it runs them
  too, and it refuses any other value (decision 67 as amended on 2026-11-05). The job `tools/ci.sh
  (x86-64 Linux)` sets no `CI_TLA`, so it runs no TLC. A new
  check joins `tools/ci.sh`, never the workflow file, so CI and a person run the same thing. There
  are four exceptions (decision 47 as amended). The jobs `tools/http_garden.sh (x86-64 Linux,
  weekly)` and `tools/interop.sh (x86-64 Linux, weekly)` run by hand and every Monday. The job
  `zig build test (arm64 Linux)` runs on each push and pull request, where a person runs the same
  command. No job runs on macOS (decision 47 as amended on 2026-12-23), so run `zig build test` on a
  Mac before a step is called done. The job `zig build tla and tools/*_trace.sh
  (x86-64 Linux, nightly)` runs them by hand and every night. Each job of `CI` and `Bench` is
  named `<command> (<machine>[, <schedule>])`, and a workflow's name is its file's.
  The schedule is paused since 2026-12-26, so a person starts the weekly and the nightly jobs.
- Ports: no check `tools/ci.sh` runs binds a fixed port, so two runs on one machine do not collide
  (https://github.com/c4milo/colibri/issues/94). Each peer a script starts binds port 0 and prints
  `listening on port <port>` once its socket is bound. `tools/listening_port.sh <log> [seconds]`
  waits for that line and prints the port, and `tools/listening_port_check.sh` checks the helper.
  A container peer gets the host port Docker chooses and a name the run alone has; its script
  waits for the peer's own socket inside the container and then for the host port. A new check
  does the same. `tools/h3load.sh` and `bench/run.sh`, which `tools/ci.sh` does not run, keep a
  fixed port.
- HTTP Garden: `tools/http_garden.sh [origin...]` builds the Garden, pinned by commit, patched
  once (decision 88 as amended) and cached, with colibri's server added as an origin in its
  `--echo` mode (`tools/http_garden/`), and feeds every stream of `tools/http_garden/driver.py` to
  colibri and each origin, all of them by default. It reports each stream colibri parses
  differently from another origin, which is then judged against RFC 9112, and fails only when a
  stream went uncompared. It needs Linux, Docker with compose, `python3`, `uv` and tens of GB of
  disk. With `GARDEN_REGISTRY` set it pulls the origins' images from that repository and builds
  only the missing ones, and with `GARDEN_PUSH=1` it pushes what it built; the CI job uses
  `ghcr.io/c4milo/colibri-http-garden` (decision 88 as amended).
- Bench: `bench/run.sh [--filter] [--base <tree>] [--competitors] [--h11] [--h3] [--rounds <n>]
  [report.md]`, on Linux only, with the machine written down beside the numbers; macOS produces no
  published number (decision 32). It builds the test-only h2 server in ReleaseSafe and counts the
  server's instructions, cycles and system calls per request and per connection with `perf stat`,
  run as root through `sudo -n`, in cleartext and over TLS (design §8 step 13a). Its input
  `h2-routes-many` runs the server with `--routes github`, so the judge counts the router's cost
  over the GitHub API's GET routes (design §8 step 13h). Its input `h2-k8s-routes-many` runs it
  with `--routes kubernetes`, over a sample of the Kubernetes API's routes, whose segments are
  longer (design §8 step 13l). Its inputs `h2-routes-post-many` and
  `h2-routes-post-late-many` send a POST with a body to a route of that route table, whose route
  reads the whole body (design §8 step 50b). Its inputs `h2-large-many` and `h2-tls-large-many`
  run the server with `--body 262144`, so each answer carries 256 KiB (design §8 step 13n). Its
  input `h2-coded-many` runs it with `--coded` and asks for gzip, so each answer goes out coded
  (design §8 step 13t). With
  `--base` it
  builds a second tree, measures the two in turns, and fails when an input loses past the noise.
  `.github/workflows/bench.yml` runs it on the `ubuntu-24.04-arm` runner, the judge, in two jobs
  when a person starts it (decision 33 as amended), and the four runs of the README's charts on
  each release tag (decisions 185 and 193). `--competitors` measures nginx, h2o, hyper,
  http.zig, Go's net/http, fasthttp and Fastify in turns with it, from `bench/competitors/` (design
  §8 steps 13c, 13g, 13o and 13p). It needs nginx and h2o on the PATH, cargo to build hyper, Go to
  build net/http's and fasthttp's servers, Node and npm for Fastify, and `BENCH_ZIG_HTTPZ` naming the Zig 0.17.1 that builds http.zig;
  `BENCH_COMPETITORS` names a part of the list. `--h11` adds four h11 inputs,
  which wrk sends and which http.zig serves in cleartext alone; it needs wrk and curl. `--h3` adds
  four inputs that measure the test-only UDP server over h3, under the h2load
  `tools/h3load/Dockerfile` builds with HTTP/3, and needs Docker (design §8 step 13d):
  `h3-many` and `h3-one` under CUBIC, and `h3-bbr-many` and `h3-bbr-one` under BBRv3 (step 29d). With
  `--competitors` and `--h3`, quic-go's server answers the h3 inputs too, from its QUIC Interop
  Runner image, pinned by digest, and axum on quinn, which cargo builds from `bench/competitors/axum/`
  (design §8 step 13r). `--filter` needs neither perf nor taskset and reads the server's
  CPU time from /proc: its numbers order candidates on a laptop and are never published. It needs
  Zig, h2load, curl, python3, and Go to mint the TLS identity. `zig build bench-memory` prints the static
  memory per connection for the objects the build targets (design §8 step 13b), and `zig build
  test` fails when `docs/performance.md`'s table for those objects differs from it.
  `bench/run.sh --latency [--rounds <n>] [report.md]` runs `bench/run_latency.sh` instead: paila,
  github.com/c4milo/paila, sends GET requests at fixed rates, each timed from its planned instant,
  over the GitHub API's routes to colibri's server with `--routes github` and
  to chi, axum, http.zig and Fastify from `bench/competitors/`, over h11 and h2, over h2 with TLS
  to all but http.zig, and over h3 to the UDP server with `h3 routes=github`, chi and axum. The report gives p50, p99 and p99.9 at each
  rate and each server's highest rate whose p99 stays under 10 ms (design §8 step 13f), and each
  rate's responses by their time, in bins of 1/20 of a decade, from the latency histogram that
  paila writes for each step of a ladder (design §8 step 134). The script
  builds paila at the commit that `bench/run_latency_paila.sh` pins, unless `BENCH_PAILA` names one
  (design §8 step 13f.10). paila runs a worker on each of its 2 cores. It keeps 512 requests in
  flight over h2, h2-tls and h3, 32 connections of 16 streams, and 128 connections over h11.
  Each server runs the rates of a protocol as one ladder of paila, each rate a step on the same
  connections, and a sampler reads the server's threads and the UDP counts beside it each 0.1 s.
  `bench/report_latency_ladder.py` cuts them by step, so the report reads each step as a load of
  its rate (design §8 step 13f.11). `--waits` runs a load of each rate.
  The script builds colibri's server with `-Dserver-connections=160`, the connections each worker
  holds, 32 by default (design §8 step 13f.8). paila names the limit of each load itself: a rate
  where it named itself in most rounds measures paila. The report's column `paila the limit` says
  so, and the latency chart leaves the rate out. A rate the server held there
  still counts as held. For each
  load it also gives the share of the server's core that ran, and the UDP datagrams taken in, sent and dropped
  (design §8 step 13s), and paila's own figures. For each round that is not all 200 it names each status other than 200 and
  each of paila's errors, with its count (https://github.com/c4milo/colibri/issues/172). It needs
  Go, cargo, Node, openssl and BENCH_ZIG_HTTPZ, and the workflow's `latency` input runs it on the judge.
  `python3 bench/report_latency.py --test` checks its report, and `tools/ci.sh` runs it.
  `bench/run.sh --latency --network [--rounds <n>] [report.md]` measures colibri, chi and axum
  over h2-tls and h3 on the loopback device under four tc netem profiles of delay and loss. The
  report gives each server's p99 over h3 divided by its p99 over h2-tls (design §8 step 13i), and
  `colibri-bbr` is colibri's UDP server with `bbr` (design §8 step 29c). It
  needs sudo -n, tc, ethtool and sch_netem, and the workflow's `network` input runs it on the judge.
  `bench/run.sh --latency --waits [--rounds <n>] [report.md]` loads colibri and axum over h2 and
  h2-tls at 40,000, 80,000 and 160,000 req/s, and records the server's core with `perf sched
  record` during each load, then captures the heads of the packets of both directions with
  tcpdump. The report
  gives how often the server ran, how long each run took, how long it waited for its core, how long
  it slept between runs, its TCP segments a response, and how long the server and the client each
  took to answer the other. Then `perf stat` counts the server, and the report gives its
  instructions, cycles and system calls a request (design §8 step 13j). It
  needs sudo -n, perf and tcpdump, and the workflow's `waits` input runs it on the judge.
  `bench/run.sh --h3 --latency --waits` records colibri and axum over h3 alone, at 40,000, 60,000
  and 80,000 req/s, and captures the UDP datagrams of both directions. QUIC encrypts each
  datagram, so the report gives no turns over h3. Each report of `--waits` also gives each round:
  its rate reached, its p99, the server's longest run and delay, the longest gap between the
  server's packets, and the UDP datagrams dropped
  (https://github.com/c4milo/colibri/issues/179). The workflow's `waits` and `h3` inputs run it.
  The other runs of `--latency` ignore `--h3`.
  `bench/run.sh --latency --bulk [--rounds <n>] [report.md]` runs `bench/run_bulk.sh` instead:
  oha downloads a file of 2 MiB again and again for 30 s, from 1 and 4 connections, over a
  loopback path where tc holds the server's packets at 20 Mbit/s and 25 ms with a queue of 1,000
  packets, with no loss and with 1% loss. It downloads over h3 from colibri's UDP server under
  CUBIC, under BBRv3 (`colibri-bbr`) and under NewReno (`colibri-newreno`), chi, axum and ngtcp2's server under its own BBR (step
  29d), and over h2-tls from chi and axum, while a
  second oha sends a small GET each 100 ms. Its `h3-shared` runs load colibri under CUBIC and
  under BBRv3 at once through the one bottleneck. Its `h3-resume` runs download the file on
  connections of their own, from colibri under each of its three controllers, as it is and with
  `careful-resume` (design §8 step 35e). The report gives the download time at p50 and
  p90, the goodput, the GETs' p50 and p99, each controller's share of the shared bottleneck, and
  the time of a download on a new connection and on one that resumes
  (design §8 steps 13k and 29c). It needs sudo -n, tc, ethtool, sch_netem and Docker, and the workflow's `bulk` input runs it
  on the judge. With `BENCH_BULK_QLOG` set to a directory, colibri's servers write their qlog
  there, and the workflow's `qlog` input keeps it beside the report; no document publishes the
  numbers of such a run. `python3 bench/report_bulk.py --test` checks its report, and `tools/ci.sh` runs it.
  `bench/run.sh --profile [--h11] [--h3] [report.md]` runs each input once after the warm-up,
  under `perf record` with the call stacks, in place of the counts (design §8 step 13h). The
  report gives the functions that took the most samples, and `<report>-profile/` holds each
  input's folded stacks for a flame graph. The workflow's `profile` input runs it on the judge, and
  no document publishes its numbers. `python3 bench/report_profile.py --test` checks its report,
  and `tools/ci.sh` runs it. `bench/run.sh --websocket --profile [--competitors] [report.md]`
  samples the WebSocket inputs, and with `--competitors` each alternative under them too. Each
  section of the report gives the share of its samples that the kernel took (design §8 step 135).
  `BENCH_EVENTS`, the workflow's `events` input, names hardware events that a judge run counts
  beside its own, such as `l1d_cache_refill,stall_backend:u`, and the report gives each per unit
  (`bench/run_events.sh`, design §8 step 139).
  `bash bench/run_options_test.sh` checks the options that the two run with and the events, and
  `tools/ci.sh` runs it.
  `bench/run.sh --throughput [--competitors] [--h11] [--h3] [--rounds <n>] [report.md]` loads each
  server with h2load, or wrk for h11, at full speed for 10 s from the load cores, in place of the
  counts (`bench/run_throughput.sh`, design §8 step 13q). The report gives the requests a second
  each load tool counted, and how busy the server's core was: under 0.95 the load tool was the
  limit, and the server serves at least that rate. The workflow's `throughput` input runs it on the
  judge. `python3 bench/report_throughput.py --test` checks its report, and `tools/ci.sh` runs it.
  `bench/run.sh --websocket [--filter] [--base <tree>] [--competitors] [--rounds <n>] [report.md]`
  runs three WebSocket inputs in place of the others (`bench/run_websocket.sh`, design §8 step 128,
  decision 193). Each server echoes each binary message on `GET /echo`, colibri's with `--routes
  websocket`, and a unit is one message echoed. `websocket-small-many` sends messages of 64 bytes,
  `websocket-large-many` of 16 KiB, and `websocket-deflate-many` of 1 KiB under
  permessage-deflate. `bench/websocket/load`, a Go program of this tree, sends them on 8
  connections and compares each echo, and the report refuses a run where a message has no echo.
  `--competitors` measures uWebSockets, gorilla/websocket, tokio-tungstenite and Node's ws in
  turns with it, from `bench/competitors/`, and `BENCH_COMPETITORS` names a part of the list. It
  needs Go, and for the alternatives a C++ compiler with zlib's headers, cargo, Node and npm, and
  the network to clone uWebSockets at its pinned tag. The workflow's `websocket` input runs it on
  the judge. `tools/ci.sh` runs the load tool's tests, `go -C bench/websocket/load test ./...`.
  `bench/run.sh --websocket [--competitors] --throughput [--rounds <n>] [report.md]` gives the
  messages a second in place of the counts (`bench/run_websocket_rates.sh`, design §8 step 131,
  decision 193 as amended). The load tool keeps each input's messages on their way for 10 s, and
  counts the echoes that it read inside that time. The report marks a server whose core ran under
  0.95 of the time: the load was the limit there.
  `bench/run.sh --websocket [--competitors] --latency [--rounds <n>] [report.md]` sends each
  input at fixed rates, as one ladder on the same 8 connections, 5 s a rate. `--websocket` comes
  before `--latency`. The load tool times each message from its planned instant to the end of its
  echo, keeps 64 messages on their way on a connection at most, and names the side that was the
  limit of each rate. The report gives each rate's p50, p99 and p99.9, each server's highest
  sustained rate under a p99 of 10 ms, and each rate's echoes by their time, in bins of 1/20 of a
  decade. The workflow's `websocket` input with `throughput` or `latency` runs each on the judge.
  `python3 bench/report_websocket_latency.py --test` checks the latency report, and `tools/ci.sh`
  runs it.
- README charts: `python3 bench/chart.py cpu <report.md> <run> [out.svg] [--release <tag>]
  [--previous <file>]` draws the CPU time a request of each server from a judge's report of
  `--competitors --h11 --h3`. `throughput` draws
  the requests a second each server reached from a report of `--throughput` (design §8 steps 13m
  and 13q). `latency` draws latency distributions from the reports of `--latency`, as
  `websocket-latency` does: for each protocol, one row for each server at the highest rate that
  every server sustained in every job where paila was not the limit (design §8 step 134).
  `websocket` draws the CPU time a message of each server from a report of `--websocket
  --competitors`, as `cpu` draws a request's (design §8 step 128). `websocket-throughput` draws
  the messages a second of each server from a report of `--websocket --competitors --throughput`.
  `websocket-latency` draws latency distributions from the reports of `--websocket --competitors
  --latency`: for each input, one row for each server, which counts its echoes by their time at
  the highest rate that every server sustained in every job, with its p50 and its p99. Each row is
  of the job with the higher p99 (design §8 step 131). Each bar
  chart draws the first job of its run. `latency` takes the reports of each job of that run,
  joined by commas (`bench/chart_jobs.py`, design §8 step 13f.7), and draws each row of the job
  with the higher p99, as `websocket-latency` does.
  Each chart writes colibri's values beside its SVG as
  `<chart>.json`, under the release `--release` names. With `--previous`, the previous release's
  file, it marks each value of colibri that moved 5% or more with ▲ or ▼ (design §8 step 13u). A
  bar chart also takes the reports of each job, joined by commas: it draws the first and keeps each
  job's value. A value gets a mark only where every job moved, and not where the load tool set it,
  a ≥ bar or a rate where paila, or oha before design §8 step 13f.10, set the latency (decision 185,
  rule 5). The latency chart's method holds the load, which names its tool, so a release under
  another tool marks no latency change. Each latency chart marks colibri's busy share at the
  highest rate that every job of both releases held, and no highest sustained rate. Each file
  names the CPU model of each job, and a mark reads only the jobs of the previous release's model
  (decision 190, design §8 step 13u). The first line under each title names the version and
  the commit it measured, as `colibri v0.26.3, commit 5e94ced4`, from the report's `version=`,
  which `bench/run_version.sh` writes, or else from `--release`. A chart exits with no version
  (design §8 step 102).
  `python3 bench/chart.py --test` checks the six charts, and `tools/ci.sh` runs it.
- Release charts: each `v*` tag runs `bench.yml`'s six runs of the charts, each on two runners,
  and its job `charts` runs `python3 bench/chart_release.py <reports> <tag> <runs> --publish`
  (decisions 185 and 193, design §8 steps 94, 128 and 131). It draws each chart against the
  previous release's file of
  values, attaches the charts and the files to the tag's release, puts a section "Charts" with
  what moved 5% or more in its notes, and writes them as the one commit of the branch `charts`,
  which the README shows them from. The section shows each chart as an image, from that commit by
  its hash, and the script keeps the commit under `refs/charts/<tag>` so that a later release
  leaves it reachable. The README and docs/performance.md quote no number of a chart.
  The workflow's `release` input runs the same for a tag a person names, and `reports` names its
  six runs, cpu, throughput, latency, websocket, websocket-throughput and websocket-latency, to
  draw their reports with no job measuring.
  `python3 bench/chart_release.py --test` checks it, and `tools/ci.sh` runs it.
- Instructions: `zig build instructions` runs pepegrillo's `instructions` tool
  (`tools/instructions.zig`, design §8 step 129, decision 193). It counts the instructions of one
  round of each case of `bench/websocket/websocket_count.zig` under cachegrind: eight echoes of a
  server's `websocket.Connection`, a client's round and a handshake, with no socket. A case that
  moves more than 2% from `bench/instructions.zon` fails, whether it grows or falls. The file
  names the counter `cachegrind 3.26.0` and the target `x86_64-linux`, so the count needs that
  valgrind on x86-64 Linux; under another the tool exits 2. `zig build instructions-rewrite`
  writes the file anew, in a commit that says why a count moved. `tools/ci.sh` runs the count
  where valgrind is on the path of an x86-64 Linux host, and the push job installs valgrind.
  `zig build test` builds both programs and runs the tool's tests, which read the file.
- Router probes: `bench/router/compile_time.sh [--tree <tree>] [table...]` compiles each route
  table of `bench/router/build.zig` twice and prints the wall time of each compile.
  `bench/router/run_time.sh [--tree <tree>] [count]` counts the instructions of one `match` under
  callgrind, in a container that `bench/router/valgrind.Dockerfile` builds; it needs Docker. Each
  one builds from a copy of `bench/router/` in the tree's `.zig-cache`, so the packages that Zig
  fetches stay out of `bench/` (design §8 step 21e, decision 122 as amended on 2026-10-14). Neither
  one is part of `tools/ci.sh`, and their numbers are never published (decision 32).
  `bench/router/competitors/run.sh [rounds] [table]` matches the routes of one table of its
  directory with colibri's `match` and with http.zig's, matchit's, actix-router's, httprouter's,
  chi's, ServeMux's and find-my-way's routers, on Linux in containers, and prints the nanoseconds of
  one match and, where callgrind counts it, its instructions (the owner's ruling of 2026-10-26).
  The table is `github` by default, the GitHub API's 203 routes of go-http-routing-benchmark, or
  `stripe`, `kubernetes`, `openai`, `parse`, `gplus` or `static`, which
  `bench/router/competitors/convert_routes.py` wrote from published API descriptions, each pinned
  in its `<table>_routes.LICENSE` (design §8 step 13h). It needs Docker, and Zig 0.17 for http.zig; it is not part of `tools/ci.sh`, and its
  numbers are never published.
- Call probe: `bench/call/run_time.sh [--tree <tree>] [count]` counts the instructions of one h11
  request through `server.Engine` and `server.Router`, with no socket, under callgrind in the
  router probes' container. It prints one line for each input, `wrk`, `get` and `post`, and keeps
  each input's `callgrind.<input>.out` in its copy of `bench/call/` in the tree's `.zig-cache`
  (design §8 step 104). It needs Docker. It is not part of `tools/ci.sh`, and its numbers are
  never published (decision 32).
- chapulin: stdx pins it, and colibri reads it as `stdx.crypto` (decision 174). colibri's build
  gives stdx `.crypto = true`, and stdx asks chapulin once, for
  `TRANSPORT=nonblocking RAND=session ROLE=both TRUST=webpki` (decision 172). That one module holds
  two objects: the TCP object, `chapulin.tcp`, with `EXPORTER=on TX_RECORD=16384`, and `DNSSEC`,
  `JWS` and `SCRAM` on for a host target and off for another (decisions 142 and 162), and the QUIC
  object, `chapulin.quic`. colibri exports nothing of
  chapulin: a program that calls chapulin reads it as `stdx.crypto` from the stdx colibri pins,
  with colibri's options (decisions 162 and 174, docs/usage.md). On x86-64 and arm64 each is
  chapulin's host object, `SUITE=aesgcm` with no `AES`, `WIDEMUL` or `CHACHA` value: it holds every
  fast path beside the portable code. stdx's sessions and options wrap chapulin's, and each
  session's `init` takes the `stdx.crypto.Context` its configuration holds, which has no default:
  the program's one `CpuFeatures.detect()` and its random source (decision 175). stdx maps the
  features to chapulin's description of the CPU, and states the timing: on every x86-64 core, and
  on an arm64 thread whose PSTATE.DIT is set, where the core has FEAT_DIT. A session holds RFC
  9846 §9.1's mandatory TLS_AES_128_GCM_SHA256 only under that statement and where the features
  hold AES and the carry-less multiply, and ChaCha20 alone otherwise. On any other target chapulin builds its device
  object, `SUITE=chacha` over its software AES, because chapulin refuses AES-GCM over software AES
  (chapulin's INV-26). `TRANSPORT=tcp-nonblocking` drives the handshake from bytes the caller read, so an
  endpoint runs it inside its loop (decisions 46 and 82), and `TRUST=webpki` is the one client
  trust mode that compiles ALPN in, without which no client negotiates h2 (RFC 9113 §3.1).
  `src/testing/`'s h11 and h2 endpoints and TLS checks reach chapulin through `tls`; its QUIC
  endpoints, and `tls_keylog`'s tests, through `tls_keylog`, whose objects are built `KEYLOG=on`
  so a capture can be decrypted. Those come from a second stdx, built with `crypto_keylog`, and
  `build/modules_keylog.zig` makes the modules that read stdx again over it, since a file belongs
  to one module of a compile alone (decision 174). The package exports the module `chapulin`: chapulin's Zig API
  (its `docs/zig.md`) for each object, which carries the object, with the public headers translated
  under the object's own defines as its `c`. Because the module carries the objects, nothing else
  may add one: a second copy fails the link. chapulin's module defines `ch_assert_fail` (decision
  172). A program that links `tls` makes one `stdx.crypto.Context` at start and puts it in each
  TLS value. Each image of `src/testing/` makes its context in `src/testing/cpu.zig`, of stdx's
  `CpuFeatures.detect()`, taken once, and of `getentropy`'s bytes (`src/testing/entropy.zig`).
  Each thread that runs TLS sets PSTATE.DIT on arm64 where the core has FEAT_DIT. A virtual
  machine may hide FEAT_DIT. stdx then takes it from the MIDR of a core it lists, such as the
  Neoverse N2 of GitHub's arm64 runners (stdx's decision 40 as amended), and elsewhere the
  sessions hold ChaCha20 alone. A QUIC image defines
  `ch_keylog` too (`src/testing/quic/keylog.zig`). The tests describe the build target's features,
  `CpuFeatures.target()`, with and without the AES instructions, and run each set where the
  target has the instructions. `zig build test-tls test-tls-keylog -Dcpu=<model>` runs the `tls`
  tests on a CPU model without the AES instructions: `x86_64` on x86-64 and `generic` on Arm. `tools/ci.sh` runs it. chapulin moves with a stdx
  bump, to the chapulin commit that stdx pins.
- TLS checks: `tools/tls_handshake.sh` runs one handshake with colibri as the client against
  a Go server, and `tools/tls_accept.sh` one with colibri as the server against a Go client,
  which also moves a record each way and ends on the client's `close_notify`. Each then runs a
  handshake colibri refuses, a name the certificate does not carry and a client that offers TLS 1.2
  alone, and requires the Go peer to read colibri's alert (RFC 9846 §6.2). Both need a Go
  toolchain, and `tools/ci.sh` runs them.
  `tools/tls_openssl.sh` runs OpenSSL's s_client against `tls-accept` over TCP and against the
  UDP server over QUIC, each holding the Go tool's P-256 identity and the RSA and ML-DSA-87 ones of
  `src/testing/testdata/` (`rsa=<prefix>` and `mldsa87=<prefix>`), and reads each choice from
  `-trace`. A client
  that lists ML-KEM-1024 gets it, with a HelloRetryRequest when it sends only an X25519MLKEM768
  share; one that lists TLS_AES_256_GCM_SHA384 gets it; one that lists mldsa87 gets an ML-DSA-87
  signature; one that lists ECDSA P-256 and RSA-PSS gets ECDSA P-256; and one that lists only
  older algorithms gets them
  (https://github.com/c4milo/colibri/issues/115, design §8 step 33). It needs OpenSSL 3.5 or
  newer, named by `OPENSSL` or on the path, and a Go toolchain, and `tools/ci.sh` runs it. The push job runs on
  Ubuntu 26.04 for its OpenSSL (decision 47 as amended).
- Deadline check: `tools/deadlines.sh` runs the test-only server in h11 and h2 on its
  loop's clock and requires four peers to be cut at decision 110's default deadlines, each within
  a second after its instant: half a head and a silent peer at 10 s, a body too slow at 20 s, and
  an h2 preface alone at 10 s. It needs `python3`, and `tools/ci.sh` runs it.
  `tools/h3_deadlines.sh` runs the test-only h3 server the same way, with aioquic as the slow
  peer, from the cached virtual environment of `tools/quic_aioquic.sh` (design §8 step 20c): a
  peer that sends a PING every second and no request gets a GOAWAY and then H3_NO_ERROR at 10 s,
  half a head a 408 at 10 s, a body too slow a 408 at 20 s, and a peer that acknowledges nothing
  of a response H3_EXCESSIVE_LOAD at 20 s. It needs `python3` and a Go toolchain, and
  `tools/ci.sh` runs it.
- Large transfers: `tools/large_transfers.sh` runs the test-only server with `--pattern`, where
  byte `i` of every content is `i % 251`, over h11 and h2, in cleartext and over TLS under the
  test identity of `src/testing/testdata/` (design §8 step 81). h2load fetches a response of
  4 MiB on 16 connections, 64 times over h11 and 160 times over h2, and its content must add up
  to every byte. curl fetches it 16 times at once on 16 connections, and over h2 also as 16
  streams of one connection, and each response must be the pattern byte for byte. h2load posts
  32 MiB of the pattern 16 times at once, which the server checks byte by byte, and one post
  whose last byte is changed must end with 422. 16 curls post the 32 MiB as a form's file at
  once, to a server with `--routes forms`, and each report must hold the file's SHA-256 (design
  §8 step 82). It needs curl with HTTP/2, h2load and `python3`, and `tools/ci.sh` runs it.
- Forms: `tools/forms_interop.sh` runs the test-only server with `--routes forms`, whose routes
  read a form through `http.MultipartReader` and `http.QueryParameters.read`, and write one
  through `http.MultipartWriter` and `http.QueryParameters.write` (design §8 step 82). curl posts
  a form of two fields and a file over h11 and h2, and Go's `mime/multipart` posts one. The
  server must report each part's name, bytes and SHA-256. Go's `mime/multipart` and `net/url`
  must read the form and the pairs that the server writes. Four bodies must get 400: a quote
  written as a backslash and a quote, a cut body, a coded part, and a body that is no form.
  `POST /small` takes 1,024 bytes (decision 178): a longer form must get 413 over h11 and h2.
  `POST /fields` and `POST /fields-upload` name `.form` and report the fields the router filled
  by name (design §8 step 85). curl posts pairs and parts to the first over h11 and h2, and it
  must answer 400 to a file part and to a missing field, and 415 to a body that is no form.
  curl and Go's `mime/multipart` post a form with a file to the second, which must report the
  fields and the file's SHA-256. Over h3 the UDP server runs `h3 routes=forms`, and aioquic's client,
  `tools/quic_interop/form_upload.py`, posts the file: `/form` must report it and `/small` must
  answer 413. It needs curl with HTTP/2, `go` and `python3`, and `tools/ci.sh` runs it.
- Large uploads: `tools/large_uploads.sh [<bytes>...]` posts a file of 1 GiB and then of 5 GiB as
  a form's file, or of each size named, to `POST /form`, whose `request_body_max` is 8 GiB: with
  curl over h11 and h2, in cleartext and over TLS, and with aioquic's client over h3 (design §8
  step 82). Each MiB of the file begins with its index and ends as a delimiter begins. Each
  report must hold the file's bytes and SHA-256. It needs curl with HTTP/2, `python3` and the
  disk for the largest file, and `tools/ci.sh` runs it.
- h2 windows: `tools/h2_windows.sh` runs the test-only TLS server behind
  `tools/h2_windows/delay_relay.py`, which holds each byte for 25 ms in each direction (decision
  179 as amended, design §8 step 84). curl posts 32 MiB as a form's file to `--routes forms`,
  whose route opens the stream's window, and the report must hold the file's SHA-256. Go's
  net/http posts 32 MiB to `--pattern`, whose stream window grows from round trips, and must get
  200. The test-only client fetches 16 responses of 1 MiB on one connection, and each CRC-32 must
  be the pattern's. Each transfer must move at least 10 MiB a second, which a window of 65,535
  bytes that never grows cannot. It needs curl with HTTP/2, `go` and `python3`, and `tools/ci.sh`
  runs it.
- WebSocket: `tools/websocket_interop.sh` runs WebSocket (RFC 6455) and permessage-deflate (RFC
  7692) against Python's websockets library, pinned and installed into a cached virtual
  environment, in cleartext and over TLS (design §8 step 127). The test-only server runs with
  `--routes websocket`, whose routes `GET /echo`, `GET /ping` and `GET /close` answer through
  `websocket.Connection`. The cases of `tools/websocket_interop/client_cases.py` must hold: each
  refused handshake, the subprotocol, each offer of permessage-deflate, messages at each length
  of a frame's header, fragmented messages, Pings, each close and the status code of each
  failure. The server's log must hold one line for each tunnel. The test-only client then runs
  with `--h11 --websocket <path>` against `tools/websocket_interop/echo_server.py`, and its
  report and the server's line must be the ones that the script names. In cleartext the server
  also sends a frame with a mask, and must read the client's Close frame with 1002. It needs
  `python3`, and `tools/ci.sh` runs it.
- QUIC check: `tools/quic_loopback.sh` runs a colibri client and a colibri server over the QUIC
  object in one process, through one handshake and one stream, and writes the secrets to
  `$SSLKEYLOGFILE` when it is set. It needs a Go toolchain, and `tools/ci.sh` runs it.
- UDP QUIC endpoint: `zig build quic-udp -- server <address> <port> <identity-prefix> <www> [once]
  [retry] [errors] [no-ecn] [no-gso] [h3] [routes=github | routes=forms] [bbr] [newreno] [careful-resume]
  [idle=<milliseconds>] [connections=<n>] [seconds=<unix-seconds>] [qlogdir=<directory>]
  [rsa=<prefix>] [mldsa87=<prefix>]`
  and `-- client <address> <port> <anchor-prefix> <hostname> <unix-seconds> <downloads> [keyupdate]
  [resumption] [h3] [pin] [chacha20] [qlogdir=<directory>] <path>...` run design §9's servers and
  clients over Rotor's UDP loop and `tls.quic`. With `pin` the client trusts the server's key, whose
  SHA-256 `<anchor-prefix>.pin` holds, and judges no chain, date or name. With `chacha20` it offers
  TLS_CHACHA20_POLY1305_SHA256 alone, as the runner's chacha20 case requires, and each client names
  the suite it ran in its report. With `qlogdir` each connection writes its qlog into the directory,
  as `<ODCID>_<vantage point>.sqlog` (decision 102). With `rsa=<prefix>` or `mldsa87=<prefix>`
  the server also presents the RSA or the ML-DSA-87 identity of `<prefix>.chain.pem` and
  `<prefix>.key.pem` (decision 147). The server serves h3 or hq-interop, whichever
  its client's ALPN asks for, and a client with `h3` fetches over h3. A server with `h3` serves h3
  alone through the `server` module's `Engine` (design §8 step 17b), holds `quic_connections_max`
  connections, and with `qlogdir` writes each one's qlog through the endpoint's log provider; `tools/h3spec.sh`, `tools/h3load.sh` and the runner's `http3` run
  it. With `routes=github` too, `server.Router` answers every request over the GitHub API's routes
  in place of the files, as `bench/run_latency.sh` runs it (design §8 step 13f). With
  `routes=forms` too, it routes the forms routes of the TCP server's `--routes forms` (design §8
  step 82). With `bbr` too,
  each connection runs BBRv3 in place of CUBIC (design §8 step 29c). With `newreno` too, each connection runs RFC 9002's NewReno (design §8 step 34).
  With `careful-resume` too, the server keeps what each connection observed of its path, and gives
  it to the next connection of that client's host (RFC 9959, design §8 step 35e). With
  `idle=<milliseconds>` too, it advertises that idle timeout in place of 30 s. On Linux the `h3`
  mode receives with UDP_GRO and sends each peer's datagrams of a turn as one send of segments
  (UDP_SEGMENT, design §8 step 13f.6), and with `no-gso` it sends each datagram in a send of its
  own (design §8 step 13i). An address is IPv4
  or IPv6; a server bound to `::` takes both on Linux. `tools/quic_udp.sh`
  runs a client against a server on 127.0.0.1 over both protocols and against the `h3` mode,
  checks each file arrives byte for byte, that a missing one is refused, that a client with
  `chacha20` runs TLS_CHACHA20_POLY1305_SHA256, and that a second connection resumes the first one's
  session. It checks that a client's second connection to a server with `careful-resume` takes
  what its first one saved. It also checks each connection's qlog files with `tools/qlog_check.py`, which requires
  each record to be a JSON text with the members its event requires. `tools/qlog_to_qvis.py
  <file.sqlog> [output]` rewrites one into the qlog 0.3 form qvis reads (decision 102 as amended).
  `tools/quic_aioquic.sh` runs the same endpoint against aioquic's, pinned and installed into a
  cached virtual environment, over both protocols in both directions, the `h3` mode serving h3. It
  checks that a handshake colibri's server refuses ends with its CONNECTION_CLOSE, and that the
  `h3` mode writes the 100 (Continue) a request expects before aioquic's client sends its content;
  it also needs `python3`. `tools/ci.sh` runs both. Each check that runs aioquic, and
  `tools/interop.sh` for the runner, first calls `tools/python_venv.sh`, which makes the
  environment again whole when its Python does not import the module the check needs.
  `tools/python_venv_check.sh` checks the helper, and `tools/ci.sh` runs it.
- Pool check: `zig build http-client -- --pool --tls <anchor-prefix> --seconds <unix-seconds>
  [--fallback-ms <milliseconds>] [--tcp-first] --get <path>...` hands the plan to one
  `client.ConnectionPool`, which opens QUIC first and TCP once QUIC fails or the fallback delay
  passes (design §8 steps 17d and 22). With `--tcp-first` the pool opens TCP first, as a pool does
  by default, and QUIC once TCP fails (design §8 step 43). `tools/pool_interop.sh` runs it against
  aioquic's h3 server, against quic-go's from the QUIC Interop Runner's image, pinned by digest,
  and against Go's h2 server over TLS, which has no UDP and which the client falls back to. It
  also runs `--tcp-first` against aioquic's server, which refuses the TCP connect, and against
  Go's. It needs `python3`, `docker` and `go`, and
  `tools/ci.sh` runs it.
- QIF tools: `zig build qif -- encode <input.qif> <output> <capacity> <blocked-streams>
  <acknowledgment>` and `-- decode <input> <output.qif> <capacity> <blocked-streams>` are design
  §9's two QPACK tools, over the "QPACK Offline Interop" format. `tools/qif_interop.sh` runs them
  against ls-qpack, through the pylsqpack of the cached aioquic environment, in both directions
  over the qifs inputs; it needs `python3`, and `tools/ci.sh` runs it.
- QUIC Interop Runner: `tools/interop.sh [peers] [tests]`, whose tests include `http3`, builds the
  `colibri-qns` image from this working tree, its fetched packages included, and runs it in the
  runner, pinned by commit, as a server and as a client against each peer. The clone carries two
  patches: `tools/quic_interop/count_handshakes.patch`, which counts the client's connection
  attempts as handshakes (decision 99), and `tools/quic_interop/rebind_challenges.patch`, which
  passes a rebinding test's new path once the client answers any PATH_CHALLENGE sent on it
  (decision 106). The image's endpoint is
  `zig build interop-endpoint`'s `quic-udp-interop`: the UDP endpoint, whose client runs with
  `pin`, because the runner's certificates fail the Web PKI profile (the owner's ruling of
  2026-09-26). The image passes the runner's `QLOGDIR` to the endpoint, and every qlog file it
  leaves must pass `tools/qlog_check.py`. It needs Docker with docker compose, `python3` and
  `tshark` from Wireshark 4.5.0 or newer. The job `tools/interop.sh (x86-64 Linux, weekly)` runs it
  against quic-go, ngtcp2, neqo and quinn on Ubuntu 26.04, which packages tshark 4.6 (decision 47
  as amended).
- Models: `zig build tla [-- <configuration>...]` model-checks the TLA+ specifications in
  `spec/tla/` with TLC, through pepegrillo's `tla` tool. `tools/tla.zig` pins TLC by release and
  SHA-256, and the jar is cached on first use; it needs Java. The first line of each configuration
  says whether TLC must find its properties holding or violated, and a file in a model's `mutants/`
  must find them violated. The job `zig build tla and tools/*_trace.sh (x86-64 Linux, nightly)`
  runs it every night and when a person starts the workflow, and `tools/ci.sh` runs it only with
  `CI_TLA=all`, which fails with no Java (decision 67 as amended on 2026-11-05).
- Traces: `tools/h3_trace.sh` writes 64 seeds of the simulator's h3 trace run as TLA+ with `zig
  build sim -- --h3-trace-write <directory>`, and TLC checks that each is a behavior of
  `spec/tla/h3_connection` (decision 87). `tools/h2_trace.sh` does the same for the h2 trace run,
  with `--h2-trace-write` and `spec/tla/h2_connection` (decision 104), `tools/client_trace.sh`
  for the client trace run, with `--client-trace-write` and `spec/tla/client_exchanges` (decision
  105), `tools/pool_trace.sh` for the pool trace run, with `--pool-trace-write` and the same
  model, through a `client.ConnectionPool` of two or three h11 connections (decision 125),
  `tools/deadline_trace.sh` for the deadline trace run, with `--deadline-trace-write` and
  `spec/tla/server_deadlines`, whose logs also say when three of colibri's clocks run
  (https://github.com/c4milo/colibri/issues/86), and `tools/tcp_trace.sh` for the TCP trace run,
  with `--tcp-trace-write` and `spec/tla/h2_connection`, through `server.Engine` and
  `client.ConnectionPool` in cleartext and over TLS (https://github.com/c4milo/colibri/issues/79),
  and `tools/h3_deadline_trace.sh` for the h3 deadline trace run, with
  `--h3-deadline-trace-write` and `spec/tla/h3_deadlines`, whose logs hold only the variables
  that map one to one onto colibri (design §8 step 20d). Each needs Java. The job `zig build tla
  and tools/*_trace.sh (x86-64 Linux, nightly)` runs all seven every night and when a person
  starts the workflow, and `tools/ci.sh` runs them only with `CI_TLA=all`.
- Call walks: `spec/tla/h11_server_calls` models one h11 server connection as its program and
  its peer see it: each public call in each state, with the result class it returns (design §8
  step 112). `zig build tla -- walks <seed> <walks> <depth>` writes random walks of the model
  with TLC's simulation mode (`tools/tla_walks.zig`), each step with its event, its result and
  the model's state. `zig build sim -- --h11-calls-replay <file>` makes each walk's calls on a
  real `h11.Connection` and compares each result and each state
  (`src/sim/h11_calls_replay.zig`). A step that differs or halts prints its walk.
  `tools/h11_calls_replay.sh [seed [walks [depth]]]` runs both, and needs Java. With `--write`
  it writes the 64 walks of `src/sim/h11_calls_walks.txt` again, which a unit test of
  `zig build test-sim-run` replays with no Java, beside the one walk of
  `src/sim/h11_calls_walks_pinned.txt`. With `--nightly` it replays 26,000 walks of a seed from
  the clock: the nightly job runs that, and `tools/ci.sh` runs it only with `CI_TLA=all`.
- Proofs: `zig build lean` builds the Lean proofs in `spec/lean/` with lake, through pepegrillo's
  `lean` tool, and checks that the vector files the Zig tests read (such as
  `src/qpack/insert_count_vectors.txt` and the files beside `src/wire/varint.zig`) are what the
  proved definitions give; `zig build lean -- write` rewrites them. `spec/lean/lean-toolchain` pins the Lean release, which elan installs.
  `tools/ci.sh` runs it where lake is installed (decision 77), and the workflow installs that
  release for it (decision 47 as amended).
- Model checks: `zig build verify` proves each proof of `spec/sapo/` with sapo under CBMC
  (`build/verify.zig`, decision 197). Each proof file imports the library modules that it proves,
  and CBMC checks each proof for every value of its inputs, up to the bounds of its loops. `zig
  build verify -- <part>` proves only the proofs whose names hold the part. sapo's build takes
  `cbmc` from the path, or fetches the bundle of CBMC and Kissat for an x86-64 or arm64 Linux host
  or an arm64 macOS host. It is not part of `zig build test`, and `tools/ci.sh` runs it.
- Format: `zig build fmt` checks `build.zig`, `bench`, `build`, `examples`, `spec/sapo`, `src`
  and `tools`, and leaves out each example's `zig-pkg/`. `zig build fmt-exclude-check`, which
  `zig build test`
  runs, runs the same command over a tree whose example holds a `zig-pkg/` (decision 181).
- Examples: `zig build examples` runs `zig build test` in each project of `examples/`, and `zig
  build example-<name>` runs one project's `run` (decisions 96 and 181). Each runs with `--fork`
  naming this tree, so it builds this tree's colibri in place of the commit it pins, and with
  `--system` naming this tree's `zig-pkg` and with this tree's caches. Each checks what arrived
  byte for byte. In a project's folder, a plain `zig build run` fetches colibri at its pin, as a
  user's project does, into the folder's `zig-pkg/`. `tools/examples_fetch_check.sh [project...]`
  builds each project that way, in a scratch copy; it needs the network, and `tools/ci.sh` runs it.
  An example that needs a call newer than its pin moves the pin of every project to a commit on
  GitHub that holds the call.
  `tools/doc_snippets.sh` requires every Zig block in README.md, docs/usage.md and
  examples/README.md to be a verbatim excerpt of an example, of `tools/consumer/` or of
  `tools/consumer_hosted/`. `tools/consumer_check.sh` builds and runs `tools/consumer/` as a
  project that depends on colibri as a package and passes `.rotor = true`. It requires a build
  that asks the package for `h2` or for `gzip` to stop, since the package exports `colibri` alone
  (decision 170). It then builds and runs `tools/consumer_hosted/`, a project of `colibri.h11`
  and the `.hosted` kind alone, with a global cache that starts empty. That build must fetch no Rotor and no other lazy
  package, and its program that names `.private` must fail to compile with colibri's message
  (decision 159, design §8 step 44j). `tools/ci.sh` runs all three.
- Commit messages: `zig build hooks` once after cloning points `core.hooksPath` at `.githooks`;
  `zig build lint-commits` checks `origin/main..HEAD`; `zig build install-commit-lint` installs the
  linter the hook runs. When the messages pass, the hook runs `zig build pre-push`: the format check
  and the lint. `.githooks/pre-push` is a copy of pepegrillo's `hooks/pre-push`, and
  `zig build test` fails when the two differ.
- Tooling: the first build on a machine fetches pepegrillo (decision 36), Rotor (decision 58), the
  `qifs` vectors (decision 75), chapulin (decision 94), stdx (decision 90) and sapo (decision
  197). stdx is not lazy,
  because the library imports it; a bump is `zig fetch --save=stdx
  git+https://github.com/c4milo/stdx#<commit>`, to a commit whose CI passed.
  Rotor is lazy (decision 159). The build option `rotor` gives the `colibri` module its import of
  Rotor. Its default is true in colibri's own build and false for a dependent, which passes
  `.rotor = true` to use `.private` or `.attached`. colibri's own build always fetches Rotor, for `src/testing/`
  and `examples/`.
  A Rotor bump is `zig fetch --save=rotor git+https://github.com/c4milo/rotor#<commit>`, and
  `.lazy = true` must survive it too (decision 159). After a pepegrillo bump with `zig
  fetch --save=pepegrillo git+https://github.com/c4milo/pepegrillo#<commit>`, confirm `.lazy = true`
  is still set in `build.zig.zon` and copy the new hook. `zig build --fork=<pepegrillo checkout>`
  builds against a local pepegrillo instead of the pinned commit. sapo is lazy too, and colibri's
  own build alone requests it (decision 197). A sapo bump is `zig fetch --save=sapo
  git+https://github.com/c4milo/sapo#<commit>`, and `.lazy = true` must survive it.

CI runs `tools/ci.sh` on each push to main and on each pull request to main (decision 47 as amended
on 2026-11-22). A check CI cannot run — one that needs a machine a hosted runner is not — is run by
a person before a step is called done. Either way the step's entry in design §8 records what was
run, on what, and what it printed.

## Where the work stands

Progress is not tracked here. Open work, what comes next, and what each person must do are GitHub
issues at `https://github.com/c4milo/colibri/issues`. A check met is recorded once, in its step's
entry in design §8, with what was run, on what, and what it printed. Rulings are numbered in
docs/decisions.md. This file holds rules only.
