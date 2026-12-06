# Decision 181: each example is a Zig project that fetches colibri

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-30 (design §8 step 86). The owner asked why every example sat in one
folder, and asked for each to be a Zig project of its own. It amends decision 96, whose programs
colibri's own build compiled from one folder, with modules it handed them. The owner ruled three
points:

1. **A project for each example.** `examples/<name>/` holds the example's `build.zig`,
   `build.zig.zon`, its `README.md` and its sources, beside the `build.zig`. A project with two
   programs that share a client holds both. The sources sit at the folder's root because the lint
   reads a folder named `src` as the library's, at any depth. `examples/harness/` is a package, not an example: it holds the
   in-memory links the examples run over, and each example depends on it by path.
2. **Each example fetches colibri, as a user's project does.** Its `build.zig.zon` names colibri
   by URL and hash, at a commit of colibri on GitHub, as `zig fetch --save` writes it. A person
   who copies the folder builds it with no other change. The owner first chose a path dependency,
   and then ruled for the fetch: "every example should fetch colibri, just as users would".
3. **Each example over TLS has an identity of its own.** `tools/h2_interop/tls_identity.go` mints
   it, and it sits in the example's `tls/` folder. No example reads the identity of
   `src/testing/testdata/`, which the tests alone read.

## How the checks run

- `zig build examples` runs `zig build test` in each project, and `zig build example-<name>` runs
  one project's `run`. Each runs with `--fork` naming this tree, so the example builds this tree's
  colibri in place of the pinned one, and a change that breaks an example fails its own commit.
  Each also runs with `--system` naming this tree's `zig-pkg`, and with this tree's cache, so no
  package is fetched twice and each module is compiled once.
- `tools/examples_fetch_check.sh` builds each project as a user does, with no `--fork`, in a
  scratch copy. It fetches colibri at each pinned commit, which proves that the URL and the hash
  hold and that the example builds against that commit. `tools/ci.sh` runs it.
- An example that needs a call newer than its pin moves its pin to a commit that holds the call,
  once that commit is on GitHub.
- Each project asks for Rotor with `.target` and `.release`, and for stdx with `.target`,
  `.release` and `.crypto = true`, as colibri does. Zig then gives each request one package, and a
  program links one Rotor and one chapulin.
- A person who builds a project in its folder, as a user does, gets its packages in the folder's
  `zig-pkg/`, which git ignores. The owner ruled that the lint's configuration can leave that
  folder out. pepegrillo's lint and complexity score take `--skip-directory NAME`, and colibri's
  build passes `zig-pkg` to both. `zig build fmt` passes `zig fmt` an `--exclude` for each
  project's `zig-pkg/`.
- rotor-import reads colibri's build alone. An example's build is its own project's, which asks
  for Rotor with `dependency`, as a user's project does.

## One push for a bump

Amended by the owner on 2026-12-06, as "One push, two commits". CI on `582466ab` failed "Examples
as a user fetches them". That commit took stdx 0.6.1, and five examples pinned stdx 0.6.1 too.
They still fetched colibri at `1a64cd38`, which pins stdx 0.6.0, so `colibri_server` held two
stdx packages. `b5811831` moved each example's colibri pin to `582466ab`, but in a later push.
The owner ruled:

- A commit that moves a dependency of the root, or of an example, goes in one push with the
  commit that moves each example's colibri pin to it. CI checks the newest commit of a push, so
  it checks the examples at their new pins.
- The second commit takes the hash of the first before that commit is on GitHub. Run
  `git archive <commit> | tar -x -C <dir>`, then `zig fetch <dir>` inside a Zig project. On
  2026-12-06 this gave the hash that `zig fetch` gave from GitHub for `38871322`.

## Alternatives that lost

- One folder, as decision 96 kept it. A reader never saw the `build.zig` and the `build.zig.zon`
  of a program that depends on colibri, and the peers of every example sat side by side.
- A path dependency on this tree, as connect-zig's examples have. No user writes one, and a
  copied folder does not build.
- A pinned commit that the checks build alone. The examples would then check an older colibri,
  and a change that breaks one would pass its own commit.
- An identity minted at each build. Each build would need Go, and a copied folder would build
  only where Go is installed.
- One identity that the examples share in the harness. The owner asked for one per example, as
  a program has its own.
- A push for each commit of a bump, as before 2026-12-06. CI then checks the commit that moves
  the root, while the examples still fetch the older colibri, and the check fails.
