# Design §8 step 86: each example is a Zig project that fetches colibri, 2026-11-30

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 181](../../decisions/0181-each-example-is-a-project-that-fetches-colibri.md)). The
programs of `examples/` move into Zig projects of their own, which fetch colibri by URL and hash.
No public name changes: the examples are no library module.

- **The projects.** Fourteen programs become thirteen projects: `server_form` holds
  `server_form.zig` and `server_form_fields.zig`, which share a client. Each project's program is
  `main.zig`, and its client or server is `peer.zig` (`peers.zig` in `server_exchange`, which has
  two). `examples/harness/` holds `link.zig`, `link_datagram.zig` and `link_streams.zig`.
- **The pins.** Each project pins colibri at
  `a0c5f8a0907f8d47a96590c0547222fefe914a35`, main on 2026-11-30, whose package hash is
  `colibri-0.23.0-Wo-AvnszvAQexqZYnSeXy0IuoS6X9LTy7IeMV-jx6XLo`. `zig fetch` gave that hash for
  GitHub's tarball of the commit and for `git archive` of it. A project that needs stdx or Rotor
  pins the commits that colibri pins.
- **The identities.** `server_exchange`, `client_exchange`, `colibri_server` and
  `colibri_hosted` each have a `tls/` folder, which `tools/h2_interop/tls_identity.go` minted.
  `openssl x509 -inform DER` wrote each `identity.bundle.pem` from the CA's certificate. No two
  hold one key.
- **pepegrillo.** Its lint and its complexity score take `--skip-directory NAME`, at
  `31fd7d4e7fbfd944e3dbb4d55baf840227559890` on its main. colibri pins that commit. The step
  first pinned `ab379e73`, a commit of a branch, which holds the same files. Without the flag, a
  run gives the verdicts it gave before.

## The checks

On x86-64 Linux on 2026-11-30:

- `zig build test` passed 4,487 of 4,489 tests and skipped 2, in 435 steps with
  `fmt-exclude-check` among them.
- `zig build examples` passed in 14 of the 15 projects. The fifteenth, `colibri_shared_rotor`,
  binds `::`, and this container has no IPv6 (no `/proc/net/if_inet6`): `listen` returned
  `AddressFamilyUnsupported`, as it did here before the move. GitHub's runners have IPv6.
- `--fork` builds the tree: with a `@compileError` added to the tree's `build.zig`, the build of
  `h11_exchange` stopped at it. The same build with no `--fork` ran against the pinned commit.
- `tools/examples_fetch_check.sh` passed in the same 14 projects, each built as a user builds it,
  from its pins. This container's proxy resets the connections of Zig's HTTP client, so Zig took
  each package from its global cache, under the hash that the pins name. CI fetches them.
- With a `zig-pkg/` holding a file that does not parse in `examples/server_signup/`, `zig build
  lint`, `zig build fmt` and `tools/doc_snippets.sh` passed. `zig build fmt-exclude-check` and
  the allowed tree of `zig build lint` hold the same case.
- `tools/doc_snippets.sh` passed over the projects' files.
- Mutations of colibri's change, each CAUGHT: a build that skips no directory, a run of the rules
  or of the complexity score that skips none, rotor-import that reads an example's build, and the
  examples built from their pin with no `--fork`. A format check that reads each example's
  `zig-pkg/` was NOT CAUGHT, since no tree held one. `zig build fmt-exclude-check` now holds it:
  CAUGHT.
- Mutations of pepegrillo's change, 14, against its `zig build test`: each CAUGHT. The two tools'
  `main` was NOT CAUGHT at first, and `zig build skip-directory-check` now runs each tool over a
  fixture.
