# server_signup

A sign-up service on `.form`: it checks each field and answers 303, 409 or 422, and takes an avatar
in pieces in `on_file`, with 404, 413 and 415 as the request runs.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-server_signup
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
