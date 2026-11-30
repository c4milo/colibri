# colibri_server

`colibri.Server` and `colibri.Client` on colibri's own Rotor loop (`.private`): a route table on
127.0.0.1, GETs over h11, h2 and h3, `fetch`, `cancel`, `shutdown` and `deinit`.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-colibri_server
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
