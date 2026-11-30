# server_exchange

One `server.Engine` over TCP and QUIC, with a `server.Router`: routes, path and query structs,
middleware, `output_stream` and `sent_stream`, deadlines, `set_timeouts`, `h3_alternative` and
`shutdown`.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-server_exchange
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
