# server_form

Two programs that read the same two forms from one client. `server_form.zig` reads a body of
`name=value` pairs and an upload by hand, with `http.MultipartReader` and `keep`.
`server_form_fields.zig` reads them by field name with a route's `.form`, and its stream route's
`on_file` gets the file as it arrives (decision 180). `zig build run` runs both.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-server_form
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
