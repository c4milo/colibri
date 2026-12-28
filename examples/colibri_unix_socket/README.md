# colibri_unix_socket

HTTP/2 over Unix sockets. The program listens on two sockets and gives each connection that it accepts to
one `colibri.Server` with `add_connection`. A route reads which socket the connection came from. Two
`colibri.Client` values connect with `unix_path`.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-colibri_unix_socket
```

The example checks what arrived byte for byte, and fails with an error otherwise. Each file's `//!`
header says what it does, step by step.
