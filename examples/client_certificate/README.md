# client_certificate

Mutual TLS with `tls.record` by itself: a client that presents a certificate, a server that asks for
one and names its client by the pin of the client's key, and a client that the server refuses.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-client_certificate
```

The example checks which client the server names and what arrived, and fails with an error otherwise.
Each file's `//!` header says what it does, step by step.
