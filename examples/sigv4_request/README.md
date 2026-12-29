# sigv4_request

The `sigv4` module over the `h11` module: a request of the Cloud Control API of Amazon Web Services,
signed under short-lived credentials, against a stand-in for the service. It then writes the
password of a database of Amazon RDS, which is a presigned request.

It is a Zig project of its own ([decision 181](../../docs/decisions/0181-each-example-is-a-project-that-fetches-colibri.md)).
Its `build.zig.zon` names colibri by URL and hash, as `zig fetch --save` writes it, so a copy of
this folder builds anywhere:

```sh
zig build run
```

Inside colibri's tree, run it against the tree instead, from the root:

```sh
zig build example-sigv4_request
```

The example checks the body and the headers that arrived, but not the signature, and fails with an error
otherwise. Each file's `//!`
header says what it does, step by step.
