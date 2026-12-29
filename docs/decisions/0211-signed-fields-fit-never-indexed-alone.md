# Decision 211: signed fields fit `never_indexed` alone

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled on 2026-12-29 that `client_headers` of `s3.Request` and of `sigv4.Request` gives a value
that `client.Request.headers` does not take. This extends decisions
[201](0201-colibri-signs-s3-requests.md) and [210](0210-colibri-signs-requests-to-aws-services.md).

The signed fields can hold a session token, which is a secret. Over h2 or h3, an intermediary may keep a
field in its compression table, unless the field is a never-indexed literal (RFC 7541 §7.1.3, RFC 9204
§7.1.3). `client_headers` gave a slice of fields, which also fits `headers`. docs/usage.md named the right
place, but a program with the wrong one compiled, and its requests worked.

## The choices

1. **`client_headers` gives an `http.NeverIndexed`.** A program writes
   `.never_indexed = request.client_headers()`.
2. **The type moves from `client` to `http`,** because `s3` and `sigv4` import `http` and not `client`. It
   had no public name before.

Each program that calls `client_headers` changes one line. The bytes of its requests stay the same if it
already gave the fields as never-indexed.

`fields()` still gives a slice. A program with `h2` or `h3` by itself marks each secret field itself.

## What it beat

- **The sentence in docs/usage.md alone.** A program that missed it got no error.
- **A client that marks `authorization` and `x-amz-security-token` by their names.** It changes the bytes that
  each program sends, and it misses a secret with another name.
- **A function that builds the whole `client.Request`.** `s3` and `sigv4` would import `client`, and with
  it each protocol.
