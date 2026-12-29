# Design §8 step 169: signed fields fit `never_indexed` alone, 2026-12-29

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 211](../../decisions/0211-signed-fields-fit-never-indexed-alone.md).

## The change

| Name | What changes |
| --- | --- |
| `http.NeverIndexed` | is a new public name, for the type of `client.Request.never_indexed` |
| `s3.Request.client_headers` | gives an `http.NeverIndexed` in place of a slice of fields |
| `sigv4.Request.client_headers` | gives an `http.NeverIndexed` in place of a slice of fields |

A program that signs requests with `s3` or `sigv4` and sends them with `client` needs `http.NeverIndexed`.

## Tests

- `src/s3/request_test.zig` and `src/sigv4/request_test.zig` check which fields `client_headers` gives.
- `src/colibri/signed_request_client_test.zig` gives the value to `never_indexed` and sends the request
  over h11. It does not compile when `client_headers` gives a slice.

## Mutations

- `client_headers` gives `host` too, in `s3` and in `sigv4`: both CAUGHT.
- `client_headers` gives a slice again, in `s3`: `zig build test-colibri` does not compile.

## Checks met

Run in an x86-64 Linux container: `zig build test`, `zig build examples` and `bash tools/doc_snippets.sh`
pass. No Mac ran the tests.
