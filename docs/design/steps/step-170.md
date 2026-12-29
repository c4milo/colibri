# Design §8 step 170: a presigned request to an AWS service, 2026-12-29

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 212](../../decisions/0212-colibri-presigns-a-request.md).

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| `sigv4.presign` | signs a GET, and returns its URL with the signature in the query |
| `sigv4.PresignOptions` | holds the path and how long the request is valid |

- A program that connects to a database of Amazon RDS with its IAM role needs them: the presigned request
  is the password.
- `signature.sign` calls two new functions, `write_time_and_scope` and `compute`, and `presign` calls them
  too. The root exports neither.

## Tests

- `src/sigv4/presign_test.zig` compares six requests with the signatures that botocore 1.45.10 computed: with
  a session token and without one, and with parameters before and after those of the signature.
- `examples/sigv4_request` writes the password of a database.

No request went to AWS.

## Mutations

26 mutations, against `zig build test-sigv4`. One of them raised the limit of seven days, and was NOT
CAUGHT until a test named the limit's value. All are CAUGHT now.

## Checks met

Run in an x86-64 Linux container: `zig build test`, `zig build examples` and `bash tools/doc_snippets.sh` pass.

No Mac ran the tests.
