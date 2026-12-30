# Design §8 step 172: a checksum that S3 checks a write against, 2026-12-30

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 213](../../decisions/0213-a-write-to-s3-names-its-checksum.md).

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| `s3.Request.put` | builds and signs a write, and now takes one `s3.Write` |
| `s3.Write` | the key, the length of the content, the condition and the checksum of a write |
| `s3.Checksum` | the checksum of a content, a CRC-32C |
| `s3.response.has_checksum` | tells whether the answer names that checksum |

`signed_fields_max` of `s3` goes from 6 to 7.

## Tests

- `src/s3/request_test.zig` compares two writes with the signatures that botocore 1.45.8 computed, with a session token
  and without one.
- `examples/s3_object` writes an object with its checksum, and its store names the checksum in the answer.
- A MinIO of 2025-10-15 took the field as botocore signs it. It answered 200 and named the checksum. With one
  byte of the content changed, and with the checksum's bytes in the other order, it answered 400,
  `XAmzContentChecksumMismatch`.

No request went to AWS.

## Mutations

10 mutations, against `zig build test-s3`. One left the new field out of `signed_names_len_max`, and was NOT CAUGHT
until a test compared that limit with a request. All are CAUGHT now.

## Checks met

Run in an x86-64 Linux container: `zig build test`, `zig build examples` and `tools/doc_snippets.sh` passed. The MinIO of
the section "Tests" ran in Docker beside them.

No Mac ran the tests.
