# Design §8 step 179: the account that must own a bucket of S3, 2027-01-01

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 215](../../decisions/0215-a-request-to-s3-names-the-owner-of-the-bucket.md).

## The change

`s3.Endpoint` has the field `expected_bucket_owner`, and `s3.Request.Error` has `InvalidBucketOwner`. No type and no
call is new. A program that knows the account of its bucket sets the field, and S3 then refuses each request when
another account owns the bucket.

`signed_fields_max` of `s3` goes from 7 to 8.

## Tests

- `src/s3/request_test.zig` compares a read and a write with the signatures that botocore 1.45.8 computed. The write
  signs 8 fields, the most that a request can.
- A text that is not 12 digits gives an error, and the request then has no field.

No request went to AWS.

## Mutations

8 mutations, against `zig build test-s3`, all CAUGHT: the field not sent, its name misspelled, another account sent,
the value not checked, its length not checked, its digits not checked, a limit of 7 signed fields, and the
field left out of `signed_names_len_max`.

## Checks met

`zig build test`, `zig build examples` and `tools/doc_snippets.sh` passed on a Mac. Linux runs them in CI.
