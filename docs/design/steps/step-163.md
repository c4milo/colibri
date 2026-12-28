# Design §8 step 163: signed requests to the services of AWS, 2026-12-28

[Design §8, the build plan](../../design.md#8-build-plan)

A program that manages resources of Amazon Web Services (AWS) calls services such as the Cloud Control
API. Each request needs AWS Signature Version 4, which `s3` computed for S3 alone. A program with
short-lived credentials could not use `s3` either, because each request must carry their session token.
This step adopts [decision 209](../../decisions/0209-colibri-signs-requests-to-aws-services.md), whose
choices the owner has not ruled.

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| `sigv4.Endpoint` | names a service, its region, the credentials and the crypto context |
| `sigv4.Message` | holds the request that a program wants to sign |
| `sigv4.Request` | holds one signed request: `sign`, `target`, `fields` and `client_headers` |
| `sigv4.signature` | signs the requests of `s3`, which calls `sign` and names `Error` |
| `s3.Endpoint.session_token` | holds the session token, null by default |

- The signature, its time and their constants move from `s3` to `sigv4`. `s3.constants` loses
  `calendar` and the constants of the signature. `s3.constants.limits` keeps the limits of the host, the
  region and the key, with the same values.
- `s3.constants.limits.signed_fields_max` goes from 5 to 6, for the token.
- The graph gets the module `sigv4`, with edges to `core`, `http` and stdx, and the edge from `s3` to
  `sigv4`.
- The `rfc-citation` lint rule takes `AWS IAM User Guide, "<page>"`.
- `build/modules_over_http.zig` adds `h11` too, because `build/modules.zig` had 500 lines.

## Tests

- `src/sigv4/signature_test.zig` keeps the three signatures that AWS publishes.
- `src/sigv4/request_test.zig` compares requests with the signatures that botocore 1.45.8 computed for
  them: with a session token and without one, with a body, with an encoded path and with a query. Two of
  them are `get-vanilla` and `post-sts-header-before` of AWS's test suite.
- `src/s3/request_test.zig` compares a write and a read with a session token the same way.
- `src/colibri/signed_request_client_test.zig` sends the requests of both modules through a
  `client.ConnectionPool` over h11. Each signed field must go out once, with the value that was signed.
- `examples/sigv4_request` signs a request of the Cloud Control API and sends it over h11 to a stand-in,
  which checks no signature.

No request went to AWS.

## Mutations

61 mutations, against `zig build test-sigv4` or `zig build test-s3`: all CAUGHT. No test can see that a
call wipes the signing key, so no mutation covers it.

## The reviews

- The code review found that docs/usage.md did not tell a program to keep the session token out of the
  compression tables of h2 and h3. It names `never_indexed.headers` now.
- The review of the design found that `s3` called three functions of `sigv4` in an order that it had to
  know, and that two of them halted on a wrong value. One function, `sign`, replaces them, and it returns
  an error.
- The security review found nothing that a person could exploit.

## Checks met

Run in an x86-64 Linux container, on main's 4a9a19f with the change:

- `zig build test`: passes, with the lint and the magic numbers.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build example-sigv4_request` and `zig build example-s3_object`: both pass.
- A last commit moves each example's pin to the commit that holds `sigv4` (decision 181).

The tests did not run on macOS there, and `zig build verify` and the benchmarks did not run.
