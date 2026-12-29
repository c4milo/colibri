# Decision 210: colibri signs the requests of other AWS services, and takes a session token

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked on 2026-12-28 for a program that manages resources of Amazon Web Services (AWS).
On the same day the owner approved choice 1 and the change of `s3`'s `signed_fields_max` from 5 to 6.
**The owner has not ruled the other choices.** Design §8 step 165 adopted them. This decision extends
[decision 201](0201-colibri-signs-s3-requests.md), which signs the requests of S3 alone.

AWS signs the requests of its services with one method, AWS Signature Version 4. S3 differs from the
others in two rules: its path is encoded once in the signature, and its body can go without a hash.
Short-lived credentials have a third part beside the two of a key, the *session token*. Each request
carries it in `x-amz-security-token`.

## The choices

1. **A module `sigv4`.** It imports `core`, `http` and stdx, and no protocol module. `s3` imports it,
   so one file computes each signature.
2. **`Request.sign` takes a `Message`:** a method, a path with its query, the program's headers and the
   whole body. It adds `content-length`, `host`, `x-amz-date`, `x-amz-security-token` and
   `authorization`. The caller sends the request with h11, h2, h3 or `client`.
3. **The program encodes the path and the query, and `sign` refuses a form that a service would change.**
   So `sign` changes no byte of the target. The refused forms are:
   - a dot segment, and an empty segment that is not the last one
   - a parameter with no "=", and parameters out of order
   - a byte that `http.uri.write_encoded` writes another way.
4. **`sign` signs each header of the program.** It refuses a value with a tab or two spaces in a row,
   because a service signs that value in another form.
5. **`session_token` is null by default,** in `sigv4.Endpoint` and in `s3.Endpoint`. A program that
   sets none gets the same bytes as before.
6. **An empty session token is an error.** It is a mistake in the program's configuration, and AWS would
   refuse the request.
7. **The endpoint names the service.** The name in the signature is not always in the host.

## The source

"Create a signed AWS API request" in the
[AWS IAM User Guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html).
A check that it demands cites `AWS IAM User Guide, "<page>"`, which the `rfc-citation` lint rule takes.
Non-negotiable 10 does not list this source or that of decision 201, and the owner has not ruled on it.

The page does not say that a service other than S3 encodes the path twice. The output of botocore, the
signer of AWS's SDK for Python, shows it. The tests compare signatures with that output. Nobody read the
source of botocore.

## The limits

`src/sigv4/constants_limits.zig` holds them. The limits of the host, the region and the key moved there
from `s3` with their values.

| Limit | Value | Why |
| --- | --- | --- |
| `service_len_max` | 64 | the longest names have about 30 bytes |
| `target_len_max` | 8,192 | a field value has as many at most, and h2 sends the target as one |
| `headers_max` | 8 | the Cloud Control API needs two |
| `signed_names_len_max` | 512 | eight names of 58 bytes fit beside the module's own |

`s3`'s `signed_fields_max` goes from 5 to 6, for the token.

## What it beat

- **The general signature in `s3`.** A program that calls EC2 would sign with a module named after another
  service.
- **A `sign` that sorts and encodes the query.** It needs a buffer for the target in each request. Most
  AWS APIs take a POST to "/" with no query.
- **A client that gets the credentials too.** It would do I/O and keep a secret (non-negotiables 1 and 2).

## What stays unbuilt

[Decision 212](0212-colibri-presigns-a-request.md) adds a presigned request, but not for S3.

Each of these waits for a program that needs it:

- a body in pieces
- a presigned URL of S3
- a signature for several regions (SigV4a)
- a service that wants the token outside the signature, such as AWS IoT
- S3's account-level API, which wants `x-amz-content-sha256`
