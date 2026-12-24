# Design §8 step 146: the signed requests of S3, and an https origin, 2026-12-23

[Design §8, the build plan](../../design.md#8-build-plan)

A program that keeps objects in a store that speaks S3 had to build and sign each request itself. A
program that takes the address of a server from its configuration had to split it. The owner ruled on
2026-12-23 that both belong in colibri. This step adopts
[decision 201](../../decisions/0201-colibri-signs-s3-requests.md), whose choices the owner has not
ruled.

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| `s3.Endpoint` | names a bucket, its region, the access key and the crypto context |
| `s3.Request` | holds one signed request: `put`, `get`, `delete`, `list`, `target`, `fields` and `client_headers` |
| `s3.Condition` | asks that no object is at the key, or that the object has a tag |
| `s3.Listing` | names the keys of a page |
| `s3.ObjectRange` | names a range, and checks the Content-Range of its 206 |
| `s3.ListedKeys` | reads the keys of a page |
| `s3.response` | reads an entity tag, whether a whole page has more keys after it, and an error's code |
| `http.uri.https_origin`, `HttpsOrigin` | gives the authority, the host and the port of an https origin |
| `http.uri.write_encoded`, `Kept` | percent-encodes the bytes of a path or a query |

- `build/modules_over_http.zig` adds the modules `websocket` and `s3`, because `build/modules.zig` has
  500 lines.
- The `rfc-citation` lint rule takes `S3 API Reference, "<page>"` beside an RFC and its section.

No limit that exists changes. The graph gets the module `s3` and its three edges, and `colibri` names
it.

## Tests

- `signature_test.zig` compares with three signatures that AWS publishes: two of the S3 API Reference,
  and `get-vanilla` of the Signature Version 4 test suite.
- `request_test.zig` compares each kind of request with a signature that a second implementation in
  Python computed. That implementation gives AWS's three signatures too.
- `examples/s3_object` runs a write, a refused write, a read of a range, a listing and a delete over
  h11, against a stand-in for a store. The stand-in checks no signature.

- `src/colibri/s3_client_test.zig` sends each kind of request through a `client.ConnectionPool` over h11.
  Each signed field must go out once, with the value that was signed.

No request went to a real store.

## Mutations

47 mutations, against `zig build test-s3` or `zig build test-http`. 45 were CAUGHT. Two were NOT CAUGHT:

- `find_element` gives the start of the text as its end. The next search then reads the text again and
  finds the same key, so no result changes.
- `port_of` did not check its digits. `absolute_uri` checks them first, so an assertion replaced the
  check.

## The review of 2026-12-23

The owner asked for a code review and a security review of the change. The security review found nothing
that a person could exploit. The code review found four defects, and each one is corrected:

- docs/usage.md told a program to give `fields()` to a `client.ConnectionPool`, which refuses `host` and
  `content-length` with `error.FieldReserved`. `Request.client_headers` gives the other fields.
- `ListedKeys.next` refused each key with an XML reference. A page that ended with one gave no key to
  start the next page after. `next` now decodes the references (`xml_text.zig`).
- `is_truncated` gave false for a body that was cut, so a program could take it for the last page. It
  gives null now.
- `signing_key` and `hmac` returned the signing key by value and left copies of it on the stack, against
  decision 201's choice 3. They write it into the caller's buffer now, and the caller wipes that.

20 mutations of these corrections, against `zig build test-s3`, and one against `zig build
test-colibri`: all CAUGHT, after a test for one that was NOT CAUGHT at first. No test can see a wipe, so
none covers the last correction.

## Checks met

Run in an x86-64 Linux container, on main's cc5c16fe with the change:

- `zig build test --summary all`: 4,957 of 4,960 tests passed, 2 skipped, and one failed: the list of
  the names of `colibri` had `s3` in the wrong place. After the correction, which changes that list
  alone, `zig build test-colibri` passes.
- `zig build lint` and `zig build fmt`: both pass.
- `bash tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.
- `zig build example-s3_object`: passes.
- A last commit moves each example's pin to bedb228a, which holds `s3` as the review left it (decision 181).

After the corrections of the review:

- `zig build test --summary all`: 4,964 of 4,966 tests passed and 2 skipped. The lint then named two
  literals and a variable of the tests. After the correction, `zig build lint`, `test-s3` and
  `test-colibri` pass.
- `bash tools/doc_snippets.sh` and `zig build example-s3_object`: both pass.

The tests did not run on macOS there, and `zig build verify` and the benchmarks did not run.
