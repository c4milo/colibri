# Decision 201: colibri builds and signs the requests of S3, and reads an https origin

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled on 2026-12-23 that a client of S3 belongs in colibri, and that colibri should split
the address of an https server. **The owner has not ruled the choices below.** Design §8 step 146
adopted them, and the owner may change or refuse each one.

S3 is the object storage protocol of Amazon Web Services, which other stores speak too. A program that
keeps objects needs HTTP requests with a signature. The bytes that it signs must be the bytes that it
sends, so the signature belongs beside the HTTP library that writes them.

## The choices

1. **A module `s3`.** It imports `core`, `http` and stdx, and no protocol module. It builds one request
   whole in storage that the caller places: a method, a target and fields. The caller sends them with
   h11, h2, h3 or `client`.
2. **Four requests:** `put` with a condition, `get` with a range, `delete`, and `list`
   (ListObjectsV2).
3. **The caller lends its key.** `Endpoint` holds slices of the access key. A call reads the secret,
   signs, and wipes each value that it computed from it. So non-negotiable 2 holds: colibri keeps no
   key. chapulin computes each hash and HMAC, through the `stdx.crypto.Context` of the endpoint.
4. **A write signs no hash of its content** (`UNSIGNED-PAYLOAD`). A hash needs a pass over the content
   before the head goes out. TLS protects the content on its way, so a program must use TLS.
5. **The bucket is in the host.** The path is then the key alone.
6. **A wrong value gives an error and never a halt** (decision 187), and the request then has no field.
7. **A listing's key is decoded, and nothing else of the XML is read.** `ListedKeys.next` decodes XML's
   references, such as `&amp;`, into a buffer of the caller. colibri has no XML parser: it looks for an
   element by its name. `is_truncated` gives null for a body that is no whole listing.
8. **`http.uri.https_origin` reads `https://<name>[:<port>]`,** with or without one "/" after it. It
   gives null for a path, for user information and for an IP address. `Trust.web_pki` compares a
   certificate with a name alone.
9. **`http.uri.write_encoded` percent-encodes a path or a query** (RFC 3986 §2.1). The writer of a form
   encodes a space as "+", which a path does not allow.

10. **`Request.client_headers` gives the fields for `client`,** without `host` and `content-length`. The
    client writes both, and refuses a program's.

Choice 7 refused a key with a reference at first, and choice 10 was missing. The owner asked for a review
on 2026-12-23, which found both: a program could not list the keys after a page that ends with such a key,
and no signed request went through a `client.ConnectionPool`.

## The source

S3 has no RFC. The source is the
[Amazon S3 API Reference](https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-authenticating-requests.html).
Non-negotiable 10 lists the sources that are no RFC, and this one would be the sixth. The owner's ruling
decides whether the list gets it. The reference is a web page with no version, so `docs/rfcs/` holds no
copy.

A check that the reference demands names its page, as `S3 API Reference, "ListObjectsV2"`. The
`rfc-citation` lint rule takes that form beside an RFC and its section.

## The limits

`src/s3/constants_limits.zig` holds them:

| Limit | Value | Why |
| --- | --- | --- |
| `host_len_max` | 259 | a name of 253 bytes, ":" and five digits |
| `region_len_max` | 64 | the regions of AWS have fewer than 20 |
| `access_key_id_len_max` | 128 | AWS gives 20 |
| `secret_access_key_len_max` | 256 | AWS gives 40 |
| `entity_tag_len_max` | 128 | an MD5 in hex with a count of parts has 40 |
| `query_len_max` | 4,096 | a prefix and a key of 1,024 bytes with no encoded byte fit |
| `reference_len_max` | 10 | the number of the last character has 9 bytes after its "&" |

The key's 1,024 bytes and the page's 1,000 keys are S3's own.

## What it beat

- **A package of its own over colibri.** Each program would pin one more dependency, whose colibri must
  be the program's colibri. The module is small.
- **A client that sends the requests too.** `client.ConnectionPool` and `colibri.Client` send requests.
  A second client would repeat their timeouts and their pool.
- **Zig's own SHA-256 and HMAC.** The secret key would pass through code that is not chapulin's.
- **A signing key that a program keeps for a day.** It saves four HMACs for each request, and it is a
  secret that colibri would hold.

## What stays unbuilt

[Decision 210](0210-colibri-signs-requests-to-aws-services.md) adds the session token
(`x-amz-security-token`), and moves the signature to the module `sigv4`. [Decision 213](0213-a-write-to-s3-names-its-checksum.md) adds
a checksum that the store checks a write against.

Each of these waits for a program that needs it: an upload in parts, a presigned URL, a bucket in the path, and `HeadObject`.
