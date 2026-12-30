# Decision 213: a write to S3 names the checksum of its content

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled on 2026-12-30 that a program can let S3 check an upload by a checksum. **The owner has not
ruled the choices below.** Design §8 step 172 adopted them. This extends
[decision 201](0201-colibri-signs-s3-requests.md).

A write signs no hash of its content. Until now, a program had to read the object back to know that the
store has the right bytes. That costs a download for each upload. S3 can check the bytes itself: it computes the checksum of what
it receives, and stores no object when the checksum differs from the one that the request names.

## The choices

1. **A second call, `s3.Request.put_with_crc32c`.** `put` stays as it is, so no program changes.
2. **The checksum is CRC-32C, and the program computes it,** for example with `stdx.hash.crc32c`. colibri does not
   see the content.
3. **The request signs the checksum's field,** as it signs each field.
4. **`s3.response.has_crc32c` compares the answer with the checksum.** A store that does not know the field
   can ignore it, and then its answer names no checksum. The program reads such an object back.
5. **`signed_fields_max` is 7,** and was 6. It is a named limit, so the owner approves it.

## The source

S3 API Reference, "PutObject", gives the field and its form: the four bytes of the checksum in base 64. S3
User Guide, "Checking object integrity for data uploads", says that S3 rejects the request when the
checksums differ. It gives the order of the bytes for a checksum in a trailer, the most significant
byte first, and gives none for the field. MinIO takes the same order in the field. botocore computed the
signatures of the tests.

## What it beat

- **A parameter of `put`.** Each program that calls `put` would change.
- **A checksum after the content, in a trailer.** The program would need no pass over the content before the
  head goes out. But the content then goes in chunks, in a coding of S3's own.
- **SHA-256.** It also protects against a person who changes the bytes, but TLS does that already, and it
  costs far more time for each byte.
- **CRC-64/NVME,** which S3 computes for an object with no other checksum. stdx has no code for it.

## What stays unbuilt

The other checksums of S3, and a checksum in the answer to a read (`x-amz-checksum-mode`).
