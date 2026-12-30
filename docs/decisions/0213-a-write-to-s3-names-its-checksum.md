# Decision 213: a write to S3 names the checksum of its content

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner ruled on 2026-12-30 that a program can let S3 check an upload by a checksum, and that one call must
take other kinds of checksum later. **The owner has not ruled the other choices below.** Design §8 step 172
adopted them. This extends [decision 201](0201-colibri-signs-s3-requests.md).

A write signs no hash of its content. Until now, a program had to read the object back to know that the
store has the right bytes. That costs a download for each upload. S3 can check the bytes
itself. It computes the checksum of what it receives. When that differs from the checksum in the request, S3
stores no object.

## The choices

1. **`put` takes one `s3.Write`:** the key, the length of the content, and, when the program gives them, a condition
   and a checksum. `list` takes an `s3.Listing` the same way. Each program that calls `put` changes.
2. **`s3.Checksum` is a union with one member, `crc32c`.** Another kind of checksum is one more member, and no new
   call. The program computes the checksum, for example with `stdx.hash.crc32c`, because colibri does not see the
   content.
3. **The request signs the checksum's field,** as it signs each field.
4. **`s3.response.has_checksum` compares the answer with the checksum.** A store that does not know the field
   can ignore it, and then its answer names no checksum. The program reads such an object back.
5. **`signed_fields_max` is 7,** and was 6. It is a named limit, so the change needs the owner's word.

## The source

S3 API Reference, "PutObject", gives the field and its form: the four bytes of the checksum in base 64. S3
User Guide, "Checking object integrity for data uploads", says that S3 rejects the request when the
checksums differ. It gives the order of the bytes for a checksum in a trailer, the most significant
byte first, and gives none for the field. MinIO takes the same order in the field. botocore computed the
signatures of the tests.

## What it beat

- **A second call, `put_with_crc32c`.** No program would change, but each kind of checksum would need a call of
  its own.
- **A checksum after the content, in a trailer.** The program would need no pass over the content before the
  head goes out. But the content then goes in chunks, in a coding of S3's own.
- **SHA-256.** It also protects against a person who changes the bytes, but TLS does that already, and it
  costs far more time for each byte.
- **CRC-64/NVME,** which S3 computes for an object with no other checksum. stdx has no code for it.

## What stays unbuilt

The other checksums of S3, because no program needs one yet. XXH3 and MD5 are among them, each in a field of the
same form, `x-amz-checksum-xxhash3` and `x-amz-checksum-md5`. Also unbuilt is a checksum in the answer
to a read (`x-amz-checksum-mode`).
