# Decision 215: a request to S3 names the account that must own the bucket

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner approved the field and the new limit on 2027-01-01. Design §8 step 179 adopted them. This extends
[decision 201](0201-colibri-signs-s3-requests.md).

The name of a bucket belongs to nobody after someone deletes the bucket. Another account can then take the
name. A program that still has the old name sends its objects to a stranger, or reads what the stranger wrote.
S3 can check the owner itself. It answers 403 when the request names an account that does not own the bucket.

## The choices

1. **`s3.Endpoint` has a field `expected_bucket_owner`,** which is null by default. The endpoint names the bucket, so
   a program sets the owner once and each request then has it. Only a program that
   switches on each error of `s3.Request` changes.
2. **The value is the 12 digits of an AWS account.** Each call gives `error.InvalidBucketOwner` for another text.
3. **The request signs the field,** as it signs each field.
4. **`signed_fields_max` is 8,** and was 7. It is a named limit, and the owner approved the change on 2027-01-01.

## The source

S3 User Guide, "Verifying bucket ownership with bucket owner condition", gives the field and the answer. AWS
Account Management Reference Guide, "View AWS account identifiers", gives the form of the value. botocore
computed the signatures of the tests.

## What it beat

- **A parameter of each call.** A program could forget it in one of them.
- **A field that the program adds itself.** S3 refuses a request with an `x-amz-` field that is not signed.

## What stays unbuilt

`x-amz-source-expected-bucket-owner`, because `s3` copies no object.
