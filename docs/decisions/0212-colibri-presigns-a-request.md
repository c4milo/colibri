# Decision 212: colibri presigns a request to an AWS service

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

**The owner has not ruled this.** Design §8 step 170 adopted it. It extends
[decision 210](0210-colibri-signs-requests-to-aws-services.md), which left a presigned URL for the first
program that needs one.

A *presigned request* has its signature in the query, not in `authorization`. So one text holds the whole
request, and a program can give it to another one, which sends it. A database of Amazon RDS with IAM
authentication takes such a text as the password of a connection. A program with an IAM role then needs
no password of its own.

## The choices

1. **A function, `sigv4.presign`.** The caller gives the buffer, the endpoint, the time, the path and how
   long the request is valid.
2. **The function returns the whole URL,** as AWS's SDKs do. So the URL has the host that the signature
   holds. For the password of a database, a program leaves out "https://".
3. **The request is a GET with no body and no header of the program.** A password of RDS needs no more.
4. **The program names how long the request is valid,** from 1 second to 7 days, the bounds of AWS. There
   is no default, because the right time depends on who gets the text.
5. **`presign` refuses S3,** by its four names in a signature: `s3`, `s3express`, `s3-object-lambda` and
   `s3-outposts`. S3 encodes the path once, and signs the text `UNSIGNED-PAYLOAD` in place of the
   hash of the body, so the signature would be wrong.
6. **`presign` refuses a parameter that starts with `X-Amz-`, in any case.** Those are the signature's.
7. **The parameters go out in ascending order of name.** The signature needs this order, so `presign`
   writes the query once, and signs what it wrote.

## The source

"Create a signed AWS API request" and
["Authentication methods"](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-authentication-methods.html)
in the AWS IAM User Guide. The first page says that a request with no body has the
hash of no bytes. It also says that some services want the session token in the signature, and others
after it. `presign` puts it in the signature, as botocore does for RDS. The tests compare signatures
with the output of botocore. Nobody read the source of botocore.

## What it beat

- **A function that returns the target alone.** A program could then write another host before it, and the
  service would refuse the request.
- **A function for the password of RDS.** Other services take a presigned request too, and only the host,
  the service and the query differ.
- **A second form of `Request.sign`.** A presigned request has no field but the host, so most of `Request`
  would have no meaning for it.

## What stays unbuilt

Each one waits for a program that needs it:

- another method than GET
- a signed header beside the host
- a presigned URL of S3
- a service that wants the token outside the signature, such as AWS IoT.
