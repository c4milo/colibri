# Design §8 step 180: a client checks the certificate of a root, 2027-01-02

[Design §8, the build plan](../../design.md#8-build-plan)

This step adopts [decision 216](../../decisions/0216-a-client-checks-the-certificate-of-a-root.md).

## The change

`tls.Anchor` has the field `certificate`, which `tls.pem.anchors` fills. No type and no call is new. A program that reads
its roots with `tls.pem.anchors` gets the checks with no change. There, a private root with
no keyUsage no longer works (decision 216, item 2).

## Tests

`src/tls/pem_test.zig` completes a handshake with a chain to a valid root, and with a file that holds an expired root
before its renewed copy. It requires `certificate_expired` for the expired root alone, and `unsupported_certificate` for a
root that is not a CA, or that has no keyUsage. `src/tls/record/record_ticket_test.zig` offers a ticket under other
certificates. The five `anchor.*` files of `src/testing/testdata/` are new.

## Mutations

2 mutations, against `zig build test-tls`, both CAUGHT: `tls.pem.anchors` leaves the certificate out, and the
configuration does not give it to chapulin.

## Checks met

On 2027-01-02, on x86-64 Linux in a container, `zig build test`, `zig build examples`, `zig build fmt` and
`tools/doc_snippets.sh` all passed. No check ran on a Mac.
