# Decision 216: a client checks the certificate of a root

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

The owner asked for this correction on 2027-01-02. It extends
[decision 141](0141-tlspem-reads-the-pem-files-an.md).

`tls.pem.anchors` reads a file of root certificates. It kept the name and the key of each root, and dropped the
certificate. So a client accepted a server's chain to a root that had expired, or to a certificate that is not a CA's.
`openssl verify` refuses both.

1. `tls.Anchor` has the field `certificate`, the root's own certificate as DER. `tls.pem.anchors` fills it, and each
   client configuration gives it to chapulin.
2. chapulin then checks the root as it checks each other issuer of the chain (its decision 263):
   - its dates
   - a critical basicConstraints that asserts CA, and the length of the path
   - a keyUsage with keyCertSign
   - serverAuth, when the root has an extendedKeyUsage
   - no nameConstraints

   The client sends `certificate_expired` for an expired root, and `unsupported_certificate` for one that is not a CA.
   **A private root with no keyUsage worked before, and a client now refuses it.** `openssl req -x509` makes such a root
   by default.
3. A file can hold an expired root and its renewed copy, with one name and one key. The client accepts the chain when
   one of them passes.
4. `certificate` is null by default. A program that fills an anchor with a name and a key alone trusts them as before.
5. A session ticket now depends on the certificates of the roots too. A start with a ticket from a configuration with
   other certificates fails: `error.Refused` from a TLS session, and `error.TlsRefused` from a pool. A TLS
   session can start again without the ticket. A pool closes that connection, so the program closes its socket and drops
   the ticket. The pool then opens another connection, or ends the request with `.refused`, and the program makes the
   request again.

chapulin read the 120 roots of Ubuntu 24.04 with its parser for a root's certificate (its decision 263). The parser
refuses two of them. chapulin cannot verify a signature under the key of either one, so no chain to them passed before.

A client that takes tickets hashes the certificates of its roots at the start of each session, besides their names and
keys. For a system's file that is about 120 KB more. `takes_tickets = false` leaves the hash out, unless the session
offers a ticket.

A ticket still resumes after its root expires, for at most the 7 days of its lifetime, because a resumed session checks no
chain.

## What it beat

- **A check in `tls.pem.anchors` when it reads the file.** colibri reads no clock, so it cannot check the dates there. One
  expired root would also refuse a whole file.
- **A certificate that each anchor must have.** It breaks each program that fills an anchor itself. Some programs
  trust a name and a key with no certificate.
- **chapulin's rules for a private CA, its flag `rfc5280`.** They accept a root with no keyUsage. They also relax
  the rules for the rest of the chain, so a program would have to ask for them.
