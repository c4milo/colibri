# RFCs

These are the plain-text RFCs colibri is written from, copied unmodified from
`https://www.rfc-editor.org/rfc/rfcNNNN.txt` on 2026-09-16. CLAUDE.md non-negotiable 10 says to
read the RFCs themselves rather than a summary or another implementation's source; these copies
are what that sentence points at, so every reader works from the same bytes.

`SHA256SUMS` records each file's checksum. Check that nothing was edited with:

```bash
cd docs/rfcs && shasum -a 256 -c SHA256SUMS
```

RFC 7540 is deliberately absent. RFC 9113 obsoletes it, and colibri never reads or cites it.

RFC 8446 is absent for the same reason. RFC 9846, the July 2026 revision of TLS 1.3, obsoletes
it. The wire format and the version codepoint are unchanged, but the sections are renumbered and
some requirements are tightened, so a section number copied from RFC 8446 may name a different
rule or none at all.

## HTTP

| RFC | Title | What colibri uses it for |
|---|---|---|
| [9110](rfc9110.txt) | HTTP Semantics | The semantics core h2 and h3 share (decision 15) |
| [5234](rfc5234.txt) | Augmented BNF for Syntax Specifications: ABNF | The core rules RFC 9110 §2.1 includes |
| [7405](rfc7405.txt) | Case-Sensitive String Support in ABNF | The `%s` prefix RFC 9110 §2.1 and RFC 9112 §1.2 add to RFC 5234: `%s"HTTP"` matches only as written, and a quoted string with no prefix matches in any case (decision 15), copied on 2026-09-29 |
| [9111](rfc9111.txt) | HTTP Caching | Not implemented; its conformance bar is zero (decision 16) |
| [9112](rfc9112.txt) | HTTP/1.1 | `h11` (decisions 88 and 91) |
| [9931](rfc9931.txt) | Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | What h11 does with the octets that follow a CONNECT or an Upgrade request before its answer (decision 109), copied on 2026-09-29 |
| [6455](rfc6455.txt) | The WebSocket Protocol | The one upgrade h11 takes part in: the opening handshake's request and its 101, and the frames, the closing handshake and the handshake's fields of the `websocket` module (decision 191), copied on 2026-12-19 |
| [7692](rfc7692.txt) | Compression Extensions for WebSocket | `permessage-deflate` in the `websocket` module: its offer, its response and the payload of a compressed message (decision 191), copied on 2026-12-19 |
| [6585](rfc6585.txt) | Additional HTTP Status Codes | The 431 an h11 server answers a field section too large with (decision 92), copied on 2026-09-25 |
| [3986](rfc3986.txt) | Uniform Resource Identifier (URI): Generic Syntax | The grammar of Host and of the request-target that RFC 9110 §4 and RFC 9112 §3.2 cite, copied on 2026-09-25 |
| [9113](rfc9113.txt) | HTTP/2 | `h2` |
| [7541](rfc7541.txt) | HPACK: Header Compression for HTTP/2 | `hpack`, and the Huffman code and prefixed integer in `wire` (decision 11) |
| [9114](rfc9114.txt) | HTTP/3 | `h3` |
| [9204](rfc9204.txt) | QPACK: Field Compression for HTTP/3 | `qpack` |
| [7838](rfc7838.txt) | HTTP Alternative Services | The client learns h3 from a TCP response's Alt-Svc (decision 100), copied on 2026-09-28 |
| [9460](rfc9460.txt) | Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records) | The HTTPS record's `alpn` and `port`, which the client takes as values (decision 100), copied on 2026-09-28 |
| [7578](rfc7578.txt) | Returning Values from Forms: multipart/form-data | The form bodies that `http.MultipartReader` reads and `http.MultipartWriter` writes (decision 177), copied on 2026-11-29 |
| [2046](rfc2046.txt) | Multipurpose Internet Mail Extensions (MIME) Part Two: Media Types | §5.1.1, the syntax of a multipart body and of its boundary, which RFC 7578 §4.1 cites (decision 177), copied on 2026-11-29 |
| [2183](rfc2183.txt) | Communicating Presentation Information in Internet Messages: The Content-Disposition Header Field | §2, the syntax of a part's Content-Disposition, and §2.8, which says to ignore a parameter that a reader does not know. RFC 7578 §4.2 cites it (decision 177), copied on 2026-11-29 |

## QUIC

| RFC | Title | What colibri uses it for |
|---|---|---|
| [8999](rfc8999.txt) | Version-Independent Properties of QUIC | The version-independent packet reader (invariant 22) |
| [9000](rfc9000.txt) | QUIC: A UDP-Based Multiplexed and Secure Transport | `quic`, and the variable-length integer in `wire` |
| [9001](rfc9001.txt) | Using TLS to Secure QUIC | The TLS provider's QUIC mode and `crypto.Suite` (decisions 8 and 9) |
| [9002](rfc9002.txt) | QUIC Loss Detection and Congestion Control | Loss recovery, design §8 step 10 |
| [9369](rfc9369.txt) | QUIC Version 2 | Version 2 beside version 1, for [#54](https://github.com/c4milo/colibri/issues/54), copied on 2026-09-29 |
| [9368](rfc9368.txt) | Compatible Version Negotiation for QUIC | The version_information transport parameter RFC 9369 §4 requires, copied on 2026-09-29 |
| [9438](rfc9438.txt) | CUBIC for Fast and Long-Distance Networks | The congestion controller, in place of RFC 9002 §7's NewReno (decision 133), copied on 2026-10-29; it obsoletes RFC 8312, which colibri never reads |
| [9406](rfc9406.txt) | HyStart++: Modified Slow Start for TCP | CUBIC's first slow start (decision 135), copied on 2026-10-29 |
| [9959](rfc9959.txt) | Careful Resume: Convergence of Congestion Control from Retained State | A later connection that starts from an earlier one's round trip and window, which the owner asked to plan on 2026-11-04; copied on 2026-11-04 |

## TLS

| RFC | Title | What colibri uses it for |
|---|---|---|
| [9846](rfc9846.txt) | The Transport Layer Security (TLS) Protocol Version 1.3 | The semantics of the TLS provider (decision 8); obsoletes RFC 8446 |
| [7301](rfc7301.txt) | Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension | Negotiating `h2` and `h3`; the ask to chapulin (decision 10) |
| [7468](rfc7468.txt) | Textual Encodings of PKIX, PKCS, and CMS Structures | The PEM files `tls.pem` reads (decision 141), copied on 2026-10-31 |
| [5958](rfc5958.txt) | Asymmetric Key Packages | The PKCS #8 key under a PRIVATE KEY label (decision 141), copied on 2026-10-31 |
| [5915](rfc5915.txt) | Elliptic Curve Private Key Structure | The SEC 1 key under an EC PRIVATE KEY label (decision 141), copied on 2026-10-31 |
| [9881](rfc9881.txt) | Internet X.509 Public Key Infrastructure -- Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) | The ML-DSA-87 key and certificate forms, and the sizes of its keys (decision 147), copied on 2026-11-02 |

## DNSSEC

| RFC | Title | What colibri uses it for |
|---|---|---|
| [4034](rfc4034.txt) | Resource Records for the DNS Security Extensions | The RRSIG's signed data and the DS digest that `dnssec` checks (decision 142), copied on 2026-11-01 |
| [3110](rfc3110.txt) | RSA/SHA-1 SIGs and RSA KEYs in the Domain Name System (DNS) | The form of an RSA DNSKEY's key, which `dnssec` takes as it arrives, copied on 2026-11-01 |
| [4509](rfc4509.txt) | Use of SHA-256 in DNSSEC Delegation Signer (DS) Resource Records (RRs) | DS digest type 2, copied on 2026-11-01 |
| [5155](rfc5155.txt) | DNS Security (DNSSEC) Hashed Authenticated Denial of Existence | NSEC3's hash, a round of which `Hash.digest` computes, copied on 2026-11-01 |
| [5702](rfc5702.txt) | Use of SHA-2 Algorithms with RSA in DNSKEY and RRSIG Resource Records for DNSSEC | Algorithms 8 and 10, and their examples, copied on 2026-11-01 |
| [6605](rfc6605.txt) | Elliptic Curve Digital Signature Algorithm (DSA) for DNSSEC | Algorithms 13 and 14, digest type 4, and their examples, copied on 2026-11-01 |
| [8080](rfc8080.txt) | Edwards-Curve Digital Security Algorithm (EdDSA) for DNSSEC | Algorithm 15, and its example, copied on 2026-11-01 |
| [8032](rfc8032.txt) | Edwards-Curve Digital Signature Algorithm (EdDSA) | Ed25519's hash of R and the key before the data, copied on 2026-11-01 |

## Compression

These six are in `compression/`, copied unmodified from the same address: the first three on
2026-09-25 and the other three on 2026-09-30. RFC 9112 §7.2 defines the `deflate` and `gzip`
transfer codings through RFC 9110 §8.4.1, and each coding names one of these formats. h11 decodes
both through stdx's decoders (decision 90), as the owner ruled in
https://github.com/c4milo/colibri/issues/60. The client decodes the `zstd` and `br` content codings
through stdx's decoders too (decision 101 as amended, https://github.com/c4milo/colibri/issues/80).

| RFC | Title | What colibri uses it for |
|---|---|---|
| [1951](compression/rfc1951.txt) | DEFLATE Compressed Data Format Specification version 1.3 | The compressed stream inside both codings |
| [1950](compression/rfc1950.txt) | ZLIB Compressed Data Format Specification version 3.3 | The wrapper of the `deflate` coding, with its Adler-32 check |
| [1952](compression/rfc1952.txt) | GZIP file format specification version 4.3 | The wrapper of the `gzip` coding, with its CRC-32 check |
| [7932](compression/rfc7932.txt) | Brotli Compressed Data Format | The `br` content coding (§13) and its window (§9.1) |
| [8878](compression/rfc8878.txt) | Zstandard Compression and the 'application/zstd' Media Type | The `zstd` content coding (§7.2) |
| [9659](compression/rfc9659.txt) | Window Sizing for Zstandard Content Encoding | The `zstd` coding's window of 8 MB (§3); updates RFC 8878 |

## ML-DSA in TLS

This Internet-Draft is in `mldsa/`, copied unmodified on 2026-11-02 from
`https://www.ietf.org/archive/id/draft-ietf-tls-mldsa-05.txt`. The owner ruled it in for the
ML-DSA-87 SignatureScheme until an RFC publishes it ([decision 147](../decisions.md)). colibri
cites it by revision and section.

| Draft | Title | What colibri uses it for |
|---|---|---|
| [mldsa-05](mldsa/draft-ietf-tls-mldsa-05.txt) | Use of ML-DSA in TLS 1.3 | The code point of `mldsa87`, 0x0906, which `tls.SignatureScheme` names (decision 147) |

## BBR

This Internet-Draft is in `bbr/`, copied unmodified on 2026-10-29 from
`https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-06.txt`. The owner ruled it in for BBRv3 until
an RFC publishes it ([decision 134](../decisions.md)). colibri cites it by revision and section.

| Draft | Title | What colibri uses it for |
|---|---|---|
| [bbr-06](bbr/draft-ietf-ccwg-bbr-06.txt) | BBR Congestion Control | BBRv3 and its delivery rate sampling, beside CUBIC (decision 134) |

## qlog

These three are Internet-Drafts, not RFCs, in `qlog/`, copied unmodified on 2026-09-27 from
`https://www.ietf.org/archive/id/<name>.txt`, which keeps each revision unchanged. The owner ruled
them in until the RFCs publish ([decision 102](../decisions.md)). Each events draft's §2.1 has an
implementation of a draft name its event schema with the draft number, so colibri writes
`urn:ietf:params:qlog:events:quic-13` and `urn:ietf:params:qlog:events:http3-13`.

| Draft | Title | What colibri uses it for |
|---|---|---|
| [main-schema-14](qlog/draft-ietf-quic-qlog-main-schema-14.txt) | qlog: Structured Logging for Network Protocols | The file header, the event envelope and the JSON Text Sequences serialization of `qlog` |
| [quic-events-13](qlog/draft-ietf-quic-qlog-quic-events-13.txt) | QUIC event definitions for qlog | The events `quic` logs |
| [h3-events-13](qlog/draft-ietf-quic-qlog-h3-events-13.txt) | HTTP/3 qlog event definitions | The events `h3` logs |

qvis, the viewer most qlog users open, reads the older qlog 0.3 alone. `tools/qlog_to_qvis.py`
rewrites a colibri log into that form (decision 102 as amended), from the three drafts that define
it, copied the same way on 2026-09-28. colibri itself follows none of them.

| Draft | Title | What colibri uses it for |
|---|---|---|
| [main-schema-02](qlog/draft-ietf-quic-qlog-main-schema-02.txt) | Main logging schema for qlog | The qlog 0.3 header `tools/qlog_to_qvis.py` writes |
| [quic-events-02](qlog/draft-ietf-quic-qlog-quic-events-02.txt) | QUIC event definitions for qlog | The QUIC event names and members it writes |
| [h3-events-02](qlog/draft-ietf-quic-qlog-h3-events-02.txt) | HTTP/3 and QPACK qlog event definitions | The HTTP/3 event names and members it writes |

The main schema's §11.2 writes a log as JSON Text Sequences, so the two RFCs that define them are
here too, copied from rfc-editor.org on the same day.

| RFC | Title | What colibri uses it for |
|---|---|---|
| [7464](qlog/rfc7464.txt) | JavaScript Object Notation (JSON) Text Sequences | The record separator and line feed around each record |
| [8259](qlog/rfc8259.txt) | The JavaScript Object Notation (JSON) Data Interchange Format | The objects, strings and numbers inside a record |

## The URL Standard

The WHATWG URL Standard is not an RFC. It is the source of the `name=value&name=value` form of a
query and of `+` as a space, which no RFC defines: RFC 3986 §3.4 says only where a query starts and
ends. The owner ruled it a source on 2026-10-21, beside qlog's drafts ([decision 127](../decisions.md)).
`whatwg/url.bs` is its Bikeshed source, copied unmodified on 2026-10-25 from
`https://raw.githubusercontent.com/whatwg/url/845bafca22fb0c5a42c4bf384a9bdea525a2f10d/url.bs`, the
commit of 2026-10-19. A citation names its section by the id the source gives it, such as
`urlencoded-parsing`.

| Source | Title | What colibri uses it for |
|---|---|---|
| [url.bs](whatwg/url.bs) | URL Standard | The `application/x-www-form-urlencoded` parser (`urlencoded-parsing`), which the server's query reader follows, and its serializer (`urlencoded-serializing`), which `http.QueryParameters.write` follows (decision 177) |
| [html-multipart-form-data.html](whatwg/html-multipart-form-data.html) | HTML Standard, "Multipart form data" | The escapes of a part's name and file name, which `http.MultipartWriter` writes and `http.multipart.unescape` reads (decision 177) |

The WHATWG HTML Standard is the source of what a browser writes into a part's name and file name:
RFC 7578 §2 lets a sender percent-encode them, and states no rule a receiver can rely on. The owner
ruled it a source on 2026-11-29 ([decision 177](../decisions.md)). The whole `source` file is 8.1 MB, so
`whatwg/html-multipart-form-data.html` holds one section alone: lines 66014 to 66085 of
`https://raw.githubusercontent.com/whatwg/html/30f7046075a1c19999caef3a52388f64d96acad7/source`, the
commit of 2026-11-27, copied unmodified on 2026-11-29. `sed -n '66014,66085p' source` gives the file
again.

Percent-decoding itself is RFC 3986 §2.1, which colibri cites for it.

## Extensions colibri declines

Each is read so that saying no is done correctly on the wire.

| RFC | Title | What colibri uses it for |
|---|---|---|
| [9218](rfc9218.txt) | Extensible Prioritization Scheme for HTTP | Ignored, beyond the parsing RFC 9113 still requires (decision 18) |
| [8441](rfc8441.txt) | Bootstrapping WebSockets with HTTP/2 | Not implemented (decision 19) |
| [9221](rfc9221.txt) | An Unreliable Datagram Extension to QUIC | Not implemented (decision 22) |
