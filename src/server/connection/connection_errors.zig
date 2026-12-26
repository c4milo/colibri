//! The errors of a server connection over TCP (decision 100), which the QUIC connection shares.
//! `server.zig` exports `StartError` and `SendError`, which the engine's calls return.
/// Why `receive` stopped reading for good: the peer broke the protocol, or TLS failed (RFC 9846
/// §6). What the connection has to send the peer, such as a GOAWAY, an error response or an
/// alert, waits for `send`, and the caller closes once `should_close` says so.
pub const Error = error{ConnectionFailed};

/// What `Engine.init` returns (decision 121).
pub const StartError = error{
    /// A limit of `Config.deadlines` is 0 or past `timeout_ns_max` (decision 110).
    TimeoutInvalid,
    /// `Config.versions` allows neither h11 nor h2, which leaves a TCP connection nothing to speak
    /// (RFC 9114 §3.1, decision 117). Or an engine has no TLS identity, or `versions` turns h3
    /// off, which leaves its QUIC connections nothing to speak.
    NoVersion,
    /// The engine's TLS identity: its key does not sign, or its signature does not verify (RFC
    /// 9846 §4.5.2).
    IdentityRefused,
    /// The engine's TLS identity holds a longer chain than `certificate_chain_len_max`.
    TooManyCertificates,
    /// The engine's TLS identity orders more suites than `cipher_suites_max`.
    TooManySuites,
    /// The engine's TLS identity orders suites, which a build without AES-GCM cannot keep
    /// (decision 97).
    SuitesUnavailable,
    /// The engine's TLS identities hold two of one scheme (decision 147).
    IdentityRepeated,
    /// An identity's key has no scheme: no `tls.pem.key` filled it.
    IdentityUnfilled,
    /// An ML-DSA-87 identity in a build without chapulin's host object, which has no slot for it.
    IdentityUnavailable,
};

/// What a TCP connection's `init` returns: `StartError`, or `TlsRefused` when chapulin refuses
/// the TLS configuration (`tls.record.Error.Refused`). The engine changes `TlsRefused` into a null
/// `accept`, so `server.zig` does not export this set.
pub const InitError = StartError || error{TlsRefused};

pub const SendError = error{
    /// The output has no space for what the call writes. The request's `writable` says when to
    /// call again.
    NoSpaceLeft,
    /// `write_body` wrote nothing: no space, h2's flow-control window is closed (RFC 9113 §6.9), or
    /// a coded response's ring is full. Or `write_trailers` found a coded response's bytes not all
    /// written. The request's `writable` says when to call again.
    Blocked,
    /// No request with this id waits for this call: it never arrived, is answered, or is cancelled.
    RequestUnknown,
    /// The connection is closing and writes no more responses.
    ConnectionClosed,
    /// The status is not a code from 100 to 599 (RFC 9110 §15), or is 101, which this call does
    /// not write (RFC 9110 §15.2.2, decision 191).
    StatusInvalid,
    /// A field line h11 or h2 refuses to send (RFC 9110 §5.1, §5.5, RFC 9113 §8.2).
    FieldLineInvalid,
    /// A response after the final one, content before it, or trailers before it (RFC 9110 §6.4.1,
    /// RFC 9113 §8.1).
    SectionOutOfOrder,
    /// More field lines than `field_count_max`, or a field section larger than the output holds
    /// when empty.
    SectionTooLarge,
    /// Trailers h11 cannot carry: on a response that is not chunked (RFC 9112 §7.1.2), or a field
    /// that frames or routes the message (RFC 9110 §6.5.1).
    TrailersRefused,
    /// Content that does not match the response's Content-Length (RFC 9110 §8.6).
    ContentLengthMismatch,
};
