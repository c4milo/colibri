------------------------- MODULE H11ServerCallsState --------------------------
\* The state of one h11 connection in its server role, as its program and its peer see it
\* (src/h11/connection/connection.zig), and the peer's bytes. H11ServerCalls.tla holds the
\* model's steps and its invariants, and says what the model is for.
\*
\* The peer's bytes are tokens on `wire`. A request head is one token. Each byte of a body is one
\* token, so the model reads a body as the code does, byte for byte:
\*   "x"  a byte of a body with a Content-Length, or the one data byte of a chunk
\*   "1" "r" "n" "x" "r" "n"   a chunk of one byte: its chunk-size line, its data and its CRLF
\*   "0" "r" "n" "r" "n"       the last chunk and an empty trailer section (RFC 9112 §7.1)
\*   "g"  a lone LF where a chunk-size line starts, which the code refuses (RFC 9112 §2.2)
\*   "G"  bytes that are no request head
\*   "t"  a byte a client sends after a CONNECT head, or after a head that asks the websocket
\*        upgrade: a byte of a tunnel, which starts no request head
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    BodyMax,        \* the longest Content-Length of a request and of a response, in bytes
    ChunksMax,      \* the chunks of a chunked request body beside the last chunk, at most
    RequestsMax,    \* the request heads the peer sends on one connection, at most
    TunnelMax,      \* the tunnel bytes the peer sends after a CONNECT or an upgrade head, at most
    WireMax,        \* the tokens the peer has sent and the connection has not consumed, at most
    DiscardChoices, \* the values of `Options.discard_len_max` a connection starts with
    HeadBytes,      \* the bytes a head counts as: more than each small discard bound
    FieldAfterHead, \* the program also sets `request_body` after the final head is written
    Mutant          \* "none", or the rule a mutant configuration breaks

ASSUME /\ BodyMax \in Nat \ {0} /\ ChunksMax \in Nat /\ RequestsMax \in Nat \ {0}
       /\ TunnelMax \in Nat /\ WireMax \in Nat /\ HeadBytes \in Nat
       /\ DiscardChoices \subseteq Nat /\ DiscardChoices # {}
       /\ FieldAfterHead \in BOOLEAN

Min(a, b) == IF a < b THEN a ELSE b

-------------------------------------------------------------------------------
\* The request heads the peer sends. `asked` is what the request asks of the response's body
\* (RFC 9112 §6.3 rules 1 and 2), and "websocket" is a GET with no content that asks the
\* websocket upgrade (RFC 6455 §4.1, decision 191). `body` is the request body's framing (RFC
\* 9112 §6.3 rules 4 to 7). `close` is the close option (RFC 9112 §9.6).

HeadShapes ==
    {[name |-> "n", asked |-> "other", body |-> "none", len |-> 0],
     [name |-> "h", asked |-> "head", body |-> "none", len |-> 0],
     [name |-> "c", asked |-> "connect", body |-> "none", len |-> 0],
     [name |-> "w", asked |-> "websocket", body |-> "none", len |-> 0],
     [name |-> "k", asked |-> "other", body |-> "chunked", len |-> 0]} \cup
    {[name |-> "f" \o ToString(n), asked |-> "other", body |-> "fixed", len |-> n] :
        n \in 1..BodyMax}

Heads ==
    {[token |-> "H" \o h.name \o (IF c THEN "!" ELSE ""), asked |-> h.asked, body |-> h.body,
      len |-> h.len, close |-> c] : h \in HeadShapes, c \in BOOLEAN}

IsHead(token) == \E h \in Heads : h.token = token
HeadOf(token) == CHOOSE h \in Heads : h.token = token

ChunkTokens == <<"1", "r", "n", "x", "r", "n">>
LastTokens == <<"0", "r", "n", "r", "n">>

\* The bytes a token counts as. A real head is longer than each small discard bound and shorter
\* than the large one, as `HeadBytes` is, and the model compares its length with those alone.
TokenBytes(token) == IF IsHead(token) \/ token = "G" THEN HeadBytes ELSE 1

RECURSIVE Bytes(_)
Bytes(tokens) == IF tokens = <<>> THEN 0 ELSE TokenBytes(Head(tokens)) + Bytes(Tail(tokens))

\* The longest prefix of `tokens` that `limit` bytes hold whole.
RECURSIVE Within(_, _)
Within(tokens, limit) ==
    IF tokens = <<>> \/ TokenBytes(Head(tokens)) > limit THEN <<>>
    ELSE <<Head(tokens)>> \o Within(Tail(tokens), limit - TokenBytes(Head(tokens)))

-------------------------------------------------------------------------------
\* The state. Each field of the connection has the name and the meaning of the code's field.

Phases == {"head", "body", "waiting", "discard", "tunnel", "closed"}
ReaderKinds == {"none", "fixed", "chunked"}
WriterKinds == {"none", "fixed", "chunked", "close_delimited", "tunnel"}
ChunkStates == {"size_line", "data", "data_end", "trailer"}

InitState(discardMax) ==
    [phase |-> "head", endUnreported |-> FALSE, closeAfter |-> FALSE, answered |-> FALSE,
     responded |-> FALSE, asked |-> "other", failed |-> FALSE,
     \* `reply_status`: the status of the error response that `write_pending` must write, or 0.
     reply |-> 0,
     \* `request_body == .keep_reading`.
     keep |-> FALSE,
     discardMax |-> discardMax, discardLeft |-> 0,
     \* `reader`: its kind, the bytes of a fixed body still to come, and the chunked decoder's
     \* state with the bytes of an unfinished line that its search read.
     rkind |-> "none", rleft |-> 0, cstate |-> "size_line", scanned |-> 0,
     \* `writer`: its kind, the unsent bytes of a fixed body or of the open chunk, and whether the
     \* CRLF of the chunk before is unsent.
     wkind |-> "none", wleft |-> 0, wcrlf |-> FALSE,
     \* The peer's tokens the connection has not consumed, and how many of them the program
     \* holds and passes to `receive`.
     wire |-> <<>>, delivered |-> 0,
     \* What the peer may send next, and how much of it is left.
     peer |-> "idle", peerLeft |-> 0, heads |-> 0,
     \* The program called `transport_closed`.
     shut |-> FALSE,
     \* The final response heads written for the current request.
     finals |-> 0,
     \* The rules a step broke: "halt" when the code's assertion stops the process.
     faults |-> {}]

TypeOK(st) ==
    /\ st.phase \in Phases /\ st.rkind \in ReaderKinds /\ st.wkind \in WriterKinds
    /\ st.cstate \in ChunkStates /\ st.scanned \in 0..2
    /\ st.rleft \in 0..BodyMax /\ st.wleft \in 0..BodyMax
    /\ st.reply \in {0, 400, 408} /\ st.discardMax \in DiscardChoices
    /\ st.discardLeft \in 0..st.discardMax
    /\ st.delivered \in 0..Len(st.wire) /\ Len(st.wire) <= WireMax
    /\ st.asked \in {"other", "head", "connect", "websocket"} /\ st.heads \in 0..RequestsMax

\* What a call may change of the connection itself. A refused call changes none of it.
Connection(st) ==
    <<st.phase, st.endUnreported, st.closeAfter, st.answered, st.responded, st.asked, st.failed,
      st.reply, st.discardLeft, st.rkind, st.rleft, st.cstate, st.scanned, st.wkind, st.wleft,
      st.wcrlf>>

Halt(st) == [st EXCEPT !.faults = @ \cup {"halt"}]

\* `Connection.fail`: nothing more is read or written, and a server must write an error response of
\* `status` when it has not written a final response head to the current request (decision 92). 0 is
\* no status.
Fail(st, status) ==
    [st EXCEPT !.failed = TRUE, !.phase = "closed", !.wkind = "none", !.wleft = 0,
               !.wcrlf = FALSE, !.reply = IF st.answered THEN @ ELSE status]

\* RFC 9112 §6.2: the rest of a body with a Content-Length has a known length. Decision 160:
\* the `discard` phase is known to read a rest of `discard_len_max` bytes at most.
RestFits(st) == st.rkind = "fixed" /\ st.rleft <= st.discardMax
\* RFC 9112 §7.1: a chunked body says where it ends only as it arrives, so the read judges.
RestMayFit(st) == IF st.rkind = "chunked" THEN st.discardMax > 0 ELSE RestFits(st)

\* `finish_response`: the final response is written whole. A request body still open is read
\* and discarded, or the connection closes after the response (RFC 9112 §9.3, decision 160).
\* The connection then reads the next request, or closes (RFC 9112 §9.6).
\* A program that set `request_body` to `.discard` after a head that said nothing left a rest
\* that no head judged, and the connection closes.
StartDiscard(st) ==
    IF st.closeAfter \/ (~st.keep /\ ~RestFits(st)) \/ ~RestMayFit(st)
    THEN [st EXCEPT !.closeAfter = TRUE]
    ELSE [st EXCEPT !.phase = "discard", !.discardLeft = st.discardMax]

Finish(st) ==
    LET a == [st EXCEPT !.responded = TRUE]
        b == IF a.phase = "body" THEN StartDiscard(a) ELSE a
    IN IF a.phase = "tunnel" \/ "halt" \in b.faults THEN b
       ELSE IF b.closeAfter THEN [b EXCEPT !.phase = "closed"]
       ELSE IF b.phase = "discard" THEN b
       ELSE IF b.phase = "waiting" THEN [b EXCEPT !.phase = "head", !.answered = FALSE]
       ELSE Halt(b)

===============================================================================
