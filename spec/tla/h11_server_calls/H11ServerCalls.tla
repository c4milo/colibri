---------------------------- MODULE H11ServerCalls ----------------------------
\* One h11 connection in its server role, as its program and its peer see it
\* (docs/design/steps/step-112.md, decision 187's "What it leaves open").
\*
\* A step is one unit of the peer's bytes or one call of the program, in any order. For each
\* call the model states the result class that the code must return, and the state after it.
\* The model is written from RFC 9112 and from the doc comments of
\* src/h11/connection/connection.zig, connection_server.zig and connection_body.zig. TLC
\* checks that each call is defined in each state the model reaches, so no order of calls
\* needs the process to halt. TLC also writes random walks of the model
\* (H11ServerCallsTrace.tla), and the replay drives a real connection down each walk
\* (src/sim/h11_calls_replay.zig).
\*
\* The model leaves out: the client role, TLS, the `gzip` and `deflate` codings, a request head
\* that arrives in pieces, HTTP/1.0, each limit of a head or a line, and the bytes a call writes.
\* Of the websocket upgrade it holds what h11 does (decision 191): which request a 101 answers,
\* and the tunnel after it. The handshake's own field lines and the frames are not h11's.
EXTENDS H11ServerCallsRead

VARIABLE s

-------------------------------------------------------------------------------
\* `write_response`. `room` is "zero" for an output buffer of no bytes, and else "full".

\* RFC 9112 §9.6: a server that closes the connection sends nothing after its last response.
\* RFC 9112 §9.2: each response answers the request read last, and one final response does.
ResponseRefusal(st) ==
    IF st.phase = "closed" \/ st.failed THEN "ConnectionClosed"
    ELSE IF st.phase \in {"head", "tunnel"} \/ (st.answered /\ Mutant # "second_response")
    THEN "NoRequest" ELSE "none"

\* An interim response (1xx) changes nothing. A status is three digits from 100 to 599 (RFC
\* 9110 §15).
SmallResponse(st, e) ==
    LET refusal == ResponseRefusal(st)
    IN Result(st, IF refusal # "none" THEN refusal
                  ELSE IF e.kind = "badstatus" THEN "StatusInvalid"
                  ELSE IF e.room = "zero" THEN "OutputTooSmall" ELSE "wrote")

\* 101 (Switching Protocols) answers the request that asked the websocket upgrade, and no other
\* (decision 191). RFC 9110 §7.8: a server MUST NOT switch to a protocol that the client did not
\* indicate, and its 101 names the protocol in Upgrade, with the upgrade option in Connection:
\* `e.named` is whether the head's field lines do. RFC 9110 §15.2.2: the bytes after the 101's
\* head are the new protocol's, so the connection is the tunnel that a 2xx to CONNECT opens.
SwitchResponse(st, e) ==
    LET refusal == ResponseRefusal(st)
        asked == st.asked = "websocket" \/ Mutant = "switch_unasked"
        switched == [st EXCEPT !.answered = TRUE, !.finals = @ + 1, !.wkind = "tunnel",
                               !.wleft = 0, !.wcrlf = FALSE, !.phase = "tunnel"]
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF ~asked \/ ~e.named THEN Result(st, "UpgradeUnsupported")
       ELSE IF e.room = "zero" THEN Result(st, "OutputTooSmall")
       ELSE Result(switched, "wrote")

\* The framing a final head declares: "zero" is `Content-Length: 0`, "fixed" a Content-Length
\* of `e.len`, "chunked" is `Transfer-Encoding: chunked`, "close_delimited" names neither, and
\* "both" names both, which RFC 9112 §6.2 forbids.
NamesFraming(e) == e.framing # "close_delimited"

\* RFC 9110 §15.3: the 2xx statuses of the model. Each one to CONNECT opens the tunnel.
Successful(e) == e.status \in {200, 204}

\* How the final response's body is framed (RFC 9112 §6.3 rules 1 and 2, then its own fields).
ResponseWriter(st, e) ==
    IF st.asked = "connect" /\ Successful(e) THEN [kind |-> "tunnel", left |-> 0]
    ELSE IF st.asked = "head" \/ e.status = 204 \/ e.framing = "zero"
    THEN [kind |-> "none", left |-> 0]
    ELSE IF e.framing = "fixed" THEN [kind |-> "fixed", left |-> e.len]
    ELSE IF e.framing = "close_delimited" THEN [kind |-> "close_delimited", left |-> 0]
    ELSE [kind |-> "chunked", left |-> 0]

\* Why the head is not written, or "none". RFC 9110 §8.6 and RFC 9112 §6.1: no Content-Length
\* or Transfer-Encoding in a 2xx to CONNECT, or in a 204.
HeadRefusal(st, e) ==
    IF st.asked = "connect" /\ Successful(e) /\ NamesFraming(e) THEN "FramingInvalid"
    ELSE IF e.framing = "both" \/ (e.status = 204 /\ NamesFraming(e)) THEN "FramingInvalid"
    ELSE IF e.room = "zero" THEN "OutputTooSmall" ELSE "none"

\* The program sets `request_body` before the call. It sets the field after the final head is
\* written only where `FieldAfterHead` lets it.
WithField(st, e) == IF FieldAfterHead \/ ~st.answered THEN [st EXCEPT !.keep = e.keep] ELSE st

FinalResponse(st0, e) ==
    LET st == WithField(st0, e)
        refusal == ResponseRefusal(st)
        \* RFC 9931 §8: a server that refuses a CONNECT closes the connection.
        refusedConnect == st.asked = "connect" /\ ~Successful(e)
        writer == ResponseWriter(st, e)
        \* Decision 160 ruling 5: a head that goes out while the request body is open says the
        \* close, unless the program reads on or the `discard` phase is known to read the rest.
        leavesBody == st.phase = "body" /\ ~st.keep /\ ~RestFits(st)
        \* RFC 9112 §6.3 rule 8 and §9.6: a response with no declared length, or with the close
        \* option, is the connection's last.
        closeAfter == st.closeAfter \/ refusedConnect \/ writer.kind = "close_delimited" \/ e.close
                      \/ leavesBody
        headRefusal == HeadRefusal(st, e)
        answered == [st EXCEPT !.closeAfter = closeAfter, !.answered = TRUE, !.finals = @ + 1,
                               !.wkind = writer.kind, !.wleft = writer.left, !.wcrlf = FALSE,
                               !.phase = IF writer.kind = "tunnel" THEN "tunnel" ELSE @]
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF headRefusal # "none"
       \* The head is not written, so the response's state does not change.
       THEN Result(st, headRefusal)
       ELSE Result(IF writer.kind = "none" THEN Finish(answered) ELSE answered, "wrote")

-------------------------------------------------------------------------------
\* The body calls. RFC 9112 §9.6: a server that closes the connection sends nothing after its
\* last response. RFC 9112 §6: a message has a body only where its head declared one.

\* `mutant` names the mutant that leaves the first check out of the call.
BodyRefusal(st, mutant) ==
    IF st.phase = "closed" /\ Mutant # mutant THEN "ConnectionClosed"
    ELSE IF st.wkind = "none" THEN "NoBody" ELSE "none"

\* `write_body` of `e.len` bytes. A piece of no bytes writes nothing. RFC 9112 §6.2 and §7.1:
\* no more bytes than the Content-Length or the open chunk's head declared. In a chunked body
\* with no chunk open, the piece is a whole chunk.
WriteBody(st, e) ==
    LET refusal == BodyRefusal(st, "body_after_close")
        counted == st.wkind = "fixed" \/ (st.wkind = "chunked" /\ st.wleft > 0)
        after == IF ~counted THEN [st EXCEPT !.wcrlf = FALSE]
                 ELSE [st EXCEPT !.wleft = @ - e.len,
                                 !.wcrlf = st.wkind = "chunked" /\ st.wleft = e.len]
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF e.len = 0
       THEN (IF Mutant = "body_zero" THEN Result(Halt(st), "halt") ELSE Result(st, "nothing"))
       ELSE IF counted /\ e.len > st.wleft THEN Result(st, "BodyTooLong")
       ELSE IF e.room = "zero" THEN Result(st, "OutputTooSmall")
       ELSE Result(after, "wrote")

\* `count_body`: the program sends `e.len` bytes from its own buffer (decision 95). In a
\* chunked body they are data of the chunk whose head `write_chunk_head` wrote.
CountBody(st, e) ==
    LET refusal == BodyRefusal(st, "-")
        counted == st.wkind \in {"fixed", "chunked"}
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF e.len = 0
       THEN (IF Mutant = "body_zero" THEN Result(Halt(st), "halt") ELSE Result(st, "nothing"))
       ELSE IF ~counted THEN Result(st, "nothing")
       ELSE IF e.len > st.wleft THEN Result(st, "BodyTooLong")
       ELSE Result([st EXCEPT !.wleft = @ - e.len,
                              !.wcrlf = st.wkind = "chunked" /\ st.wleft = e.len], "nothing")

\* `write_chunk_head` (RFC 9112 §7.1, decision 139): only a chunked body has chunks, a chunk of
\* no bytes is the last chunk, and a chunk's head follows all the data of the chunk before.
WriteChunkHead(st, e) ==
    LET refusal == BodyRefusal(st, "-")
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF st.wkind # "chunked" THEN Result(st, "BodyNotChunked")
       ELSE IF e.len = 0 THEN Result(st, "ChunkEmpty")
       ELSE IF st.wleft > 0 THEN Result(st, "ChunkIncomplete")
       ELSE IF e.room = "zero" THEN Result(st, "OutputTooSmall")
       ELSE Result([st EXCEPT !.wleft = e.len, !.wcrlf = FALSE], "wrote")

\* `write_end`. RFC 9112 §7.1.2: only the chunked coding carries a trailer section. RFC 9112
\* §6.2: a body shorter than its Content-Length is incomplete. The last chunk needs room; the
\* end of another body writes no byte.
WriteEnd(st, e) ==
    LET refusal == BodyRefusal(st, "end_after_close")
        ended == Finish([st EXCEPT !.wkind = "none", !.wcrlf = FALSE])
    IN IF refusal # "none" THEN Result(st, refusal)
       ELSE IF st.wkind = "chunked"
       THEN (IF st.wleft > 0 THEN Result(st, "ChunkIncomplete")
             ELSE IF e.room = "zero" THEN Result(st, "OutputTooSmall")
             ELSE Result(ended, IF "halt" \in ended.faults THEN "halt" ELSE "wrote"))
       ELSE IF e.trailers THEN Result(st, "TrailersWithoutChunked")
       ELSE IF st.wkind = "fixed" /\ st.wleft > 0 THEN Result(st, "BodyIncomplete")
       ELSE Result(ended, IF "halt" \in ended.faults THEN "halt" ELSE "nothing")

\* `write_pending` writes the error response that a server must send (decision 92), once.
WritePending(st, e) ==
    IF st.reply = 0 THEN Result(st, "nothing")
    ELSE IF e.room = "zero" THEN Result(st, "OutputTooSmall")
    ELSE Result([st EXCEPT !.reply = 0], "wrote")

-------------------------------------------------------------------------------
\* The steps.

Rooms == {"full", "zero"}

ResponseEvents ==
    {[kind |-> "response", status |-> status, framing |-> framing, len |-> len, close |-> close,
      keep |-> keep, room |-> room] :
        status \in {200, 204, 403}, framing \in {"zero", "chunked", "close_delimited", "both"},
        len \in {0}, close \in BOOLEAN, keep \in BOOLEAN, room \in Rooms} \cup
    {[kind |-> "response", status |-> status, framing |-> "fixed", len |-> len, close |-> close,
      keep |-> keep, room |-> room] :
        status \in {200, 204, 403}, len \in 1..BodyMax, close \in BOOLEAN, keep \in BOOLEAN,
        room \in Rooms}

ProgramEvents ==
    ResponseEvents \cup
    {[kind |-> "receive", more |-> more] : more \in {"held", "one", "all"}} \cup
    {[kind |-> "interim", room |-> room] : room \in Rooms} \cup
    {[kind |-> "upgrade", named |-> named, room |-> room] : named \in BOOLEAN, room \in Rooms} \cup
    {[kind |-> "badstatus"], [kind |-> "closed"]} \cup
    {[kind |-> "body", len |-> len, room |-> room] : len \in 0..BodyMax + 1, room \in Rooms} \cup
    {[kind |-> "count", len |-> len] : len \in 0..BodyMax + 1} \cup
    {[kind |-> "chunkhead", len |-> len, room |-> room] : len \in 0..BodyMax, room \in Rooms} \cup
    {[kind |-> "end", trailers |-> trailers, room |-> room] :
        trailers \in BOOLEAN, room \in Rooms} \cup
    {[kind |-> "pending", room |-> room] : room \in Rooms} \cup
    \* `fail` with a deadline's status, or with none (decision 110).
    {[kind |-> "fail", status |-> status] : status \in {0, 408}}

\* The process halted: no step follows.
Events(st) ==
    IF "halt" \in st.faults THEN {}
    ELSE ProgramEvents \cup {[kind |-> "peer", unit |-> unit] : unit \in PeerUnits(st)}

Apply(st, e) ==
    CASE e.kind = "peer" -> Result(PeerSend(st, e.unit), "sent")
      [] e.kind = "receive" -> Receive(st, e.more)
      [] e.kind = "response" -> FinalResponse(st, e)
      [] e.kind \in {"interim", "badstatus"} -> SmallResponse(st, e)
      [] e.kind = "upgrade" -> SwitchResponse(st, e)
      [] e.kind = "body" -> WriteBody(st, e)
      [] e.kind = "count" -> CountBody(st, e)
      [] e.kind = "chunkhead" -> WriteChunkHead(st, e)
      [] e.kind = "end" -> WriteEnd(st, e)
      [] e.kind = "pending" -> WritePending(st, e)
      [] e.kind = "closed" -> TransportClosed(st)
      [] e.kind = "fail" -> Result(Fail(st, e.status), "ConnectionFailed")

\* The result classes of a call that the connection refused.
Refusals ==
    {"ConnectionClosed", "NoRequest", "UpgradeUnsupported", "StatusInvalid", "FramingInvalid",
     "OutputTooSmall", "NoBody", "BodyTooLong", "BodyIncomplete", "TrailersWithoutChunked",
     "BodyNotChunked", "ChunkEmpty", "ChunkIncomplete"}

\* The rules a step broke, beside "halt".
Broken(st, e, result) ==
    \* A call that wrote bytes on a connection that had closed. The error response that follows a
    \* failure is the one exception (decision 92).
    (IF st.phase = "closed" /\ result.r = "wrote" /\ e.kind # "pending"
     THEN {"wrote_after_close"} ELSE {}) \cup
    \* A refused call that changed the connection.
    (IF result.r \in Refusals /\ Connection(st) # Connection(result.t)
     THEN {"refusal_changed_state"} ELSE {})

Step(st, e) ==
    LET result == Apply(st, e)
    IN [result EXCEPT !.t.faults = @ \cup Broken(st, e, result)]

Init == s \in {InitState(discardMax) : discardMax \in DiscardChoices}
Next == \E e \in Events(s) : s' = Step(s, e).t
Spec == Init /\ [][Next]_s

-------------------------------------------------------------------------------
\* The invariants.

Typed == TypeOK(s)

\* Each call is defined in each state: no order of calls makes the process halt.
NoHalt == "halt" \notin s.faults

\* RFC 9112 §9.2: one final response answers each request.
OneFinalResponse == s.finals <= 1

\* RFC 9112 §9.6: nothing is written after the connection closed, but the unsent error response.
NothingAfterClose == "wrote_after_close" \notin s.faults

\* A refused call leaves the connection as it was.
RefusalChangesNothing == "refusal_changed_state" \notin s.faults

\* What the code's assertions and its doc comments state of the fields.
Shape ==
    /\ s.phase = "head" => ~s.answered /\ s.wkind = "none"
    /\ s.phase = "body" => s.rkind # "none"
    /\ s.phase = "waiting" => s.rkind = "none"
    /\ s.phase = "discard" => s.answered /\ s.responded /\ s.wkind = "none" /\ s.rkind # "none"
    /\ s.phase = "tunnel" => s.answered /\ s.asked \in {"connect", "websocket"}
    /\ s.wkind # "none" => s.answered /\ ~s.responded
    /\ s.reply # 0 => s.failed
    /\ s.failed => s.phase = "closed" /\ s.wkind = "none"
    /\ s.wkind = "fixed" \/ s.wleft = 0 \/ s.wkind = "chunked"
    /\ s.wcrlf => s.wkind = "chunked" /\ s.wleft = 0

===============================================================================
