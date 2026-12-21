-------------------------- MODULE H11ServerCallsRead --------------------------
\* What the peer sends, and what `receive` and `transport_closed` do with it
\* (src/h11/connection/connection_server.zig, connection_body.zig, src/h11/chunked/chunked.zig).
EXTENDS H11ServerCallsState

\* A step's result: the state after it, and the result class the call returns.
Result(st, class) == [t |-> st, r |-> class]

-------------------------------------------------------------------------------
\* The peer. It sends whole units and keeps the framing it declared, but for "garbage".

UnitTokens(st, unit) ==
    CASE unit = "byte" -> <<"x">>
      [] unit = "chunk" -> ChunkTokens
      [] unit = "last" -> LastTokens
      [] unit = "tunnel" -> <<"t">>
      [] unit = "garbage" -> IF st.peer \in {"idle", "upgrade"} THEN <<"G">> ELSE <<"g">>
      [] OTHER -> <<unit>>

PeerUnits(st) ==
    LET units ==
            (IF st.peer \in {"idle", "upgrade"} /\ st.heads < RequestsMax
             THEN {h.token : h \in Heads} \cup {"garbage"} ELSE {}) \cup
            (IF st.peer = "fixed" THEN {"byte"} ELSE {}) \cup
            (IF st.peer = "chunked" THEN {"last", "garbage"} ELSE {}) \cup
            (IF st.peer = "chunked" /\ st.peerLeft > 0 THEN {"chunk"} ELSE {}) \cup
            (IF st.peer \in {"tunnel", "upgrade"} /\ st.peerLeft > 0 THEN {"tunnel"} ELSE {})
    IN IF st.shut THEN {}
       ELSE {u \in units : Len(st.wire) + Len(UnitTokens(st, u)) <= WireMax}

\* What the peer may send after a head: its body, a tunnel's bytes, or the next head. RFC 6455
\* §4.1: a client that asked the websocket upgrade waits for the answer, and then sends the
\* tunnel's bytes after a 101 and its next request after another response. The model's peer
\* does not see the answer, so after such a head it sends either one, in any order.
AfterHead(st, head) ==
    CASE head.asked = "connect" -> [st EXCEPT !.peer = "tunnel", !.peerLeft = TunnelMax]
      [] head.asked = "websocket" -> [st EXCEPT !.peer = "upgrade", !.peerLeft = TunnelMax]
      [] head.body = "fixed" -> [st EXCEPT !.peer = "fixed", !.peerLeft = head.len]
      [] head.body = "chunked" -> [st EXCEPT !.peer = "chunked", !.peerLeft = ChunksMax]
      [] OTHER -> [st EXCEPT !.peer = "idle"]

PeerSend(st, unit) ==
    LET sent == [st EXCEPT !.wire = @ \o UnitTokens(st, unit)]
    IN CASE unit = "byte" ->
              [sent EXCEPT !.peerLeft = @ - 1, !.peer = IF st.peerLeft = 1 THEN "idle" ELSE @]
         [] unit \in {"chunk", "tunnel"} -> [sent EXCEPT !.peerLeft = @ - 1]
         [] unit = "last" -> [sent EXCEPT !.peer = "idle"]
         [] unit = "garbage" -> [sent EXCEPT !.peer = "broken"]
         [] OTHER -> AfterHead([sent EXCEPT !.heads = @ + 1], HeadOf(unit))

-------------------------------------------------------------------------------
\* The chunked coding's decoder (RFC 9112 §7.1), from token `n + 1` of `input`. A line of the
\* coding is read only once whole. A call returns at a chunk's data, at the coding's end, or
\* where `input` ends. `sc` is the bytes of an unfinished line that the search for its end read.

RECURSIVE Decode(_, _, _)
Decode(input, state, n) ==
    LET available == Len(input) - n
        stop(sc) == [consumed |-> n, data |-> 0, ended |-> FALSE, bad |-> FALSE,
                     state |-> state, sc |-> sc]
    IN CASE state = "size_line" ->
              \* RFC 9112 §2.2: an LF with no CR before it ends no line.
              IF available >= 1 /\ input[n + 1] = "g" THEN [stop(0) EXCEPT !.bad = TRUE]
              ELSE IF available >= 3
                   THEN Decode(input, IF input[n + 1] = "1" THEN "data" ELSE "trailer", n + 3)
                   ELSE stop(available)
         [] state = "data" ->
              IF available >= 1 THEN [stop(0) EXCEPT !.consumed = n + 1, !.data = 1,
                                                     !.state = "data_end"]
              ELSE stop(0)
         [] state = "data_end" ->
              IF available >= 2 THEN Decode(input, "size_line", n + 2) ELSE stop(0)
         [] state = "trailer" ->
              IF available >= 2 THEN [stop(0) EXCEPT !.consumed = n + 2, !.ended = TRUE,
                                                     !.state = "size_line"]
              ELSE stop(available)

\* The connection consumed the first `count` tokens.
Take(st, count) ==
    [st EXCEPT !.wire = SubSeq(@, count + 1, Len(@)), !.delivered = @ - count]

ReceiveResult(count, event) == ToString(count) \o ":" \o event

-------------------------------------------------------------------------------
\* `receive`, by phase.

\* Before a head: a whole head is one event (RFC 9112 §2.1). RFC 9112 §9.3 and §9.6: a request
\* with the close option is the last. Each request starts with `request_body` at `.discard`.
ReadHead(st, input) ==
    IF input = <<>> THEN Result(st, ReceiveResult(0, "none"))
    ELSE IF ~IsHead(input[1])
    \* RFC 9112 §2.2 and decision 92: a malformed request is answered 400, and ends the connection.
    THEN Result(Fail(st, 400), "failed")
    ELSE LET head == HeadOf(input[1])
             open == head.body # "none"
         IN Result(Take([st EXCEPT !.closeAfter = head.close, !.asked = head.asked,
                                   !.answered = FALSE, !.responded = FALSE, !.keep = FALSE,
                                   !.finals = 0, !.rkind = head.body, !.rleft = head.len,
                                   !.cstate = "size_line", !.scanned = 0,
                                   !.phase = IF open THEN "body" ELSE "waiting"], 1),
                    ReceiveResult(1, "request"))

\* Inside a body with a Content-Length (RFC 9112 §6.2). The read that takes its last byte
\* returns the data, and the next call returns the `end` event.
ReadFixed(st, input) ==
    LET taken == Min(st.rleft, Len(input))
        ended == taken = st.rleft
        after == [st EXCEPT !.rleft = @ - taken,
                            !.rkind = IF ended THEN "none" ELSE @,
                            !.phase = IF ended THEN "waiting" ELSE @,
                            !.endUnreported = ended /\ taken > 0]
    IN IF taken = 0 THEN Result(st, ReceiveResult(0, "none"))
       ELSE Result(Take(after, taken), ReceiveResult(taken, "data" \o ToString(taken)))

\* Inside a chunked body (RFC 9112 §7.1). Decision 92: the next request waits for this one's
\* final response, so the body's end starts the `waiting` phase.
ReadChunked(st, input) ==
    LET d == Decode(input, st.cstate, 0)
        after == [st EXCEPT !.cstate = d.state, !.scanned = d.sc,
                            !.rkind = IF d.ended THEN "none" ELSE @,
                            !.phase = IF d.ended THEN "waiting" ELSE @]
        event == IF d.data > 0 THEN "data" \o ToString(d.data)
                 ELSE IF d.ended THEN "end" ELSE "none"
    IN IF d.bad THEN Result(Fail(st, 400), "failed")
       ELSE Result(Take(after, d.consumed), ReceiveResult(d.consumed, event))

\* The `discard` phase reads the rest of a body the response did not wait for, and reports none
\* of it. The body ends within `discard_left` bytes, or the connection closes (RFC 9112 §9.3,
\* decision 160).
ReadDiscard(st, input) ==
    LET allowedBytes == Min(Bytes(input), st.discardLeft)
        allowed == Within(input, allowedBytes)
        closed == Result([st EXCEPT !.closeAfter = TRUE, !.phase = "closed"],
                         ReceiveResult(0, "none"))
        d == IF st.rkind = "chunked" THEN Decode(allowed, st.cstate, 0)
             ELSE LET taken == Min(st.rleft, Len(allowed))
                  IN [consumed |-> taken, data |-> 0, ended |-> taken = st.rleft, bad |-> FALSE,
                      state |-> st.cstate, sc |-> 0]
        read == [st EXCEPT !.cstate = d.state, !.scanned = d.sc,
                           !.rleft = IF st.rkind = "fixed" THEN @ - d.consumed ELSE @,
                           !.discardLeft = @ - d.consumed,
                           !.rkind = IF d.ended THEN "none" ELSE @]
        after == IF d.ended
                 THEN [read EXCEPT !.answered = FALSE,
                                   !.phase = IF st.closeAfter THEN "closed" ELSE "head"]
                 ELSE IF d.consumed = 0 /\ allowedBytes < Bytes(input)
                 THEN [read EXCEPT !.closeAfter = TRUE, !.phase = "closed"]
                 ELSE read
    IN \* The search for a line's end read `scanned` bytes while the program read the body. A
       \* bound under them cannot hold the body's end, so the connection closes.
       IF st.rkind = "chunked" /\ st.scanned > allowedBytes
       THEN (IF Mutant = "discard_under_search" THEN Result(Halt(st), "halt") ELSE closed)
       ELSE IF d.bad THEN Result(Fail(st, 0), "failed")
       ELSE Result(Take(after, d.consumed), ReceiveResult(d.consumed, "none"))

\* `receive` with the tokens the program holds: those it held, one more, or all the peer sent.
\* A count of 0 with no event means the connection needs more bytes, or reads none now.
Receive(st0, more) ==
    LET held == CASE more = "held" -> st0.delivered
                  [] more = "one" -> Min(st0.delivered + 1, Len(st0.wire))
                  [] more = "all" -> Len(st0.wire)
        st == [st0 EXCEPT !.delivered = held]
        input == SubSeq(st.wire, 1, held)
    IN IF st.endUnreported THEN Result([st EXCEPT !.endUnreported = FALSE], ReceiveResult(0, "end"))
       ELSE CASE st.phase \in {"closed", "waiting"} -> Result(st, ReceiveResult(0, "none"))
              [] st.phase = "tunnel" ->
                   \* RFC 9112 §6.3 rule 2 and RFC 9110 §15.2.2: every byte of a tunnel is the
                   \* application's, a later request head of the peer too.
                   IF input = <<>> THEN Result(st, ReceiveResult(0, "none"))
                   ELSE Result(Take(st, held), ReceiveResult(held, "tunnel" \o ToString(held)))
              [] st.phase = "head" -> ReadHead(st, input)
              [] st.phase = "body" ->
                   IF st.rkind = "fixed" THEN ReadFixed(st, input) ELSE ReadChunked(st, input)
              [] st.phase = "discard" -> ReadDiscard(st, input)

\* `transport_closed`: nothing more is read, and the server has no error response to send, since no
\* transport is left to write it on. RFC 9112 §8: a request whose body had not all arrived is
\* incomplete.
TransportClosed(st) ==
    Result([st EXCEPT !.phase = "closed", !.shut = TRUE, !.rkind = "none", !.rleft = 0,
                      !.cstate = "size_line", !.scanned = 0, !.reply = 0],
           IF st.phase = "body" THEN "incomplete" ELSE "whole")

===============================================================================
