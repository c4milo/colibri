------------------------- MODULE H11ServerCallsTrace --------------------------
\* The model's walks for the replay (src/sim/h11_calls_replay.zig). TLC's simulation mode takes
\* seeded random walks through the model, and `Emit` writes each state as the replay reads it.
\* `event` is the step that led to the state, which the replay applies to a real connection, and
\* `result` is the result class that the call must return.
\*
\* TLC takes each next state of a state with equal chance. A walk takes two states for each
\* step: the first draws the step's kind from `Slots`, so a kind with many values is not drawn
\* more often for them, and a number `draw`. The second draws the step among that kind's.
EXTENDS H11ServerCalls

VARIABLES event, result, turn, draw, step

Flag(b, c) == IF b THEN c ELSE "-"

EventToken(st, e) ==
    CASE e.kind = "peer" ->
            \* "G" for bytes that are no head, and "g" for the lone LF in a chunked body.
            "peer:" \o (IF e.unit = "garbage" THEN UnitTokens(st, e.unit)[1] ELSE e.unit)
      [] e.kind = "receive" -> "receive:" \o e.more
      [] e.kind = "response" ->
            "response:" \o ToString(e.status) \o ":" \o e.framing \o
            (IF e.framing = "fixed" THEN ToString(e.len) ELSE "") \o ":" \o Flag(e.close, "c") \o
            \* The value `request_body` holds when the call is made.
            ":" \o Flag(WithField(st, e).keep, "k") \o ":" \o e.room
      [] e.kind \in {"interim", "pending"} -> e.kind \o ":" \o e.room
      \* "n" for a 101 whose field lines name the websocket upgrade.
      [] e.kind = "upgrade" -> "upgrade:" \o Flag(e.named, "n") \o ":" \o e.room
      [] e.kind \in {"badstatus", "closed"} -> e.kind
      [] e.kind \in {"body", "chunkhead"} -> e.kind \o ":" \o ToString(e.len) \o ":" \o e.room
      [] e.kind = "count" -> "count:" \o ToString(e.len)
      [] e.kind = "end" -> "end:" \o Flag(e.trailers, "t") \o ":" \o e.room
      [] e.kind = "fail" -> "fail:" \o ToString(e.status)

\* The state: the phase, the flags, the status of the unsent error response, the writer, the reader,
\* the bytes the `discard` phase may still read, and the tokens on the wire with those the program
\* holds.
Line(st) ==
    st.phase \o " " \o Flag(st.endUnreported, "E") \o Flag(st.closeAfter, "C") \o
    Flag(st.answered, "A") \o Flag(st.responded, "R") \o Flag(st.failed, "F") \o
    " p" \o ToString(st.reply) \o
    " w" \o st.wkind \o "/" \o ToString(st.wleft) \o "/" \o Flag(st.wcrlf, "c") \o
    " r" \o st.rkind \o "/" \o ToString(st.rleft) \o "/" \o st.cstate \o "/" \o
    ToString(st.scanned) \o
    " d" \o ToString(st.discardLeft) \o
    " q" \o ToString(Len(st.wire)) \o "/" \o ToString(st.delivered)

\* The kinds a walk draws its steps from, each as often as it is listed.
Slots ==
    <<"peer", "peer", "peer", "peer", "peer", "peer", "peer", "peer", "peer", "peer",
      "receive", "receive", "receive", "receive", "receive", "receive", "receive", "receive",
      "receive", "receive", "response", "response", "response", "response", "response",
      "body", "body", "body", "count", "count", "chunkhead", "chunkhead",
      "end", "end", "end", "end", "small", "pending", "pending", "tight", "tight", "tight",
      "ending">>

\* "tight" is each call with an output buffer of no bytes, "small" each response that is no
\* final one, and "ending" each step that ends what the connection does: the transport's end, a
\* failure the program reports, and bytes of the peer that are no message.
KindOf(e) ==
    CASE e.kind \in {"closed", "fail"} \/ (e.kind = "peer" /\ e.unit = "garbage") -> "ending"
      [] "room" \in DOMAIN e /\ e.room = "zero" -> "tight"
      [] e.kind \in {"interim", "upgrade", "badstatus"} -> "small"
      [] OTHER -> e.kind

\* A walk that draws each step with equal chance spends most of its steps on calls that are
\* refused, and ends early. So three draws of `DrawMax` take a step that changes the state,
\* where the kind has one, and no step that ends what the connection does. The last draw takes
\* any step of the kind.
DrawMax == 4
Changes(st, e) == Step(st, e).t # st
Choices(st, kind, number) ==
    LET all == {e \in Events(st) : KindOf(e) = kind}
        changing == {e \in all : Changes(st, e)}
    IN IF number < DrawMax /\ changing # {} THEN changing ELSE all

TraceInit == Init /\ event = "init" /\ result = "-" /\ turn = 0 /\ draw = 0 /\ step = 0

\* Writes the state the walk is in. TLC's simulation evaluates the next-state relation once for
\* each state a walk takes. A walk's first line names the connection's `discard_len_max`.
Emit ==
    /\ step = 0 => PrintT("config " \o ToString(s.discardMax))
    /\ PrintT(ToString(step) \o " " \o event \o " " \o result \o " | " \o Line(s))

TraceNext ==
    \/ /\ turn = 0
       /\ Emit
       \* The bound `kinds` makes TLC compute the set once for a state.
       /\ \E kinds \in {{KindOf(e) : e \in Events(s)}} :
             \E i \in 1..Len(Slots), d \in 1..DrawMax :
                /\ Slots[i] \in kinds
                /\ Slots[i] = "ending" => d = DrawMax
                /\ turn' = i
                /\ draw' = d
       /\ UNCHANGED <<s, event, result, step>>
    \/ /\ turn > 0
       /\ \E choices \in {Choices(s, Slots[turn], draw)} :
             \E e \in choices :
                \E next \in {Step(s, e)} :
                   s' = next.t /\ event' = EventToken(s, e) /\ result' = next.r
       /\ turn' = 0
       /\ draw' = 0
       /\ step' = step + 1

===============================================================================
