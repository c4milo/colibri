--------------------------- MODULE ServerDeadlines ---------------------------
(***************************************************************************)
(* Decision 110's deadlines at one server connection over h2 in cleartext  *)
(* (src/server/connection/), and its rule 2: a deadline runs only while    *)
(* colibri waits on the peer                                               *)
(* (https://github.com/c4milo/colibri/issues/86). An honest client makes   *)
(* requests one stream at a time, or several at once with Pipelining, and  *)
(* an application answers each one.                                        *)
(*                                                                         *)
(* A deadline measures time, and this model has none. So it checks when    *)
(* each deadline's clock runs, as colibri's code starts, pauses and stops  *)
(* it, against what the peer must do for the clock to stop. The steps are  *)
(* of three kinds:                                                         *)
(*   - colibri's own, which take no time: it writes its queued replies     *)
(*     into its output, its caller's socket takes a frame from the output, *)
(*     and it takes the content write_body offers;                         *)
(*   - the peer's and the network's: a frame arrives at colibri, which     *)
(*     reads it, and the client reads, sends or opens a request;           *)
(*   - the application's: it answers a request, and offers the content of  *)
(*     the answer ProduceStep bytes at a time.                            *)
(* A state in which colibri can take no step of its own is Quiescent, and  *)
(* rule 2 is checked there: in any other state, colibri acts before any    *)
(* time passes.                                                            *)
(*                                                                         *)
(* Rule 2 becomes one invariant for each deadline a peer can hold up. TLC  *)
(* finds all four holding under colibri's rules, and each of the earlier   *)
(* rules breaking one of them:                                             *)
(*   - IdleWaitsOnPeer: the idle deadline runs only when colibri's output  *)
(*     holds none of the last response. Before 6639950 it started when the *)
(*     response was written, so the peer's reading of the response counted *)
(*     against it as well as against the send deadline (idle_at_write).    *)
(*   - SettingsWaitsOnPeer: the SETTINGS deadline does not run while the   *)
(*     next frame colibri reads is DATA, which the body deadline judges.   *)
(*     A client may send DATA before it reads colibri's SETTINGS, and its  *)
(*     acknowledgment then follows that DATA (settings_no_pause, before    *)
(*     decision 110 was amended).                                          *)
(*   - SendWaitsOnPeer: a stream's send deadline runs only while the       *)
(*     client holds credit that reaches its threshold, so it will open the *)
(*     window that holds the stream. The floor on a DATA frame once held a *)
(*     stream whose peer never had credit (floor_small_window), and then   *)
(*     one whose peer gives credit back only for nearly its whole window   *)
(*     (floor_any_update, https://github.com/c4milo/colibri/issues/90). It *)
(*     now applies only once the client has sent a small increment         *)
(*     (late_update).                                                      *)
(*   - BodyWaitsOnPeer: a body's deadline does not run while the client's  *)
(*     window is spent and the WINDOW_UPDATE that reopens it waits in      *)
(*     colibri's output, which the send deadline already judges the peer   *)
(*     on. The rate once ran then (body_update_held,                       *)
(*     https://github.com/c4milo/colibri/issues/89), and now waits while   *)
(*     colibri holds a WINDOW_UPDATE (upload_update_held).                 *)
(*                                                                         *)
(* The model counts bytes as colibri does, so that a run of colibri's h2   *)
(* client and server can be checked against it state for state: each frame *)
(* is HeaderLen bytes and its payload, colibri's output holds OutputLen    *)
(* bytes and each direction ChannelLen, and a DATA frame is as long as the *)
(* windows, the floor, FrameMax and the room allow, as                     *)
(* connection_send_window.zig's sendable has it. colibri sends its replies *)
(* in the order connection_reply.zig queues them: SETTINGS                 *)
(* acknowledgments, one increment for the connection, then the streams' in *)
(* order. The client is colibri's h2 too, and queues its replies the same  *)
(* way.                                                                    *)
(*                                                                         *)
(* With Grow, each side's receive windows grow (decision 179): the         *)
(* WINDOW_UPDATE of a window is due once its credit reaches its size over  *)
(* CreditFraction, and once that side knows its round trip, the            *)
(* WINDOW_UPDATE may also double the window, up to GrowMax. colibri knows  *)
(* its round trip once the client acknowledged its SETTINGS, and the       *)
(* client once colibri acknowledged the client's. Whether a window doubles *)
(* depends on the time since its last credit, which the model leaves free. *)
(*                                                                         *)
(* colibri opens its connection window to ConnectionOpen, and the client   *)
(* to PeerConnectionOpen, each with a WINDOW_UPDATE that follows its       *)
(* preface (decision 179 as amended). With Widens, a route opens a         *)
(* stream's window to its request's body, up to GrowMax, once the head     *)
(* arrived and before the body ended, as a route that accepts a body does  *)
(* through expect_body.                                                    *)
(*                                                                         *)
(* Left out: TLS, h11, the head, first-request and drain deadlines, which  *)
(* no honest peer holds up; the caps on a body and on a connection's       *)
(* bodies together, which follow the same clocks; h2's stop on a full      *)
(* queue of replies, which spec/tla/h2_flow_control covers; and the        *)
(* frames the kernel holds, since colibri cannot see them. The client      *)
(* knows colibri's SETTINGS_INITIAL_WINDOW_SIZE from the start, since      *)
(* colibri advertises the default. colibri holds the default,              *)
(* DefaultWindow, for the client's until it reads the client's preface,    *)
(* which carries the client's SETTINGS before any stream opens.            *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
    StreamCount,        \* the streams the client opens, one after another
    RequestBody,        \* the bytes of DATA each request carries
    ResponseBody,       \* the bytes of DATA each response carries
    ProduceStep,        \* the bytes the application offers write_body at once
    ConnectionWindow,   \* the initial connection window, in both directions (§6.9.2)
    LocalWindow,        \* the SETTINGS_INITIAL_WINDOW_SIZE colibri advertises
    LocalThreshold,     \* the credit colibri gathers before a WINDOW_UPDATE is due
    PeerWindow,         \* the SETTINGS_INITIAL_WINDOW_SIZE the client advertises
    PeerThreshold,      \* the credit the client gathers before it sends a WINDOW_UPDATE
    Floor,              \* data_frame_len_min
    FrameMax,           \* the longest payload one DATA frame carries (§4.2)
    HeaderLen,          \* the bytes of a frame's header (§4.1)
    SettingsLen,        \* the payload bytes of colibri's SETTINGS
    UpdateLen,          \* the payload bytes of a WINDOW_UPDATE (§6.9)
    PrefaceLen,         \* the bytes of the client's preface and its SETTINGS (§3.4)
    RequestHeadLen,     \* the payload bytes of a request's HEADERS
    ResponseHeadLen,    \* the payload bytes of a response's HEADERS
    OutputLen,          \* the bytes colibri's output holds
    ChannelLen,         \* the bytes in flight toward one endpoint at once
    Pipelining,         \* whether the client opens a stream before it has read the last response
    MaximalUploads,     \* whether the client's DATA frames are as long as it can send
    IdleAfterOutput,    \* whether the idle deadline starts once the output is empty (6639950)
    SettingsPause,      \* whether the SETTINGS deadline pauses while a body waits (decision 110)
    FloorOnlyAbove,     \* whether the floor applies only while PeerWindow is at least Floor
    FloorAfterSmall,    \* whether it applies only once the client sent an increment below Floor
    BodyPauseForUpdate, \* whether a body's rate waits while colibri holds a WINDOW_UPDATE
    Grow,               \* whether each side's receive windows grow (decision 179)
    GrowMax,            \* the largest a window grows to (window_grown_max)
    CreditFraction,     \* a window's WINDOW_UPDATE is due at its size over this
                        \* (window_credit_fraction)
    ConnectionOpen,     \* the connection window colibri opens to after its preface
    PeerConnectionOpen, \* the connection window the client opens to after its preface
    Widens,             \* whether a route opens a stream's window to its body (expect_body)
    DefaultWindow       \* SETTINGS_INITIAL_WINDOW_SIZE's default (§6.5.2), before SETTINGS arrive

(* A client's streams take odd identifiers, in the order it opens them     *)
(* (§5.1.1).                                                               *)
Streams == [i \in 1..StreamCount |-> 2 * i - 1]
StreamIds == {Streams[i] : i \in 1..StreamCount}
Connection == 0         \* the stream identifier of the connection's own frames (§6.9)

ASSUME /\ StreamCount \in Nat \ {0}
       /\ {RequestBody, ResponseBody, HeaderLen, SettingsLen, UpdateLen, RequestHeadLen,
           ResponseHeadLen} \subseteq Nat
       /\ {ProduceStep, ConnectionWindow, LocalWindow, LocalThreshold, PeerWindow, PeerThreshold,
           Floor, FrameMax, PrefaceLen, OutputLen, ChannelLen} \subseteq Nat \ {0}
       /\ LocalThreshold <= LocalWindow /\ PeerThreshold <= PeerWindow
       /\ {Pipelining, MaximalUploads, IdleAfterOutput, SettingsPause, FloorOnlyAbove,
           FloorAfterSmall, BodyPauseForUpdate, Grow} \subseteq BOOLEAN
       /\ GrowMax \in Nat /\ CreditFraction \in Nat \ {0, 1}
       /\ ConnectionOpen \in Nat /\ ConnectionOpen >= ConnectionWindow
       /\ PeerConnectionOpen \in Nat /\ PeerConnectionOpen >= ConnectionWindow
       /\ Widens \in BOOLEAN /\ DefaultWindow \in Nat \ {0}
       /\ Widens => GrowMax >= LocalWindow
       \* The WINDOW_UPDATE of a window that grows is due at its size over CreditFraction, so the
       \* thresholds at the initial windows are those sizes over it.
       /\ Grow => /\ LocalThreshold = LocalWindow \div CreditFraction
                  /\ PeerThreshold = PeerWindow \div CreditFraction
                  /\ ConnectionOpen <= GrowMax /\ PeerConnectionOpen <= GrowMax
                  /\ LocalWindow <= GrowMax /\ PeerWindow <= GrowMax

Min(a, b) == IF a < b THEN a ELSE b

(* Whether credit of count bytes on a window of size makes a WINDOW_UPDATE *)
(* due: at the window's part with Grow (window_receiver.zig's credit_due), *)
(* and at the fixed threshold without.                                     *)
Due(count, size, threshold) ==
    count >= (IF Grow THEN size \div CreditFraction ELSE threshold)

(* The growths a window of size may take when a WINDOW_UPDATE is due on it *)
(* and its side knows the round trip: none, or what doubles it up to       *)
(* GrowMax (window_receiver.zig's tune).                                   *)
Growths(grows, size) ==
    IF Grow /\ grows /\ size < GrowMax THEN {0, Min(size, GrowMax - size)} ELSE {0}

(* One frame. Every frame carries every field, so any two compare: len is  *)
(* its payload's bytes, and value a WINDOW_UPDATE's increment. PREFACE is *)
(* the client's connection preface and its SETTINGS, which are no one      *)
(* frame.                                                                  *)
Frame(type, stream, len, end, value) ==
    [type |-> type, stream |-> stream, len |-> len, end |-> end, value |-> value]

Octets(f) == IF f.type = "PREFACE" THEN PrefaceLen ELSE HeaderLen + f.len

(* The WINDOW_UPDATE that opens a side's connection window to open after  *)
(* its preface, or none when open is the initial window (RFC 9113 §6.9.2:  *)
(* only a WINDOW_UPDATE on stream 0 changes the connection's).            *)
OpeningFrames(open) ==
    IF open > ConnectionWindow
    THEN <<Frame("WINDOW_UPDATE", Connection, UpdateLen, FALSE, open - ConnectionWindow)>>
    ELSE <<>>

(* The size a route opens a stream's window to, with Widens.              *)
WidenTarget == Min(RequestBody, GrowMax)

Used(frames) ==
    LET sum[i \in 0..Len(frames)] == IF i = 0 THEN 0 ELSE sum[i - 1] + Octets(frames[i])
    IN sum[Len(frames)]

(* A queue of replies with the unsent WINDOW_UPDATE frames on s dropped    *)
(* (connection_reply.zig's drop_window_updates).                           *)
DropStream(queue, s) == SelectSeq(queue, LAMBDA reply : reply[1] # s)

Parts == {"none", "head", "ended"}

VARIABLES
    \* colibri
    reqRead,            \* reqRead[s]: what colibri has read of request s
    resp,               \* resp[s]: what colibri has written of the response to s
    respWritten,        \* respWritten[s]: the response's bytes colibri has written
    produced,           \* produced[s]: the response's bytes the application has offered in all
    sendWindow,         \* sendWindow[s]: colibri's credit on s, which the client advertised
    sendConnection,     \* colibri's credit on the connection
    released,           \* released[s]: credit colibri gathered on s that is not due yet
    releasedConnection, \* the same for the connection
    acksUnsent,           \* the acknowledgments of the client's SETTINGS colibri has not sent
    connectionIncrementUnsent,     \* the connection increment colibri has not sent, 0 for none
    streamIncrementsUnsent,         \* the stream increments colibri has not sent, oldest first, as
                        \* <<s, n>>
    out,                \* the frames colibri's output holds, oldest first
    firstRequestRead,   \* whether a whole request head has arrived
    idleStarted,        \* whether the idle deadline's clock has started
    settingsAcked,      \* whether the client acknowledged colibri's SETTINGS
    smallIncrement,     \* whether the client sent a WINDOW_UPDATE with an increment below Floor
    size,               \* size[s]: the receive window colibri advertises on s (decision 179)
    sizeConnection,     \* the same for the connection
    \* the network
    toClient,           \* the frames the caller's socket took, which the client has not read
    toServer,           \* the frames the client sent, which have not arrived at colibri
    \* the client
    cliReq,             \* cliReq[s]: what the client has sent of request s
    cliSent,            \* cliSent[s]: the request's bytes the client has sent
    cliWindow,          \* cliWindow[s]: the client's credit on s, which colibri advertised
    cliConnection,      \* the client's credit on the connection
    cliResp,            \* cliResp[s]: what the client has read of the response to s
    cliReleased,        \* cliReleased[s]: credit the client gathered on s and has not returned
    cliReleasedConnection,
    cliAcksUnsent,        \* the acknowledgments of colibri's SETTINGS the client has not sent
    cliConnectionIncrementUnsent,  \* the connection increment the client has not sent, 0 for none
    cliStreamIncrementsUnsent,      \* the stream increments the client has not sent, oldest first
    cliSize,            \* cliSize[s]: the receive window the client advertises on s
    cliSizeConnection,  \* the same for the connection
    cliMeasured         \* whether colibri acknowledged the client's SETTINGS, which times its
                        \* round trip

colibri == <<reqRead, resp, respWritten, produced, sendWindow, sendConnection, released,
             releasedConnection, acksUnsent, connectionIncrementUnsent, streamIncrementsUnsent, out, firstRequestRead,
             idleStarted, settingsAcked, smallIncrement, size, sizeConnection>>
client == <<cliReq, cliSent, cliWindow, cliConnection, cliResp, cliReleased,
            cliReleasedConnection, cliAcksUnsent, cliConnectionIncrementUnsent, cliStreamIncrementsUnsent, cliSize,
            cliSizeConnection, cliMeasured>>
colibriSizes == <<size, sizeConnection>>
clientSizes == <<cliSize, cliSizeConnection, cliMeasured>>
vars == <<colibri, toClient, toServer, client>>

TypeOK ==
    /\ reqRead \in [StreamIds -> Parts] /\ resp \in [StreamIds -> Parts]
    /\ respWritten \in [StreamIds -> 0..ResponseBody] /\ produced \in [StreamIds -> 0..ResponseBody]
    /\ sendWindow \in [StreamIds -> Int] /\ sendConnection \in Int
    /\ firstRequestRead \in BOOLEAN /\ idleStarted \in BOOLEAN /\ settingsAcked \in BOOLEAN
    /\ smallIncrement \in BOOLEAN
    /\ Used(out) <= OutputLen /\ Used(toClient) <= ChannelLen /\ Used(toServer) <= ChannelLen
    /\ cliReq \in [StreamIds -> Parts] /\ cliSent \in [StreamIds -> 0..RequestBody]
    /\ cliResp \in [StreamIds -> Parts]
    /\ size \in [StreamIds -> Nat] /\ sizeConnection \in Nat
    /\ cliSize \in [StreamIds -> Nat] /\ cliSizeConnection \in Nat /\ cliMeasured \in BOOLEAN

Init ==
    /\ reqRead = [s \in StreamIds |-> "none"]
    /\ resp = [s \in StreamIds |-> "none"]
    /\ respWritten = [s \in StreamIds |-> 0]
    /\ produced = [s \in StreamIds |-> 0]
    /\ sendWindow = [s \in StreamIds |-> DefaultWindow]
    /\ sendConnection = ConnectionWindow
    /\ released = [s \in StreamIds |-> 0]
    /\ releasedConnection = 0
    /\ acksUnsent = 0
    /\ connectionIncrementUnsent = 0
    /\ streamIncrementsUnsent = <<>>
    \* RFC 9113 §3.4: the server's connection preface is its SETTINGS, the first frame it sends.
    /\ out = <<Frame("SETTINGS", Connection, SettingsLen, FALSE, 0)>>
             \o OpeningFrames(ConnectionOpen)
    /\ firstRequestRead = FALSE
    /\ idleStarted = FALSE
    /\ settingsAcked = FALSE
    /\ smallIncrement = FALSE
    /\ size = [s \in StreamIds |-> LocalWindow]
    /\ sizeConnection = ConnectionOpen
    /\ toClient = <<>>
    /\ toServer = <<Frame("PREFACE", Connection, 0, FALSE, 0)>> \o OpeningFrames(PeerConnectionOpen)
    /\ cliReq = [s \in StreamIds |-> "none"]
    /\ cliSent = [s \in StreamIds |-> 0]
    /\ cliWindow = [s \in StreamIds |-> LocalWindow]
    /\ cliConnection = ConnectionWindow
    /\ cliResp = [s \in StreamIds |-> "none"]
    /\ cliReleased = [s \in StreamIds |-> 0]
    /\ cliReleasedConnection = 0
    /\ cliAcksUnsent = 0
    /\ cliConnectionIncrementUnsent = 0
    /\ cliStreamIncrementsUnsent = <<>>
    /\ cliSize = [s \in StreamIds |-> PeerWindow]
    /\ cliSizeConnection = PeerConnectionOpen
    /\ cliMeasured = FALSE

-----------------------------------------------------------------------------
(* What colibri knows and does.                                            *)

(* A stream colibri's h2 has closed: both sides ended it (§5.1).          *)
Closed(s) == reqRead[s] = "ended" /\ resp[s] = "ended"

(* A stream colibri's h2 counts as active: the request began and the       *)
(* stream has not closed.                                                  *)
Active(s) == reqRead[s] # "none" /\ ~Closed(s)

(* connection_deadline.zig's wait_h2: idle once a request has arrived and  *)
(* no stream is active.                                                    *)
IdleWait == firstRequestRead /\ \A s \in StreamIds : ~Active(s)

(* The idle clock starts at the first of colibri's calls that sees the     *)
(* connection idle, once the output is empty with IdleAfterOutput, and     *)
(* stops when a stream opens. Frames colibri writes later do not stop it.  *)
ObserveIdle ==
    idleStarted' = (IdleWait' /\ (idleStarted \/ ~IdleAfterOutput \/ out' = <<>>))

(* A body colibri waits for: its head arrived and its end has not.         *)
BodyWaits(s) == reqRead[s] = "head"
BodiesWait == \E s \in StreamIds : BodyWaits(s)

(* The bytes write_body has offered on s that colibri has not taken.      *)
Ready(s) == produced[s] - respWritten[s]

Window(s) == Min(sendWindow[s], sendConnection)
OutputRoom == OutputLen - Used(out)

(* connection_send_window.zig's sendable: what fits both windows, but      *)
(* nothing when the windows are below the floor and do not take it all,   *)
(* once the client has sent a small increment (decision 110 as amended).   *)
FloorApplies == (~FloorOnlyAbove \/ PeerWindow >= Floor) /\ (~FloorAfterSmall \/ smallIncrement)
Sendable(s) ==
    IF Window(s) >= Ready(s) THEN Ready(s)
    ELSE IF FloorApplies /\ Window(s) < Floor THEN 0
    ELSE Window(s)

(* The DATA frame colibri writes next on s: what Sendable lets through, cut *)
(* at the frame size and at the room the output has left.                 *)
DataLen(s) == Min(Min(Sendable(s), FrameMax), OutputRoom - HeaderLen)

(* A stream a window holds: content waits and the windows take none of it  *)
(* (connection_sends.zig's entries).                                       *)
Held(s) == resp[s] = "head" /\ Ready(s) > 0 /\ Sendable(s) = 0
HeldByConnection(s) == sendConnection < sendWindow[s]

(* The replies colibri has not sent, in connection_reply.zig's order.      *)
HasUnsentReplies == acksUnsent > 0 \/ connectionIncrementUnsent > 0 \/ streamIncrementsUnsent # <<>>
NextUnsentReply ==
    CASE acksUnsent > 0 -> Frame("SETTINGS_ACK", Connection, 0, FALSE, 0)
      [] acksUnsent = 0 /\ connectionIncrementUnsent > 0 ->
            Frame("WINDOW_UPDATE", Connection, UpdateLen, FALSE, connectionIncrementUnsent)
      [] acksUnsent = 0 /\ connectionIncrementUnsent = 0 /\ streamIncrementsUnsent # <<>> ->
            Frame("WINDOW_UPDATE", Head(streamIncrementsUnsent)[1], UpdateLen, FALSE, Head(streamIncrementsUnsent)[2])

(* colibri writes the oldest reply it has not sent into its output.        *)
Flush ==
    /\ HasUnsentReplies /\ Octets(NextUnsentReply) <= OutputRoom
    /\ out' = Append(out, NextUnsentReply)
    /\ acksUnsent' = IF acksUnsent > 0 THEN acksUnsent - 1 ELSE 0
    /\ connectionIncrementUnsent' = IF acksUnsent = 0 THEN 0 ELSE connectionIncrementUnsent
    /\ streamIncrementsUnsent' = IF acksUnsent = 0 /\ connectionIncrementUnsent = 0 THEN Tail(streamIncrementsUnsent) ELSE streamIncrementsUnsent
    /\ UNCHANGED <<reqRead, resp, respWritten, produced, sendWindow, sendConnection, released,
                   releasedConnection, firstRequestRead, settingsAcked, smallIncrement, toClient,
                   toServer, size, sizeConnection>>
    /\ UNCHANGED client
    /\ ObserveIdle

(* The caller's socket takes the oldest frame colibri's output holds.      *)
Send ==
    /\ out # <<>> /\ Used(toClient) + Octets(Head(out)) <= ChannelLen
    /\ toClient' = Append(toClient, Head(out))
    /\ out' = Tail(out)
    /\ UNCHANGED <<reqRead, resp, respWritten, produced, sendWindow, sendConnection, released,
                   releasedConnection, acksUnsent, connectionIncrementUnsent, streamIncrementsUnsent, firstRequestRead,
                   settingsAcked, smallIncrement, toServer, size, sizeConnection>>
    /\ UNCHANGED client
    /\ ObserveIdle

(* colibri takes what write_body offered on s as one DATA frame, the last  *)
(* one ending the stream.                                                  *)
WriteData(s) ==
    LET taken == DataLen(s)
        end == respWritten[s] + taken = ResponseBody
    IN /\ resp[s] = "head" /\ taken > 0
       /\ out' = Append(out, Frame("DATA", s, taken, end, 0))
       /\ respWritten' = [respWritten EXCEPT ![s] = @ + taken]
       /\ sendWindow' = [sendWindow EXCEPT ![s] = @ - taken]
       /\ sendConnection' = sendConnection - taken
       /\ resp' = [resp EXCEPT ![s] = IF end THEN "ended" ELSE @]
       /\ UNCHANGED <<reqRead, produced, released, releasedConnection, acksUnsent, connectionIncrementUnsent,
                      streamIncrementsUnsent, firstRequestRead, settingsAcked, smallIncrement, toClient,
                      toServer, size, sizeConnection>>
       /\ UNCHANGED client
       /\ ObserveIdle

ColibriStep == Flush \/ Send \/ \E s \in StreamIds : WriteData(s)
Quiescent == ~ENABLED ColibriStep

-----------------------------------------------------------------------------
(* A frame arrives at colibri, which reads it.                             *)

(* DATA: the credit goes back at once, and colibri queues a WINDOW_UPDATE  *)
(* once it is due (window.Receiver), which may also grow the window once   *)
(* colibri knows its round trip. colibri queues no more credit on a stream *)
(* the client ended (connection_reply.zig's drop_window_updates).          *)
ArriveData(f) ==
    LET s == f.stream
        streamUpdateDue == Due(released[s] + f.len, size[s], LocalThreshold) /\ ~f.end
        connectionUpdateDue == Due(releasedConnection + f.len, sizeConnection, LocalThreshold)
        kept == IF f.end THEN DropStream(streamIncrementsUnsent, s) ELSE streamIncrementsUnsent
    IN \E g \in Growths(settingsAcked /\ streamUpdateDue, size[s]),
          cg \in Growths(settingsAcked /\ connectionUpdateDue, sizeConnection) :
       /\ released' = [released EXCEPT ![s] = IF streamUpdateDue \/ f.end THEN 0 ELSE @ + f.len]
       /\ releasedConnection' = IF connectionUpdateDue THEN 0 ELSE releasedConnection + f.len
       /\ connectionIncrementUnsent' = IF connectionUpdateDue THEN connectionIncrementUnsent + releasedConnection + f.len + cg
                            ELSE connectionIncrementUnsent
       /\ streamIncrementsUnsent' = IF streamUpdateDue THEN Append(kept, <<s, released[s] + f.len + g>>) ELSE kept
       /\ size' = [size EXCEPT ![s] = @ + g]
       /\ sizeConnection' = sizeConnection + cg
       /\ reqRead' = [reqRead EXCEPT ![s] = IF f.end THEN "ended" ELSE @]
       /\ UNCHANGED <<acksUnsent, firstRequestRead, settingsAcked, sendWindow, sendConnection,
                      smallIncrement>>

(* WINDOW_UPDATE: the increment opens the window it names. colibri         *)
(* discards one on a stream it has closed (stream_receive.zig's            *)
(* in_closed_by_end_stream), and notes no small increment from it.         *)
ArriveUpdate(f) ==
    LET ignored == f.stream # Connection /\ Closed(f.stream)
    IN /\ sendConnection' = IF f.stream = Connection THEN sendConnection + f.value
                            ELSE sendConnection
       \* RFC 9113 §6.9: a WINDOW_UPDATE on a closed stream is no error. §5.1: nothing but
       \* PRIORITY goes out on a closed stream, so the increment opens nothing.
       /\ sendWindow' = IF f.stream = Connection \/ ignored THEN sendWindow
                        ELSE [sendWindow EXCEPT ![f.stream] = @ + f.value]
       \* RFC 9113 §10.5: tiny increments can make a sender write many DATA frames. Decision
       \* 110 answers with the floor, which applies once an increment below Floor arrives.
       /\ smallIncrement' = (smallIncrement \/ (f.value < Floor /\ ~ignored))
       /\ UNCHANGED <<reqRead, released, releasedConnection, acksUnsent, connectionIncrementUnsent,
                      streamIncrementsUnsent, firstRequestRead, settingsAcked, size, sizeConnection>>

Arrive ==
    /\ toServer # <<>>
    /\ LET f == Head(toServer)
       IN /\ toServer' = Tail(toServer)
          /\ CASE f.type = "PREFACE" ->
                    \* RFC 9113 §6.5.3: colibri applies the client's SETTINGS and acknowledges
                    \* them. No stream is open, so every stream starts at PeerWindow (§6.9.2).
                    /\ acksUnsent' = acksUnsent + 1
                    /\ sendWindow' = [s \in StreamIds |-> PeerWindow]
                    /\ UNCHANGED <<reqRead, released, releasedConnection, connectionIncrementUnsent,
                                   streamIncrementsUnsent, firstRequestRead, settingsAcked,
                                   sendConnection, smallIncrement, size, sizeConnection>>
               [] f.type = "HEADERS" ->
                    /\ reqRead' = [reqRead EXCEPT ![f.stream] = IF f.end THEN "ended" ELSE "head"]
                    /\ firstRequestRead' = TRUE
                    /\ UNCHANGED <<released, releasedConnection, acksUnsent, connectionIncrementUnsent,
                                   streamIncrementsUnsent, settingsAcked, sendWindow, sendConnection,
                                   smallIncrement, size, sizeConnection>>
               [] f.type = "DATA" -> ArriveData(f)
               [] f.type = "SETTINGS_ACK" ->
                    /\ settingsAcked' = TRUE
                    /\ UNCHANGED <<reqRead, released, releasedConnection, acksUnsent,
                                   connectionIncrementUnsent, streamIncrementsUnsent, firstRequestRead, sendWindow,
                                   sendConnection, smallIncrement, size, sizeConnection>>
               [] f.type = "WINDOW_UPDATE" -> ArriveUpdate(f)
    /\ out' = out
    /\ UNCHANGED <<resp, respWritten, produced, toClient>>
    /\ UNCHANGED client
    /\ ObserveIdle

-----------------------------------------------------------------------------
(* The application.                                                        *)

(* It answers a request whose head arrived with the response's HEADERS.    *)
Respond(s) ==
    LET end == ResponseBody = 0
    IN /\ reqRead[s] # "none" /\ resp[s] = "none" /\ HeaderLen + ResponseHeadLen <= OutputRoom
       /\ out' = Append(out, Frame("HEADERS", s, ResponseHeadLen, end, 0))
       /\ resp' = [resp EXCEPT ![s] = IF end THEN "ended" ELSE "head"]
       /\ UNCHANGED <<reqRead, respWritten, produced, sendWindow, sendConnection, released,
                      releasedConnection, acksUnsent, connectionIncrementUnsent, streamIncrementsUnsent,
                      firstRequestRead, settingsAcked, smallIncrement, toClient, toServer,
                      size, sizeConnection>>
       /\ UNCHANGED client
       /\ ObserveIdle

(* It offers write_body ProduceStep more bytes of the response, or what   *)
(* is left.                                                                *)
Produce(s) ==
    /\ resp[s] = "head" /\ produced[s] < ResponseBody
    /\ produced' = [produced EXCEPT ![s] = @ + Min(ProduceStep, ResponseBody - @)]
    /\ UNCHANGED <<reqRead, resp, respWritten, sendWindow, sendConnection, released,
                   releasedConnection, acksUnsent, connectionIncrementUnsent, streamIncrementsUnsent, out,
                   firstRequestRead, settingsAcked, smallIncrement, toClient, toServer, size,
                   sizeConnection>>
    /\ UNCHANGED client
    /\ ObserveIdle

(* Its route accepts the body of a request whose head arrived, and opens   *)
(* the stream's window to it (server.Engine.expect_body). colibri queues   *)
(* the growth in a WINDOW_UPDATE (connection_data_release.zig's            *)
(* widen_stream).                                                          *)
Widen(s) ==
    /\ Widens /\ reqRead[s] = "head" /\ size[s] < WidenTarget
    /\ size' = [size EXCEPT ![s] = WidenTarget]
    /\ streamIncrementsUnsent' = Append(streamIncrementsUnsent, <<s, WidenTarget - size[s]>>)
    /\ UNCHANGED <<reqRead, resp, respWritten, produced, sendWindow, sendConnection, released,
                   releasedConnection, acksUnsent, connectionIncrementUnsent, out, firstRequestRead,
                   settingsAcked, smallIncrement, toClient, toServer, sizeConnection>>
    /\ UNCHANGED client
    /\ ObserveIdle

-----------------------------------------------------------------------------
(* The honest client, colibri's h2. What it has to send, its SETTINGS      *)
(* acknowledgments and its WINDOW_UPDATE frames, goes out before anything  *)
(* it sends later.                                                         *)

ClientHasUnsentReplies == cliAcksUnsent > 0 \/ cliConnectionIncrementUnsent > 0 \/ cliStreamIncrementsUnsent # <<>>
ClientRoom == ChannelLen - Used(toServer)
ClientPut(f) == toServer' = Append(toServer, f)

(* Whether the client has read every response to the streams before s.     *)
EarlierRead(i) == \A j \in 1..(i - 1) : cliResp[Streams[j]] = "ended"

(* It opens the next stream with its request's HEADERS.                    *)
Open(i) ==
    LET s == Streams[i]
        end == RequestBody = 0
    IN /\ cliReq[s] = "none"
       /\ \A j \in 1..(i - 1) : cliReq[Streams[j]] # "none"
       /\ Pipelining \/ EarlierRead(i)
       /\ ~ClientHasUnsentReplies /\ HeaderLen + RequestHeadLen <= ClientRoom
       /\ ClientPut(Frame("HEADERS", s, RequestHeadLen, end, 0))
       /\ cliReq' = [cliReq EXCEPT ![s] = IF end THEN "ended" ELSE "head"]
       /\ UNCHANGED <<cliSent, cliWindow, cliConnection, cliResp, cliReleased,
                      cliReleasedConnection, cliAcksUnsent, cliConnectionIncrementUnsent, cliStreamIncrementsUnsent>>
       /\ UNCHANGED clientSizes
       /\ UNCHANGED <<colibri, toClient>>

(* The longest DATA frame the client can send on s now.                    *)
UploadMax(s) ==
    Min(Min(Min(cliWindow[s], cliConnection), RequestBody - cliSent[s]),
        Min(FrameMax, ClientRoom - HeaderLen))
UploadLens(s) == IF MaximalUploads THEN {UploadMax(s)} ELSE 1..UploadMax(s)

(* It sends a DATA frame within both windows, the last ending the stream.  *)
Upload(s, len) ==
    LET end == cliSent[s] + len = RequestBody
    IN /\ cliReq[s] = "head" /\ len >= 1 /\ len <= UploadMax(s) /\ ~ClientHasUnsentReplies
       /\ ClientPut(Frame("DATA", s, len, end, 0))
       /\ cliSent' = [cliSent EXCEPT ![s] = @ + len]
       /\ cliWindow' = [cliWindow EXCEPT ![s] = @ - len]
       /\ cliConnection' = cliConnection - len
       /\ cliReq' = [cliReq EXCEPT ![s] = IF end THEN "ended" ELSE @]
       /\ UNCHANGED <<cliResp, cliReleased, cliReleasedConnection, cliAcksUnsent,
                      cliConnectionIncrementUnsent, cliStreamIncrementsUnsent>>
       /\ UNCHANGED clientSizes
       /\ UNCHANGED <<colibri, toClient>>

(* The replies the client has not sent, in connection_reply.zig's order.   *)
ClientNextUnsentReply ==
    CASE cliAcksUnsent > 0 -> Frame("SETTINGS_ACK", Connection, 0, FALSE, 0)
      [] cliAcksUnsent = 0 /\ cliConnectionIncrementUnsent > 0 ->
            Frame("WINDOW_UPDATE", Connection, UpdateLen, FALSE, cliConnectionIncrementUnsent)
      [] cliAcksUnsent = 0 /\ cliConnectionIncrementUnsent = 0 /\ cliStreamIncrementsUnsent # <<>> ->
            Frame("WINDOW_UPDATE", Head(cliStreamIncrementsUnsent)[1], UpdateLen, FALSE,
                  Head(cliStreamIncrementsUnsent)[2])

(* It sends the oldest reply it has not sent.                              *)
Settle ==
    /\ ClientHasUnsentReplies /\ Octets(ClientNextUnsentReply) <= ClientRoom
    /\ ClientPut(ClientNextUnsentReply)
    /\ cliAcksUnsent' = IF cliAcksUnsent > 0 THEN cliAcksUnsent - 1 ELSE 0
    /\ cliConnectionIncrementUnsent' = IF cliAcksUnsent = 0 THEN 0 ELSE cliConnectionIncrementUnsent
    /\ cliStreamIncrementsUnsent' = IF cliAcksUnsent = 0 /\ cliConnectionIncrementUnsent = 0 THEN Tail(cliStreamIncrementsUnsent)
                        ELSE cliStreamIncrementsUnsent
    /\ UNCHANGED <<cliReq, cliSent, cliWindow, cliConnection, cliResp, cliReleased,
                   cliReleasedConnection>>
    /\ UNCHANGED clientSizes
    /\ UNCHANGED <<colibri, toClient>>

(* It reads DATA: the credit goes back once it is due, which may also grow *)
(* the window once the client knows its round trip, and the client queues  *)
(* no more credit on a stream colibri ended.                               *)
ReadData(f) ==
    LET s == f.stream
        streamUpdateDue == Due(cliReleased[s] + f.len, cliSize[s], PeerThreshold) /\ ~f.end
        connectionUpdateDue == Due(cliReleasedConnection + f.len, cliSizeConnection, PeerThreshold)
        kept == IF f.end THEN DropStream(cliStreamIncrementsUnsent, s) ELSE cliStreamIncrementsUnsent
    IN \E g \in Growths(cliMeasured /\ streamUpdateDue, cliSize[s]),
          cg \in Growths(cliMeasured /\ connectionUpdateDue, cliSizeConnection) :
       /\ cliReleased' = [cliReleased EXCEPT ![s] = IF streamUpdateDue \/ f.end THEN 0 ELSE @ + f.len]
       /\ cliReleasedConnection' = IF connectionUpdateDue THEN 0 ELSE cliReleasedConnection + f.len
       /\ cliConnectionIncrementUnsent' = IF connectionUpdateDue
                               THEN cliConnectionIncrementUnsent + cliReleasedConnection + f.len + cg
                               ELSE cliConnectionIncrementUnsent
       /\ cliStreamIncrementsUnsent' = IF streamUpdateDue THEN Append(kept, <<s, cliReleased[s] + f.len + g>>)
                           ELSE kept
       /\ cliResp' = [cliResp EXCEPT ![s] = IF f.end THEN "ended" ELSE @]
       /\ cliSize' = [cliSize EXCEPT ![s] = @ + g]
       /\ cliSizeConnection' = cliSizeConnection + cg
       /\ UNCHANGED <<cliWindow, cliConnection, cliAcksUnsent, cliMeasured>>

(* The client, colibri's h2 too, discards a WINDOW_UPDATE on a stream it   *)
(* has closed.                                                             *)
ReadUpdate(f) ==
    LET ignored == f.stream # Connection
                   /\ cliReq[f.stream] = "ended" /\ cliResp[f.stream] = "ended"
    IN /\ cliConnection' = IF f.stream = Connection THEN cliConnection + f.value ELSE cliConnection
       /\ cliWindow' = IF f.stream = Connection \/ ignored THEN cliWindow
                       ELSE [cliWindow EXCEPT ![f.stream] = @ + f.value]
       /\ UNCHANGED <<cliResp, cliReleased, cliReleasedConnection, cliAcksUnsent,
                      cliConnectionIncrementUnsent, cliStreamIncrementsUnsent>>
       /\ UNCHANGED clientSizes

(* It reads the oldest frame toward it.                                    *)
Read ==
    /\ toClient # <<>>
    /\ LET f == Head(toClient)
       IN /\ toClient' = Tail(toClient)
          /\ CASE f.type = "SETTINGS" ->
                    \* RFC 9113 §6.5.3: the receiver acknowledges SETTINGS once it applies them.
                    /\ cliAcksUnsent' = cliAcksUnsent + 1
                    /\ UNCHANGED <<cliWindow, cliConnection, cliResp, cliReleased,
                                   cliReleasedConnection, cliConnectionIncrementUnsent, cliStreamIncrementsUnsent>>
                    /\ UNCHANGED clientSizes
               [] f.type = "SETTINGS_ACK" ->
                    \* Decision 179: the acknowledgment times the client's round trip.
                    /\ cliMeasured' = TRUE
                    /\ UNCHANGED <<cliWindow, cliConnection, cliResp, cliReleased,
                                   cliReleasedConnection, cliAcksUnsent, cliConnectionIncrementUnsent,
                                   cliStreamIncrementsUnsent, cliSize, cliSizeConnection>>
               [] f.type = "HEADERS" ->
                    /\ cliResp' = [cliResp EXCEPT ![f.stream] = IF f.end THEN "ended" ELSE "head"]
                    /\ UNCHANGED <<cliWindow, cliConnection, cliReleased, cliReleasedConnection,
                                   cliAcksUnsent, cliConnectionIncrementUnsent, cliStreamIncrementsUnsent>>
                    /\ UNCHANGED clientSizes
               [] f.type = "DATA" -> ReadData(f)
               [] f.type = "WINDOW_UPDATE" -> ReadUpdate(f)
    /\ UNCHANGED <<cliReq, cliSent>>
    /\ UNCHANGED <<colibri, toServer>>

Next ==
    \/ ColibriStep
    \/ Arrive
    \/ \E s \in StreamIds : Respond(s) \/ Produce(s) \/ Widen(s)
    \/ \E s \in StreamIds : \E len \in UploadLens(s) : Upload(s, len)
    \/ \E i \in 1..StreamCount : Open(i)
    \/ Settle
    \/ Read

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* When each clock runs, as colibri's code has it.                         *)

(* connection_deadline.zig: the SETTINGS acknowledgment is due from the    *)
(* instant the SETTINGS is written, and its clock pauses while a body      *)
(* waits (decision 110 as amended).                                        *)
SettingsRuns == ~settingsAcked /\ ~(SettingsPause /\ BodiesWait)

(* A WINDOW_UPDATE on `stream` colibri has not handed to the caller's      *)
(* socket: queued, or in its output.                                       *)
UpdateHeld(stream) ==
    \/ stream = Connection /\ connectionIncrementUnsent > 0
    \/ \E i \in 1..Len(streamIncrementsUnsent) : streamIncrementsUnsent[i][1] = stream
    \/ \E i \in 1..Len(out) : out[i].type = "WINDOW_UPDATE" /\ out[i].stream = stream
UpdateHeldAny ==
    \/ connectionIncrementUnsent > 0 \/ streamIncrementsUnsent # <<>>
    \/ \E i \in 1..Len(out) : out[i].type = "WINDOW_UPDATE"

(* connection_bodies.zig: a body's rate runs from its head to its end,     *)
(* and waits while colibri holds a WINDOW_UPDATE (decision 110 as          *)
(* amended).                                                               *)
BodyRuns(s) == BodyWaits(s) /\ ~(BodyPauseForUpdate /\ UpdateHeldAny)

(* connection_sends.zig: a stream's meter runs while a window holds it and *)
(* the output is empty.                                                    *)
SendRuns(s) == Held(s) /\ out = <<>>

(* Rule 2, for each deadline an honest peer can hold up.                   *)

(* The idle clock never runs while colibri's output holds a response the   *)
(* client must read before it makes its next request.                      *)
IdleWaitsOnPeer ==
    Quiescent /\ idleStarted => \A i \in 1..Len(out) : out[i].type \notin {"HEADERS", "DATA"}

(* The SETTINGS clock never runs while the next frame to arrive is DATA,   *)
(* which the body's clock judges.                                          *)
SettingsWaitsOnPeer ==
    Quiescent /\ SettingsRuns => ~(toServer # <<>> /\ Head(toServer).type = "DATA")

(* A body's clock never runs while the client has more of it to send, its  *)
(* window is spent, and the WINDOW_UPDATE that would let it send waits in  *)
(* colibri's output.                                                       *)
BodyWaitsOnPeer ==
    \A s \in StreamIds :
        Quiescent /\ BodyRuns(s) /\ cliReq[s] = "head" =>
            ~(\/ cliWindow[s] <= 0 /\ UpdateHeld(s)
              \/ cliConnection <= 0 /\ UpdateHeld(Connection))

(* The bytes of DATA on s, or on every stream, the client has not read.  *)
RECURSIVE UnreadOf(_, _)
UnreadOf(frames, streams) ==
    IF frames = <<>> THEN 0
    ELSE (IF Head(frames).type = "DATA" /\ Head(frames).stream \in streams
          THEN Head(frames).len ELSE 0) + UnreadOf(Tail(frames), streams)
Unread(s) == UnreadOf(toClient, {s})
UnreadAll == UnreadOf(toClient, StreamIds)

(* Whether the client will give back credit on the window that holds s: a  *)
(* WINDOW_UPDATE on its way, or credit that reaches its threshold once it  *)
(* reads what is in flight.                                                *)
UpdateOnItsWay(stream) ==
    \/ stream = Connection /\ cliConnectionIncrementUnsent > 0
    \/ \E i \in 1..Len(cliStreamIncrementsUnsent) : cliStreamIncrementsUnsent[i][1] = stream
    \/ \E i \in 1..Len(toServer) : toServer[i].type = "WINDOW_UPDATE" /\ toServer[i].stream = stream
WillCredit(s) ==
    IF HeldByConnection(s)
    THEN UpdateOnItsWay(Connection)
         \/ Due(cliReleasedConnection + UnreadAll, cliSizeConnection, PeerThreshold)
    ELSE UpdateOnItsWay(s) \/ Due(cliReleased[s] + Unread(s), cliSize[s], PeerThreshold)

(* A stream's send clock runs only while the client will open the window   *)
(* that holds it.                                                          *)
SendWaitsOnPeer == \A s \in StreamIds : Quiescent /\ SendRuns(s) => WillCredit(s)

=============================================================================
