------------------------ MODULE TunnelBackpressure ------------------------
(***************************************************************************)
(* One h11 tunnel through colibri's server engine, the program that       *)
(* echoes its bytes, and the socket under it (decision 196, design §8     *)
(* step 136). The peer writes bytes into its socket. The engine reads at   *)
(* most ReadLen of them at once and reports them as the tunnel's body. The *)
(* program echoes each byte with write_body, which the connection's output *)
(* takes while it has room, and holds the rest until the response's        *)
(* writable. A send takes any part of the output, or none for as long as   *)
(* it likes, as a client that reads slowly does.                           *)
(*                                                                         *)
(* Bytes are counted, not named: the simulator's tunnel flood check checks *)
(* their order (src/sim/tunnel_flood_check.zig, design §8 step 136).       *)
(*                                                                         *)
(* colibri's rule, as this model has it: while the response waits for its  *)
(* writable, the engine reads no byte of the tunnel (holds_tunnel in       *)
(* src/server/engine/engine_state_tcp.zig). Mutant names a rule that the   *)
(* code does not follow:                                                   *)
(*   - "no_hold": the engine reads the tunnel while the response waits, as *)
(*     it did before decision 196;                                         *)
(*   - "hold_always": the engine reads no byte of a tunnel at all.         *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    WireLen,    \* the bytes the peer's socket holds that the engine has not read
    ReadLen,    \* the bytes one read takes at most
    OutputLen,  \* the bytes the connection's output holds
    MemoryLen,  \* the echoes the program holds for the tunnel at most
    Total,      \* the bytes the peer writes in one behavior at most
    Mutant

ASSUME
    /\ WireLen \in Nat \ {0}
    /\ ReadLen \in 1..WireLen
    /\ OutputLen \in Nat \ {0}
    /\ MemoryLen \in Nat
    /\ Total \in Nat
    /\ Mutant \in {"none", "no_hold", "hold_always"}

VARIABLES
    written,  \* the bytes the peer wrote
    wire,     \* the bytes in the socket that the engine has not read
    held,     \* the echoes the program holds that the output did not take
    output,   \* the bytes in the connection's output that no send took
    sent,     \* the bytes the sends took
    waits     \* the response waits for its writable

vars == <<written, wire, held, output, sent, waits>>

Min(a, b) == IF a < b THEN a ELSE b

TypeOK ==
    /\ written \in 0..Total
    /\ wire \in 0..WireLen
    /\ held \in 0..Total
    /\ output \in 0..OutputLen
    /\ sent \in 0..Total
    /\ waits \in BOOLEAN

Init ==
    /\ written = 0
    /\ wire = 0
    /\ held = 0
    /\ output = 0
    /\ sent = 0
    /\ waits = FALSE

(***************************************************************************)
(* The program writes the h echoes it holds into an output that holds o    *)
(* bytes. The output takes what fits, and a take of less than the echoes   *)
(* leaves the response waiting for its writable (Engine.write_body).       *)
(***************************************************************************)
Write(h, o) ==
    LET taken == Min(h, OutputLen - o)
    IN  /\ held' = h - taken
        /\ output' = o + taken
        /\ waits' = (h - taken > 0)

(* The peer writes n bytes, when they fit its socket. *)
PeerWrite(n) ==
    /\ written + n <= Total
    /\ wire + n <= WireLen
    /\ written' = written + n
    /\ wire' = wire + n
    /\ UNCHANGED <<held, output, sent, waits>>

(* Whether the engine reads the tunnel now (decision 196). *)
Reads ==
    CASE Mutant = "none" -> ~waits
      [] Mutant = "no_hold" -> TRUE
      [] Mutant = "hold_always" -> FALSE

(***************************************************************************)
(* The engine reads n bytes of the tunnel. The program holds their echo,  *)
(* and writes it unless the response waits.                                *)
(***************************************************************************)
Read(n) ==
    /\ Reads
    /\ n <= Min(wire, ReadLen)
    /\ wire' = wire - n
    /\ IF waits
          THEN /\ held' = held + n
               /\ UNCHANGED <<output, waits>>
          ELSE Write(held + n, output)
    /\ UNCHANGED <<written, sent>>

(* A send takes n bytes of the output. *)
Send(n) ==
    /\ n <= output
    /\ output' = output - n
    /\ sent' = sent + n
    /\ UNCHANGED <<written, wire, held, waits>>

(* The response's writable: the output has room, and the program writes what it holds. *)
Writable ==
    /\ waits
    /\ output < OutputLen
    /\ Write(held, output)
    /\ UNCHANGED <<written, wire, sent>>

Next ==
    \/ \E n \in 1..ReadLen : PeerWrite(n)
    \/ \E n \in 1..ReadLen : Read(n)
    \/ \E n \in 1..OutputLen : Send(n)
    \/ Writable

(***************************************************************************)
(* The peer need not write, and a send may take nothing for a while. But a *)
(* read, a send and a writable that stay possible take place.             *)
(***************************************************************************)
Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(\E n \in 1..ReadLen : Read(n))
    /\ WF_vars(\E n \in 1..OutputLen : Send(n))
    /\ WF_vars(Writable)

(* The program never holds more echoes than its memory: with the hold, the echo of one read. *)
MemoryBound == held <= MemoryLen

(* The program holds echoes only while its response waits. *)
HeldWhileWaiting == held > 0 => waits

(* No byte is lost or made: each is in the socket, the program, the output, or sent. *)
Conserved == written = wire + held + output + sent

(* Once the peer writes no more, every byte it wrote comes back. *)
Drains == <>[](sent = written)
=============================================================================
