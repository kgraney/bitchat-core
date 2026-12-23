--------------------------- MODULE RequestSyncRSR ---------------------------
(*
 * Formal TLA+ specification of BitChat RequestSyncTracker & Gossip Sync Rate Limiting
 * Reference: bitchat-ios/docs/REQUEST_SYNC_MANAGER.md
 *            crates/bitchat-protocol/src/sync_engine.rs
 *
 * Models scaled time units:
 * - ActivityWindow = 2 ticks (scaled 30 s sliding window)
 * - MaxLifetime    = 4 ticks (scaled 300 s hard lifetime; strictly > ActivityWindow)
 * - BroadcastWin   = 2 ticks (scaled 30 s fixed broadcast discovery window)
 * - SkewBound      = 1 tick  (scaled +2 min future-dated bound)
 * - RateWindow     = 2 ticks, RateLimit = 2 (scaled 8 responses / 30 s per peer)
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Peers,              \* {"P1", "P2"}
    MaxClock,           \* Bounded clock ticks
    ActivityWindow,     \* Sliding activity timeout
    MaxLifetime,        \* Hard max lifetime for unicast window
    BroadcastWindow,    \* Fixed broadcast discovery window
    SkewBound,          \* Future-date tolerance
    RateWindow,         \* Rate limiter rolling window
    RateLimit           \* Max responses per peer per RateWindow

VARIABLES
    clock,              \* Current clock tick
    unicastActive,      \* unicastActive[p] \in BOOLEAN
    unicastStart,       \* unicastStart[p] \in 0..MaxClock (canonicalized to 0 when inactive)
    unicastLastAct,     \* unicastLastAct[p] \in 0..MaxClock (canonicalized to 0 when inactive)
    bcastActive,        \* bcastActive \in BOOLEAN
    bcastStart,         \* bcastStart \in 0..MaxClock (canonicalized to 0 when inactive)
    respLog,            \* respLog[p]: sequence of response timestamps in current window
    rsrViolation        \* Ghost flag: TRUE iff any unauthorized RSR was accepted

vars == <<clock, unicastActive, unicastStart, unicastLastAct, bcastActive, bcastStart, respLog, rsrViolation>>

SyncableTypes == {"Announce", "Message", "FileTransfer"}
NonSyncableTypes == {"Leave", "NoiseEncrypted", "RequestSync"}
AllTypes == SyncableTypes \cup NonSyncableTypes

UnicastValidAt(p, t) ==
    /\ unicastActive[p]
    /\ t - unicastLastAct[p] <= ActivityWindow
    /\ t - unicastStart[p] <= MaxLifetime

BroadcastValidAt(t) ==
    /\ bcastActive
    /\ t - bcastStart <= BroadcastWindow

Init ==
    /\ clock = 0
    /\ unicastActive = [p \in Peers |-> FALSE]
    /\ unicastStart = [p \in Peers |-> 0]
    /\ unicastLastAct = [p \in Peers |-> 0]
    /\ bcastActive = FALSE
    /\ bcastStart = 0
    /\ respLog = [p \in Peers |-> <<>>]
    /\ rsrViolation = FALSE

RegisterUnicast(p) ==
    /\ unicastActive' = [unicastActive EXCEPT ![p] = TRUE]
    /\ unicastStart' = [unicastStart EXCEPT ![p] = clock]
    /\ unicastLastAct' = [unicastLastAct EXCEPT ![p] = clock]
    /\ UNCHANGED <<clock, bcastActive, bcastStart, respLog, rsrViolation>>

RegisterBroadcast ==
    /\ bcastActive' = TRUE
    /\ bcastStart' = clock
    /\ UNCHANGED <<clock, unicastActive, unicastStart, unicastLastAct, respLog, rsrViolation>>

\* Validate an inbound packet (possibly adversarial: missing isRsr flag, disallowed type, directed, future-dated, or unsolicited)
ValidateInboundRsr(p, msgType, directed, isRsr, pktTs) ==
    LET typeAllowed == (msgType \in SyncableTypes) /\ ~directed
        notFuture   == pktTs <= clock + SkewBound
        uValid      == UnicastValidAt(p, clock)
        bValid      == BroadcastValidAt(clock)
        hasWindow   == uValid \/ bValid
        accept      == isRsr /\ typeAllowed /\ notFuture /\ hasWindow
        authorized  == isRsr /\ (msgType \in SyncableTypes) /\ ~directed /\ (pktTs <= clock + SkewBound) /\ hasWindow
    IN
    /\ rsrViolation' = (rsrViolation \/ (accept /\ ~authorized))
    /\ IF accept /\ uValid /\ clock > unicastLastAct[p]
       THEN unicastLastAct' = [unicastLastAct EXCEPT ![p] = clock]
       ELSE UNCHANGED unicastLastAct
    /\ UNCHANGED <<clock, unicastActive, unicastStart, bcastActive, bcastStart, respLog>>

\* Responder handles an inbound REQUEST_SYNC subject to rolling per-peer rate limit (inclusive window)
ServeSyncResponse(p) ==
    LET recent == SelectSeq(respLog[p], LAMBDA ts : clock - ts <= RateWindow)
    IN
    /\ Len(recent) < RateLimit
    /\ respLog' = [respLog EXCEPT ![p] = Append(recent, clock)]
    /\ UNCHANGED <<clock, unicastActive, unicastStart, unicastLastAct, bcastActive, bcastStart, rsrViolation>>

\* Advance clock and prune expired windows & response history (canonicalizing inactive timestamps to 0)
Tick ==
    /\ clock < MaxClock
    /\ LET nextClock == clock + 1
           nextUActive == [p \in Peers |-> UnicastValidAt(p, nextClock)]
           nextBActive == BroadcastValidAt(nextClock)
       IN
       /\ clock' = nextClock
       /\ unicastActive' = nextUActive
       /\ unicastStart' = [p \in Peers |-> IF nextUActive[p] THEN unicastStart[p] ELSE 0]
       /\ unicastLastAct' = [p \in Peers |-> IF nextUActive[p] THEN unicastLastAct[p] ELSE 0]
       /\ bcastActive' = nextBActive
       /\ bcastStart' = IF nextBActive THEN bcastStart ELSE 0
       /\ respLog' = [p \in Peers |-> SelectSeq(respLog[p], LAMBDA ts : nextClock - ts <= RateWindow)]
       /\ UNCHANGED rsrViolation

Next ==
    \/ \E p \in Peers : RegisterUnicast(p)
    \/ RegisterBroadcast
    \/ \E p \in Peers, t \in AllTypes, dir \in BOOLEAN, isRsr \in BOOLEAN, ts \in {0, clock, clock + SkewBound, clock + SkewBound + 1} :
           ValidateInboundRsr(p, t, dir, isRsr, ts)
    \/ \E p \in Peers : ServeSyncResponse(p)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* An accepted RSR MUST be allowlisted, non-directed, not future-dated, and solicited
InvAcceptedRsrIsStrictlyAuthorized ==
    ~rsrViolation

\* Sliding activity can NEVER keep a unicast window alive beyond MaxLifetime or rewind lastAct
InvUnicastHardLifetimeEnforced ==
    \A p \in Peers :
        unicastActive[p] =>
            /\ clock - unicastStart[p] <= MaxLifetime
            /\ unicastLastAct[p] >= unicastStart[p]

\* Broadcast discovery window never exceeds BroadcastWindow
InvBroadcastWindowEnforced ==
    bcastActive => (clock - bcastStart <= BroadcastWindow)

\* Responder never exceeds RateLimit responses per peer in any rolling RateWindow
InvSyncResponseRateLimitBounded ==
    \A p \in Peers :
        Len(SelectSeq(respLog[p], LAMBDA ts : clock - ts <= RateWindow)) <= RateLimit

=============================================================================
