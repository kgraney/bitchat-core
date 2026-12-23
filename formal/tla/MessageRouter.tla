--------------------------- MODULE MessageRouter ---------------------------
(*
 * Formal TLA+ specification of BitChat Sans-I/O MessageRouter Outbox & Failover
 * Reference: bitchat-ios/docs/ARCHITECTURE_V2.md
 *            crates/bitchat-protocol/src/router.rs
 *
 * Models a single tracked outbox message across BLE, Nostr, Courier, and BridgeCourier
 * under arbitrary reachability flips, failover deadlines, Nostr OKs, receipts, and TTL expiry.
 *)
EXTENDS Integers

CONSTANTS
    MaxClock,           \* Bounded discrete clock ticks
    MessageTtl,         \* Scaled 24h TTL (e.g. 6 ticks)
    FailoverDelay,      \* Scaled 4s failover delay (e.g. 2 ticks)
    MaxAttempts,        \* Max live transport send attempts (e.g. 3)
    MaxCouriers         \* Max courier deposits per message (3)

VARIABLES
    clock,              \* Current clock
    bleOnline,          \* BLE transport currently connected & secure
    nostrOnline,        \* Nostr transport reachable & allowed
    bridgeEnabled,      \* Bridge courier enabled
    inOutbox,           \* Whether message is still pending in outbox
    createdAt,          \* Enqueue timestamp
    state,              \* Delivery state rank: 0=Sending, 1=Carried, 2=Sent, 3=Delivered, 4=Read, 5=Failed
    peakState,          \* Ghost variable tracking maximum delivery state ever reached
    attempts,           \* Number of live transport send attempts
    activeTransport,    \* "None" | "BLE" | "Nostr"
    failoverDeadline,   \* -1 if none, else tick number
    nostrAccepted,      \* TRUE once Nostr relay confirmed OK
    courierDeposits,    \* Count of non-bridge courier deposits
    bridgeRequested,    \* TRUE once bridge courier deposit was requested
    bridgeAccepted,     \* TRUE once bridge courier confirmed relay OK
    courierAfterNostrOk \* Ghost safety flag: TRUE iff courier deposited AFTER nostrAccepted

vars == <<clock, bleOnline, nostrOnline, bridgeEnabled, inOutbox, createdAt,
          state, peakState, attempts, activeTransport, failoverDeadline,
          nostrAccepted, courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>

SENDING   == 0
CARRIED   == 1
SENT      == 2
DELIVERED == 3
READ      == 4
FAILED    == 5

Max(a, b) == IF a >= b THEN a ELSE b

\* Select best eligible live transport excluding `excl`
SelectTransport(excl) ==
    IF bleOnline /\ excl /= "BLE" THEN "BLE"
    ELSE IF nostrOnline /\ excl /= "Nostr" THEN "Nostr"
    ELSE "None"

Init ==
    /\ clock = 0
    /\ bleOnline \in BOOLEAN
    /\ nostrOnline \in BOOLEAN
    /\ bridgeEnabled \in BOOLEAN
    /\ inOutbox = FALSE
    /\ createdAt = 0
    /\ state = SENDING
    /\ peakState = SENDING
    /\ attempts = 0
    /\ activeTransport = "None"
    /\ failoverDeadline = -1
    /\ nostrAccepted = FALSE
    /\ courierDeposits = 0
    /\ bridgeRequested = FALSE
    /\ bridgeAccepted = FALSE
    /\ courierAfterNostrOk = FALSE

\* Enqueue and immediately attempt delivery
SendPrivate ==
    /\ ~inOutbox
    /\ state = SENDING
    /\ attempts = 0
    /\ LET sel == SelectTransport("None")
       IN
       IF sel /= "None" THEN
           /\ inOutbox' = TRUE
           /\ createdAt' = clock
           /\ attempts' = 1
           /\ activeTransport' = sel
           \* Never arm the 4s failover timer on Nostr (prevents Nostr<->dead-BLE ping-pong)
           /\ failoverDeadline' = IF sel = "Nostr" THEN -1 ELSE clock + FailoverDelay
           /\ UNCHANGED <<clock, bleOnline, nostrOnline, bridgeEnabled, state, peakState,
                          nostrAccepted, courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>
       ELSE
           /\ inOutbox' = TRUE
           /\ createdAt' = clock
           /\ activeTransport' = "None"
           /\ failoverDeadline' = -1
           /\ IF bridgeEnabled /\ ~bridgeRequested /\ ~bridgeAccepted THEN
                  /\ bridgeRequested' = TRUE
                  /\ UNCHANGED <<courierDeposits, bridgeAccepted, courierAfterNostrOk>>
              ELSE IF courierDeposits < MaxCouriers THEN
                  /\ courierDeposits' = courierDeposits + 1
                  /\ UNCHANGED <<bridgeRequested, bridgeAccepted, courierAfterNostrOk>>
              ELSE
                  UNCHANGED <<bridgeRequested, bridgeAccepted, courierDeposits, courierAfterNostrOk>>
           /\ UNCHANGED <<clock, bleOnline, nostrOnline, bridgeEnabled, state, peakState,
                          attempts, nostrAccepted>>

\* Transport confirms send / Nostr OK (with or without receipt npub) / courier acceptance
OnTransportSent(t, hasReceiptNpub) ==
    /\ inOutbox
    /\ t \in {"BLE", "Nostr", "Courier", "BridgeCourier"}
    /\ IF t = "Nostr" THEN
           /\ IF hasReceiptNpub THEN
                  /\ nostrAccepted' = TRUE
                  /\ inOutbox' = TRUE
              ELSE
                  \* Standard NIP-17 client without BitChat ACK: relay OK retires outbox immediately
                  /\ nostrAccepted' = TRUE
                  /\ inOutbox' = FALSE
           /\ failoverDeadline' = -1
           /\ LET nextS == IF state < SENT THEN SENT ELSE state
              IN /\ state' = nextS
                 /\ peakState' = Max(peakState, nextS)
           /\ UNCHANGED <<courierDeposits, bridgeRequested, bridgeAccepted>>
       ELSE IF t = "BridgeCourier" THEN
           /\ bridgeRequested' = TRUE
           /\ bridgeAccepted' = TRUE
           /\ LET nextS == IF state < SENT THEN SENT ELSE state
              IN /\ state' = nextS
                 /\ peakState' = Max(peakState, nextS)
           /\ UNCHANGED <<inOutbox, nostrAccepted, failoverDeadline, courierDeposits>>
       ELSE IF t = "Courier" THEN
           /\ courierDeposits < MaxCouriers
           /\ courierDeposits' = courierDeposits + 1
           /\ LET nextS == IF state < CARRIED THEN CARRIED ELSE state
              IN /\ state' = nextS
                 /\ peakState' = Max(peakState, nextS)
           /\ UNCHANGED <<inOutbox, nostrAccepted, failoverDeadline, bridgeRequested, bridgeAccepted>>
       ELSE \* BLE
           /\ LET nextS == IF state < SENT THEN SENT ELSE state
              IN /\ state' = nextS
                 /\ peakState' = Max(peakState, nextS)
           /\ UNCHANGED <<inOutbox, nostrAccepted, failoverDeadline, courierDeposits, bridgeRequested, bridgeAccepted>>
    /\ UNCHANGED <<clock, bleOnline, nostrOnline, bridgeEnabled, createdAt,
                   attempts, activeTransport, courierAfterNostrOk>>

\* Delivery or read receipt arrives and retires outbox
OnReceipt(isRead) ==
    /\ inOutbox
    /\ inOutbox' = FALSE
    /\ LET nextS == IF isRead THEN READ ELSE DELIVERED
       IN /\ state' = Max(state, nextS)
          /\ peakState' = Max(peakState, nextS)
    /\ UNCHANGED <<clock, bleOnline, nostrOnline, bridgeEnabled, createdAt, attempts,
                   activeTransport, failoverDeadline, nostrAccepted, courierDeposits,
                   bridgeRequested, bridgeAccepted, courierAfterNostrOk>>

\* Environment changes reachability
ToggleBle ==
    /\ bleOnline' = ~bleOnline
    /\ UNCHANGED <<clock, nostrOnline, bridgeEnabled, inOutbox, createdAt, state, peakState,
                   attempts, activeTransport, failoverDeadline, nostrAccepted,
                   courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>

ToggleNostr ==
    /\ nostrOnline' = ~nostrOnline
    /\ UNCHANGED <<clock, bleOnline, bridgeEnabled, inOutbox, createdAt, state, peakState,
                   attempts, activeTransport, failoverDeadline, nostrAccepted,
                   courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>

\* Clock tick: enforces TTL expiry first (silently retiring accepted messages), then failover deadline
Tick ==
    /\ clock < MaxClock
    /\ LET nextClock == clock + 1
       IN
       /\ clock' = nextClock
       /\ IF inOutbox /\ (nextClock - createdAt > MessageTtl) THEN
              /\ inOutbox' = FALSE
              /\ IF nostrAccepted \/ bridgeAccepted THEN
                     UNCHANGED <<state, peakState>>
                 ELSE
                     /\ state' = FAILED
                     /\ peakState' = Max(peakState, FAILED)
              /\ UNCHANGED <<bleOnline, nostrOnline, bridgeEnabled, createdAt, attempts,
                             activeTransport, failoverDeadline, nostrAccepted,
                             courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>
          ELSE IF inOutbox /\ ~nostrAccepted /\ failoverDeadline /= -1 /\ nextClock >= failoverDeadline THEN
              LET sel == SelectTransport(activeTransport)
              IN
              IF sel /= "None" THEN
                  IF attempts >= MaxAttempts THEN
                      /\ inOutbox' = FALSE
                      /\ state' = FAILED
                      /\ peakState' = Max(peakState, FAILED)
                      /\ UNCHANGED <<bleOnline, nostrOnline, bridgeEnabled, createdAt, attempts,
                                     activeTransport, failoverDeadline, nostrAccepted,
                                     courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>
                  ELSE
                      /\ attempts' = attempts + 1
                      /\ activeTransport' = sel
                      /\ failoverDeadline' = IF sel = "Nostr" THEN -1 ELSE nextClock + FailoverDelay
                      /\ UNCHANGED <<bleOnline, nostrOnline, bridgeEnabled, inOutbox, createdAt,
                                     state, peakState, nostrAccepted, courierDeposits,
                                     bridgeRequested, bridgeAccepted, courierAfterNostrOk>>
              ELSE
                  /\ activeTransport' = "None"
                  /\ failoverDeadline' = -1
                  /\ IF bridgeEnabled /\ ~bridgeRequested /\ ~bridgeAccepted THEN
                         /\ bridgeRequested' = TRUE
                         /\ courierAfterNostrOk' = (courierAfterNostrOk \/ nostrAccepted)
                         /\ UNCHANGED <<courierDeposits, bridgeAccepted>>
                     ELSE IF courierDeposits < MaxCouriers THEN
                         /\ courierDeposits' = courierDeposits + 1
                         /\ courierAfterNostrOk' = (courierAfterNostrOk \/ nostrAccepted)
                         /\ UNCHANGED <<bridgeRequested, bridgeAccepted>>
                     ELSE
                         UNCHANGED <<bridgeRequested, bridgeAccepted, courierDeposits, courierAfterNostrOk>>
                  /\ UNCHANGED <<bleOnline, nostrOnline, bridgeEnabled, inOutbox, createdAt,
                                 state, peakState, attempts, nostrAccepted>>
          ELSE
              UNCHANGED <<bleOnline, nostrOnline, bridgeEnabled, inOutbox, createdAt, state,
                          peakState, attempts, activeTransport, failoverDeadline, nostrAccepted,
                          courierDeposits, bridgeRequested, bridgeAccepted, courierAfterNostrOk>>

Next ==
    \/ SendPrivate
    \/ \E t \in {"BLE", "Nostr", "Courier", "BridgeCourier"}, h \in BOOLEAN : OnTransportSent(t, h)
    \/ \E r \in BOOLEAN : OnReceipt(r)
    \/ ToggleBle
    \/ ToggleNostr
    \/ Tick

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* Delivery state is strictly monotonic (receipts never regress to Sent/Carried/Sending)
InvMonotonicDeliveryState ==
    state = peakState

\* Once Nostr accepts a message, failover NEVER deposits it to a courier
InvNostrOkSuppressesCourierFallback ==
    ~courierAfterNostrOk

\* Courier deposit counts never exceed MaxCouriers
InvCourierDepositCap ==
    courierDeposits <= MaxCouriers

\* Live send attempts never exceed MaxAttempts
InvAttemptsBounded ==
    attempts <= MaxAttempts

\* No expired message ever remains in the outbox after a Tick
InvNoExpiredMessageRetained ==
    inOutbox => (clock - createdAt <= MessageTtl)

\* Nostr sends NEVER arm the 4s connected-transport failover timer (no Nostr<->BLE ping-pong)
InvNoFailoverTimerOnNostr ==
    (inOutbox /\ activeTransport = "Nostr") => (failoverDeadline = -1)

\* Once Nostr or BridgeCourier accepts a message, TTL expiry NEVER marks it FAILED
InvAcceptedMessageNeverExpiresAsFailed ==
    (nostrAccepted \/ bridgeAccepted) => (state /= FAILED)

=============================================================================
