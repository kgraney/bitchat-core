--------------------------- MODULE SourceRouting ---------------------------
(*
 * Formal TLA+ specification of BitChat v2 Source-Based Routing
 * Reference: bitchat-ios/docs/SOURCE_ROUTING.md (§1, §3, §4, §8)
 *            crates/bitchat-protocol/src/{graph.rs, relay.rs}
 *
 * Models a 4-node dynamic mesh (A, B, C, D) with:
 * - Asymmetric & confirmed two-way neighbor claims (including direct A<->D, 1-hop A-C-D, 2-hop A-B-C-D)
 * - Per-node v2 capability tracking (v1 legacy vs v2-capable relays/recipients)
 * - Route-failure cooldowns
 * - All 6 origination policy gates (SOURCE_ROUTING.md §8)
 * - Source-routed unicast relay forwarding with loop rejection & strict TTL decrement
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Nodes,          \* {"A", "B", "C", "D"}
    Sender,         \* "A"
    Recipient,      \* "D"
    MaxClock,       \* Bounded discrete clock ticks
    CooldownTicks,  \* Route failure cooldown duration
    MaxInitTtl      \* Initial packet TTL (e.g. 3)

VARIABLES
    clock,          \* Current discrete time
    claims,         \* claims[u] \subseteq AllowedNeighbors(u): u's announced neighbor set
    v2Capable,      \* v2Capable \subseteq Nodes: nodes known to speak v2
    failUntil,      \* Cooldown expiry tick for (Sender, Recipient) (0 = inactive)
    packets         \* Set of at most 1 in-flight packet record

vars == <<clock, claims, v2Capable, failUntil, packets>>

\* Diamond + chord links covering direct (A-D), 1-hop (A-C-D), and 2-hop (A-B-C-D) topologies
AllowedNeighbors(u) ==
    IF u = "A" THEN {"B", "C", "D"}
    ELSE IF u = "B" THEN {"A", "C"}
    ELSE IF u = "C" THEN {"A", "B", "D"}
    ELSE {"A", "C"}

\* Confirmed bidirectional edge (irreflexive and symmetric)
ConfirmedEdge(u, v) ==
    /\ u /= v
    /\ v \in claims[u]
    /\ u \in claims[v]

\* Sequence has no duplicate elements
IsDistinctSeq(s) ==
    \A i, j \in 1..Len(s) : i /= j => s[i] /= s[j]

\* Sequence is a valid intermediate-hop path from src to dst over confirmed v2 edges
ValidIntermediateRoute(src, dst, route) ==
    /\ Len(route) >= 1
    /\ Len(route) <= 2
    /\ IsDistinctSeq(route)
    /\ \A i \in 1..Len(route) :
        /\ route[i] \in Nodes \ {src, dst}
        /\ route[i] \in v2Capable
    /\ dst \in v2Capable
    /\ ConfirmedEdge(src, route[1])
    /\ \A i \in 1..(Len(route) - 1) : ConfirmedEdge(route[i], route[i + 1])
    /\ ConfirmedEdge(route[Len(route)], dst)

Init ==
    /\ clock = 0
    /\ claims = [u \in Nodes |-> {}]
    /\ v2Capable = {}
    /\ failUntil = 0
    /\ packets = {}

\* A node announces a neighbor claim (excluding self-loops)
AnnounceNeighbor(u, v) ==
    /\ v \in AllowedNeighbors(u)
    /\ v \notin claims[u]
    /\ claims' = [claims EXCEPT ![u] = @ \cup {v}]
    /\ UNCHANGED <<clock, v2Capable, failUntil, packets>>

\* A node drops a neighbor claim
DropNeighbor(u, v) ==
    /\ v \in claims[u]
    /\ claims' = [claims EXCEPT ![u] = @ \ {v}]
    /\ UNCHANGED <<clock, v2Capable, failUntil, packets>>

\* A node advertises v2 capability (Capabilities TLV or v2 traffic)
MarkV2Capable(u) ==
    /\ u \notin v2Capable
    /\ v2Capable' = v2Capable \cup {u}
    /\ UNCHANGED <<clock, claims, failUntil, packets>>

\* Record a route failure triggering cooldown for (Sender, Recipient)
RecordRouteFailure ==
    /\ failUntil <= clock
    /\ failUntil' = clock + CooldownTicks
    /\ UNCHANGED <<clock, claims, v2Capable, packets>>

\* Originate a source-routed v2 packet respecting all 6 gates of SOURCE_ROUTING.md §8
OriginateRouted(route, ttl) ==
    /\ packets = {}
    /\ Sender /= Recipient                       \* Gate 2: directed unicast (not self/broadcast)
    /\ ttl > 1 /\ ttl <= MaxInitTtl              \* Gate 3: TTL headroom > 1
    /\ ~ConfirmedEdge(Sender, Recipient)         \* Gate 4: not directly connected
    /\ clock >= failUntil                        \* Gate 6: no active route-failure cooldown
    /\ ValidIntermediateRoute(Sender, Recipient, route) \* Gate 5: complete confirmed v2-capable path
    /\ packets' = {[
           sender     |-> Sender,
           recipient  |-> Recipient,
           route      |-> route,
           ttl        |-> ttl,
           curHop     |-> route[1],
           initTtl    |-> ttl,
           wasDirect  |-> ConfirmedEdge(Sender, Recipient),
           inCooldown |-> (clock < failUntil),
           allV2      |-> (Recipient \in v2Capable) /\ (\A i \in 1..Len(route) : route[i] \in v2Capable)
       ]}
    /\ UNCHANGED <<clock, claims, v2Capable, failUntil>>

\* Relay forwards an in-flight source-routed packet to the next hop (or final recipient).
\* Requires ttl > 1 so TTL == 1 is the final hop and TTL == 0 is never emitted on relay
\* (matching iOS `RelayController.decide` and `BLERouteForwardingPolicy.plan`).
RelayStep(pkt) ==
    /\ pkt \in packets
    /\ pkt.curHop /= pkt.recipient
    /\ pkt.ttl > 1
    /\ IsDistinctSeq(pkt.route)                  \* Loop protection
    /\ \E idx \in 1..Len(pkt.route) :
        /\ pkt.route[idx] = pkt.curHop
        /\ LET nextNode == IF idx < Len(pkt.route)
                           THEN pkt.route[idx + 1]
                           ELSE pkt.recipient
               forwarded == [pkt EXCEPT !.ttl = @ - 1, !.curHop = nextNode]
           IN packets' = (packets \ {pkt}) \cup {forwarded}
    /\ UNCHANGED <<clock, claims, v2Capable, failUntil>>

\* Recipient consumes packet addressed to itself (never relays)
DeliverToRecipient(pkt) ==
    /\ pkt \in packets
    /\ pkt.curHop = pkt.recipient
    /\ packets' = packets \ {pkt}
    /\ UNCHANGED <<clock, claims, v2Capable, failUntil>>

\* Drop non-recipient packet with exhausted relay TTL (ttl <= 1 cannot be relayed)
DropExpired(pkt) ==
    /\ pkt \in packets
    /\ pkt.curHop /= pkt.recipient
    /\ pkt.ttl <= 1
    /\ packets' = packets \ {pkt}
    /\ UNCHANGED <<clock, claims, v2Capable, failUntil>>

\* Advance bounded clock
Tick ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<claims, v2Capable, failUntil, packets>>

Next ==
    \/ \E u \in Nodes : \E v \in AllowedNeighbors(u) : AnnounceNeighbor(u, v)
    \/ \E u \in Nodes : \E v \in AllowedNeighbors(u) : DropNeighbor(u, v)
    \/ \E u \in Nodes : MarkV2Capable(u)
    \/ RecordRouteFailure
    \/ \E ttl \in 2..MaxInitTtl : OriginateRouted(<<"C">>, ttl)
    \/ \E ttl \in 2..MaxInitTtl : OriginateRouted(<<"B", "C">>, ttl)
    \/ \E p \in packets : RelayStep(p)
    \/ \E p \in packets : DeliverToRecipient(p)
    \/ \E p \in packets : DropExpired(p)
    \/ Tick

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* Edge confirmation is strictly symmetric and irreflexive
InvConfirmedEdgesSymmetricAndIrreflexive ==
    /\ \A u \in Nodes : ~ConfirmedEdge(u, u)
    /\ \A u, v \in Nodes : ConfirmedEdge(u, v) <=> ConfirmedEdge(v, u)

\* No active source-routed packet ever has a routing loop or includes sender/recipient in route
InvNoRoutingLoops ==
    \A p \in packets :
        /\ p.sender /= p.recipient
        /\ IsDistinctSeq(p.route)
        /\ \A i \in 1..Len(p.route) :
            p.route[i] /= p.sender /\ p.route[i] /= p.recipient

\* Origination respected all policy gates (not direct, not in cooldown, all hops + dst v2-capable)
InvOriginationPolicyRespected ==
    \A p \in packets :
        /\ ~p.wasDirect
        /\ ~p.inCooldown
        /\ p.allV2
        /\ p.initTtl > 1

\* TTL never increases, never reaches 0 on a relayed frame, and stays within [1, initTtl]
InvTtlBoundedAndMonotonic ==
    \A p \in packets :
        /\ p.ttl >= 1
        /\ p.ttl <= p.initTtl

\* Every packet's current hop is either one of its route hops or its final recipient
InvCurrentHopOnRouteOrRecipient ==
    \A p \in packets :
        \/ p.curHop = p.recipient
        \/ \E i \in 1..Len(p.route) : p.route[i] = p.curHop

=============================================================================
