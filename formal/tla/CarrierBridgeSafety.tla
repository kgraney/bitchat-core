------------------------- MODULE CarrierBridgeSafety -------------------------
(*
 * Formal TLA+ safety specification for the BitChat Mesh Bridge & Carrier Relay
 * protocol (`bitchat-protocol/src/bridge.rs`, `BridgeEngine.kt`, `BridgeService.swift`).
 *
 * Models a multi-gateway BLE mesh island connected to a Nostr geo-relay with:
 *   - Per-node opt-in toggle (`enabled`) and compose-level `nearbyOnly` toggle
 *   - Send-time consent snapshots (`BridgeOutboundPolicy`) preventing retroactive
 *     exfiltration of radio-only messages while allowing immediate opt-out
 *   - Two gateways sharing one BLE island (multi-gateway loop-prevention tests)
 *   - Adversarial forged carriers attempting to poison loop/dedup sets
 *   - Radio-vs-Bridge arrival races with untrusted `m`-tag hints
 *
 * Verified invariants:
 *   1. InvOptInConsent       : Radio-only messages NEVER reach relays or TO_BRIDGE
 *   2. InvLoopFreedom        : Mesh-learned downlinks NEVER re-publish or re-broadcast;
 *                              own-published events NEVER downlink-echo on same gateway
 *   3. InvNoForgedPoisoning  : Forged signatures NEVER enter dedup/loop/timeline sets
 *   4. InvRadioWinsOverBridge: Once an authenticated radio copy arrives, no bridged
 *                              alias claiming that hint remains in the timeline
 *   5. InvRebroadcastAtMostOnce: Every event is rebroadcast at most once per gateway
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Nodes,       \* Set of nodes on the BLE island (e.g. {"g1", "g2"})
    MsgIds,      \* Distinct genuine message IDs (e.g. {1, 2})
    Hints        \* Radio stable-message-ID hints (e.g. {1, 2})

VARIABLES
    enabled,            \* [Nodes -> BOOLEAN]
    nearbyOnly,         \* [Nodes -> BOOLEAN]
    \* Per-message metadata for messages authored on the island
    authoredAsRadioOnly,\* SUBSET MsgIds (created while !enabled \/ nearbyOnly)
    msgHint,            \* [MsgIds -> Hints]
    \* Network mediums
    relayEvents,        \* SUBSET MsgIds (events published to geo relays)
    meshDownlinks,      \* SUBSET MsgIds (events broadcast as FROM_BRIDGE on BLE)
    \* Per-node CarrierRelayState loop-prevention & timeline sets
    meshBroadcastIds,   \* [Nodes -> SUBSET MsgIds] (Rule 1)
    publishedIds,       \* [Nodes -> SUBSET MsgIds] (Rule 2)
    rebroadcastIds,     \* [Nodes -> SUBSET MsgIds] (Rule 3)
    rebroadcastCount,   \* [Nodes -> [MsgIds -> Nat]]
    observedRadioHints, \* [Nodes -> SUBSET Hints]
    injectedBridgeMsgs, \* [Nodes -> SUBSET MsgIds]
    forgedSeen          \* SUBSET MsgIds (forged events rejected before cache mutation)

vars == <<
    enabled, nearbyOnly, authoredAsRadioOnly, msgHint,
    relayEvents, meshDownlinks,
    meshBroadcastIds, publishedIds, rebroadcastIds, rebroadcastCount,
    observedRadioHints, injectedBridgeMsgs, forgedSeen
>>

PolicyAllowed(n) == enabled[n] /\ ~nearbyOnly[n]

TypeOK ==
    /\ enabled \in [Nodes -> BOOLEAN]
    /\ nearbyOnly \in [Nodes -> BOOLEAN]
    /\ authoredAsRadioOnly \subseteq MsgIds
    /\ msgHint \in [MsgIds -> Hints]
    /\ relayEvents \subseteq MsgIds
    /\ meshDownlinks \subseteq MsgIds
    /\ meshBroadcastIds \in [Nodes -> SUBSET MsgIds]
    /\ publishedIds \in [Nodes -> SUBSET MsgIds]
    /\ rebroadcastIds \in [Nodes -> SUBSET MsgIds]
    /\ rebroadcastCount \in [Nodes -> [MsgIds -> 0..2]]
    /\ observedRadioHints \in [Nodes -> SUBSET Hints]
    /\ injectedBridgeMsgs \in [Nodes -> SUBSET MsgIds]
    /\ forgedSeen \subseteq MsgIds

Init ==
    /\ enabled = [n \in Nodes |-> FALSE]
    /\ nearbyOnly = [n \in Nodes |-> FALSE]
    /\ authoredAsRadioOnly = {}
    /\ msgHint = [m \in MsgIds |-> m]
    /\ relayEvents = {}
    /\ meshDownlinks = {}
    /\ meshBroadcastIds = [n \in Nodes |-> {}]
    /\ publishedIds = [n \in Nodes |-> {}]
    /\ rebroadcastIds = [n \in Nodes |-> {}]
    /\ rebroadcastCount = [n \in Nodes |-> [m \in MsgIds |-> 0]]
    /\ observedRadioHints = [n \in Nodes |-> {}]
    /\ injectedBridgeMsgs = [n \in Nodes |-> {}]
    /\ forgedSeen = {}

\* User toggles Mesh Bridge on/off (disabling resets nearbyOnly)
ToggleEnabled(n) ==
    /\ enabled' = [enabled EXCEPT ![n] = ~@]
    /\ nearbyOnly' = [nearbyOnly EXCEPT ![n] = FALSE]
    /\ UNCHANGED <<authoredAsRadioOnly, msgHint, relayEvents, meshDownlinks,
                   meshBroadcastIds, publishedIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, injectedBridgeMsgs, forgedSeen>>

\* User toggles Nearby-Only mode while enabled
ToggleNearbyOnly(n) ==
    /\ enabled[n]
    /\ nearbyOnly' = [nearbyOnly EXCEPT ![n] = ~@]
    /\ UNCHANGED <<enabled, authoredAsRadioOnly, msgHint, relayEvents, meshDownlinks,
                   meshBroadcastIds, publishedIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, injectedBridgeMsgs, forgedSeen>>

\* A node authors a local radio-only message (when !enabled \/ nearbyOnly).
\* Because BridgeOutboundPolicy.capture returns Denied, it NEVER reaches relays.
AuthorRadioOnly(n, m) ==
    /\ ~PolicyAllowed(n)
    /\ m \notin relayEvents
    /\ m \notin authoredAsRadioOnly
    /\ authoredAsRadioOnly' = authoredAsRadioOnly \cup {m}
    /\ UNCHANGED <<enabled, nearbyOnly, msgHint, relayEvents, meshDownlinks,
                   meshBroadcastIds, publishedIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, injectedBridgeMsgs, forgedSeen>>

\* A node authors a bridge-opted-in message (requires both snapshot and live policy Allowed)
\* and publishes it to geo relays, marking publishedIds (Rule 2).
AuthorAndBridgePublish(n, m) ==
    /\ PolicyAllowed(n)
    /\ m \notin authoredAsRadioOnly
    /\ m \notin relayEvents
    /\ m \notin meshBroadcastIds[n]   \* Rule 1
    /\ m \notin publishedIds[n]       \* Rule 2
    /\ relayEvents' = relayEvents \cup {m}
    /\ publishedIds' = [publishedIds EXCEPT ![n] = @ \cup {m}]
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, meshDownlinks,
                   meshBroadcastIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, injectedBridgeMsgs, forgedSeen>>

\* Remote island publishes an event m directly onto the geo relay (not authored radio-only here)
RemoteIslandPublish(m) ==
    /\ m \notin authoredAsRadioOnly
    /\ m \notin relayEvents
    /\ relayEvents' = relayEvents \cup {m}
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, meshDownlinks,
                   meshBroadcastIds, publishedIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, injectedBridgeMsgs, forgedSeen>>

\* Node receives genuine event m from geo relay subscription:
\* - Must be enabled
\* - Must not be in publishedIds[n] (Rule 2) or meshBroadcastIds[n] (Rule 1) or rebroadcastIds[n] (Rule 3)
\* - Injects into local timeline iff no radio copy with msgHint[m] already observed
\* - Downlink-rebroadcasts onto BLE iff not suppressed by radio copy and not already rebroadcast
RelayDownlinkAndInject(n, m) ==
    /\ enabled[n]
    /\ m \in relayEvents
    /\ m \notin meshBroadcastIds[n]
    /\ m \notin publishedIds[n]
    /\ m \notin rebroadcastIds[n]
    /\ LET hasRadio == msgHint[m] \in observedRadioHints[n]
       IN
       /\ injectedBridgeMsgs' = [injectedBridgeMsgs EXCEPT ![n] =
              IF hasRadio THEN @ ELSE @ \cup {m}]
       /\ meshDownlinks' = IF hasRadio THEN meshDownlinks ELSE meshDownlinks \cup {m}
       /\ rebroadcastIds' = [rebroadcastIds EXCEPT ![n] =
              IF hasRadio THEN @ ELSE @ \cup {m}]
       /\ rebroadcastCount' = [rebroadcastCount EXCEPT ![n][m] =
              IF hasRadio THEN @ ELSE @ + 1]
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, relayEvents,
                   meshBroadcastIds, publishedIds, observedRadioHints, forgedSeen>>

\* Passive BLE reception of FROM_BRIDGE downlink (active even when enabled[n] = FALSE!).
\* Marks meshBroadcastIds[n] AFTER signature check (Rule 1), preventing re-publish/re-broadcast.
ReceiveMeshDownlink(n, m) ==
    /\ m \in meshDownlinks
    /\ m \notin publishedIds[n]
    /\ m \notin meshBroadcastIds[n]
    /\ meshBroadcastIds' = [meshBroadcastIds EXCEPT ![n] = @ \cup {m}]
    /\ LET hasRadio == msgHint[m] \in observedRadioHints[n]
       IN injectedBridgeMsgs' = [injectedBridgeMsgs EXCEPT ![n] =
              IF hasRadio THEN @ ELSE @ \cup {m}]
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, relayEvents,
                   meshDownlinks, publishedIds, rebroadcastIds, rebroadcastCount,
                   observedRadioHints, forgedSeen>>

\* Authenticated radio broadcast arrives for hint h: records observedRadioHints and
\* evicts EVERY earlier bridged row claiming hint h (Radio-Wins invariant).
ReceiveAuthenticatedRadio(n, h) ==
    /\ observedRadioHints' = [observedRadioHints EXCEPT ![n] = @ \cup {h}]
    /\ injectedBridgeMsgs' = [injectedBridgeMsgs EXCEPT ![n] =
           {m \in @ : msgHint[m] # h}]
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, relayEvents,
                   meshDownlinks, meshBroadcastIds, publishedIds, rebroadcastIds,
                   rebroadcastCount, forgedSeen>>

\* Adversarial forged carrier with invalid Schnorr signature for message ID m:
\* MUST fail closed before mutating any loop/dedup/timeline set.
ForgedCarrierRejected(m) ==
    /\ m \notin forgedSeen
    /\ forgedSeen' = forgedSeen \cup {m}
    /\ UNCHANGED <<enabled, nearbyOnly, authoredAsRadioOnly, msgHint, relayEvents,
                   meshDownlinks, meshBroadcastIds, publishedIds, rebroadcastIds,
                   rebroadcastCount, observedRadioHints, injectedBridgeMsgs>>

Next ==
    \/ \E n \in Nodes : ToggleEnabled(n)
    \/ \E n \in Nodes : ToggleNearbyOnly(n)
    \/ \E n \in Nodes, m \in MsgIds : AuthorRadioOnly(n, m)
    \/ \E n \in Nodes, m \in MsgIds : AuthorAndBridgePublish(n, m)
    \/ \E m \in MsgIds : RemoteIslandPublish(m)
    \/ \E n \in Nodes, m \in MsgIds : RelayDownlinkAndInject(n, m)
    \/ \E n \in Nodes, m \in MsgIds : ReceiveMeshDownlink(n, m)
    \/ \E n \in Nodes, h \in Hints : ReceiveAuthenticatedRadio(n, h)
    \/ \E m \in MsgIds : ForgedCarrierRejected(m)

Spec == Init /\ [][Next]_vars

\* --- SAFETY INVARIANTS ---

\* 1. Radio-only messages never leak to Nostr relays or FROM_BRIDGE downlinks.
InvOptInConsent ==
    /\ authoredAsRadioOnly \cap relayEvents = {}
    /\ authoredAsRadioOnly \cap meshDownlinks = {}

\* 2. Loop freedom: no gateway ever publishes an event learned from a mesh broadcast
\*    (or accepts its own published event as a mesh broadcast), and no gateway ever
\*    downlink-rebroadcasts an event it published itself.
InvLoopFreedom ==
    \A n \in Nodes :
        /\ meshBroadcastIds[n] \cap publishedIds[n] = {}
        /\ publishedIds[n] \cap rebroadcastIds[n] = {}

\* 3. Rebroadcast at most once per gateway per event.
InvRebroadcastAtMostOnce ==
    \A n \in Nodes, m \in MsgIds :
        rebroadcastCount[n][m] <= 1

\* 4. Radio-wins invariant: no bridged row claiming hint h exists once radio copy h arrived.
InvRadioWinsOverBridge ==
    \A n \in Nodes : \A m \in injectedBridgeMsgs[n] :
        msgHint[m] \notin observedRadioHints[n]

\* 5. Forged rejection invariant: a forged event alone never poisons relay/mesh/dedup sets.
InvNoForgedPoisoning ==
    \A m \in forgedSeen :
        m \notin relayEvents =>
            /\ m \notin meshDownlinks
            /\ \A n \in Nodes :
                /\ m \notin meshBroadcastIds[n]
                /\ m \notin publishedIds[n]
                /\ m \notin rebroadcastIds[n]
                /\ m \notin injectedBridgeMsgs[n]

=============================================================================
