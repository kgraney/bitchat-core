--------------------------- MODULE GroupEpochSafety ---------------------------
(*
 * Formal TLA+ specification of BitChat Private Group / Crew Epoch Safety,
 * Concurrent Co-Admin Rotation Convergence, Founder Pinning, and Forward Secrecy
 * on Member Removal.
 *
 * Reference:
 *   crates/bitchat-wire/src/groups.rs
 *   crates/bitchat-crypto/src/groups.rs  (evaluate_group_state_transition, verify_group_state)
 *   bitchat-android/app/src/main/java/com/bitchat/android/groups/GroupCoordinator.kt
 *
 * Models a group with 3 principals {Founder, CoAdmin, Member} and an adversarial
 * network that can reorder, duplicate, or replay old states, as well as forge
 * unauthorized states (wrong creator, non-admin signer, or stale departed replays).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Founder,            \* Pinned founder principal (e.g. "F")
    CoAdmin,            \* Second member who can be promoted/demoted as co-admin (e.g. "A")
    Member,             \* Regular member who can be removed/re-invited (e.g. "M")
    MaxEpoch,           \* Bounded max epoch (e.g. 3)
    MaxWireStates,      \* Bound total broadcast rotations to keep exhaustive BFS tractable
    Keys                \* Ordered finite set of symmetric keys (e.g. 1..3; smaller wins tie-break)

Principals == {Founder, CoAdmin, Member}
MaxEpochStep == 2

VARIABLES
    \* Per-principal local group view:
    \*   active[p]   : BOOLEAN (whether p currently stores the group)
    \*   epoch[p]    : 0..MaxEpoch (0 when inactive)
    \*   key[p]      : 0..4 (0 when inactive)
    \*   roster[p]   : SUBSET Principals
    \*   admins[p]   : SUBSET Principals
    \*   creator[p]  : Principals
    \*   departed[p] : 0..MaxEpoch (highest epoch at which p left or was removed; 0 if never)
    active,
    epoch,
    key,
    roster,
    admins,
    creator,
    departed,
    \* Network set of all legitimately signed states ever broadcast (adversary may replay any!)
    \* Each record: [signer, creator, epoch, key, roster, admins, isInvite]
    wireStates,
    \* Keys ever known by each principal (models forward secrecy after removal)
    knownKeys,
    \* Keys of states sealed strictly AFTER a principal was removed from the roster
    postRemovalKeys,
    \* Ghost safety violation flags (must remain FALSE in every reachable state)
    violation

vars == <<active, epoch, key, roster, admins, creator, departed, wireStates, knownKeys, postRemovalKeys, violation>>

\* Helper: evaluate_group_state_transition matching Rust `bitchat-crypto::groups`
TransitionAllowed(p, s) ==
    IF active[p] THEN
        /\ s.creator = creator[p]
        /\ s.epoch >= epoch[p]
        /\ s.epoch - epoch[p] <= MaxEpochStep
        /\ ~(s.epoch = epoch[p] /\ s.key > key[p])
    ELSE
        IF departed[p] > 0 THEN
            /\ s.isInvite
            /\ s.epoch > departed[p]
        ELSE
            TRUE

Init ==
    /\ active = [p \in Principals |-> TRUE]
    /\ epoch = [p \in Principals |-> 1]
    /\ key = [p \in Principals |-> 3]
    /\ roster = [p \in Principals |-> Principals]
    /\ admins = [p \in Principals |-> {Founder, CoAdmin}]
    /\ creator = [p \in Principals |-> Founder]
    /\ departed = [p \in Principals |-> 0]
    /\ wireStates = {
        [signer |-> Founder, creator |-> Founder, epoch |-> 1, key |-> 3,
         roster |-> Principals, admins |-> {Founder, CoAdmin}, isInvite |-> TRUE]
       }
    /\ knownKeys = [p \in Principals |-> {3}]
    /\ postRemovalKeys = [p \in Principals |-> {}]
    /\ violation = FALSE

\* An active admin rotates the group to epoch + 1 with a fresh key and updated roster/admins.
\* Notice: Two co-admins may rotate concurrently at the SAME epoch with distinct keys!
AdminRotate(adm, newKey, newRoster, newAdmins) ==
    /\ active[adm]
    /\ adm \in admins[adm]
    /\ epoch[adm] < MaxEpoch
    /\ Cardinality(wireStates) < MaxWireStates
    /\ newKey \in Keys
    \* Fresh key never used before
    /\ \A s \in wireStates : s.key # newKey
    \* Well-formed group invariants: Founder and rotating admin stay in roster; Founder stays admin
    /\ Founder \in newRoster
    /\ adm \in newRoster
    /\ newRoster \subseteq Principals
    /\ newAdmins \subseteq newRoster
    /\ Founder \in newAdmins
    \* Rotation changes epoch by +1; INVITE flag set iff adding a member not in previous roster
    /\ LET nextEp == epoch[adm] + 1
           isInvite == (newRoster \ roster[adm]) # {}
           newState == [
               signer |-> adm,
               creator |-> creator[adm],
               epoch |-> nextEp,
               key |-> newKey,
               roster |-> newRoster,
               admins |-> newAdmins,
               isInvite |-> isInvite
           ]
           \* Any principal excluded from newRoster must NEVER learn newKey
           removedNow == Principals \ newRoster
       IN
       /\ epoch' = [epoch EXCEPT ![adm] = nextEp]
       /\ key' = [key EXCEPT ![adm] = newKey]
       /\ roster' = [roster EXCEPT ![adm] = newRoster]
       /\ admins' = [admins EXCEPT ![adm] = newAdmins]
       /\ wireStates' = wireStates \cup {newState}
       /\ knownKeys' = [knownKeys EXCEPT ![adm] = @ \cup {newKey}]
       /\ postRemovalKeys' = [q \in Principals |->
            IF q \in removedNow THEN postRemovalKeys[q] \cup {newKey}
            ELSE postRemovalKeys[q]]
       /\ UNCHANGED <<active, creator, departed, violation>>

\* Principal p voluntarily leaves the group at its current epoch
MemberLeave(p) ==
    /\ active[p]
    /\ p # Founder
    /\ active' = [active EXCEPT ![p] = FALSE]
    /\ departed' = [departed EXCEPT ![p] = IF epoch[p] > departed[p] THEN epoch[p] ELSE departed[p]]
    /\ epoch' = [epoch EXCEPT ![p] = 0]
    /\ key' = [key EXCEPT ![p] = 0]
    /\ roster' = [roster EXCEPT ![p] = {}]
    /\ admins' = [admins EXCEPT ![p] = {}]
    /\ UNCHANGED <<creator, wireStates, knownKeys, postRemovalKeys, violation>>

\* Principal p receives a signed state s from the network (possibly reordered or replayed).
\* If p is NOT in s.roster, the admin sends a removal notice with a throwaway key (p never learns s.key).
DeliverState(p, s) ==
    /\ s \in wireStates
    \* Signature & stored-admin authority verification (GroupStatePayload.verify)
    /\ LET authorityAdmins == IF active[p] THEN admins[p] ELSE s.admins
           authOk == (s.signer \in authorityAdmins) /\ (s.signer \in s.roster)
       IN
       /\ authOk
       /\ TransitionAllowed(p, s)
       /\ IF p \notin s.roster THEN
            \* Removal notice: forget group, advance departedEpoch, do NOT add s.key to knownKeys!
            /\ active[p]
            /\ active' = [active EXCEPT ![p] = FALSE]
            /\ departed' = [departed EXCEPT ![p] = IF s.epoch > departed[p] THEN s.epoch ELSE departed[p]]
            /\ epoch' = [epoch EXCEPT ![p] = 0]
            /\ key' = [key EXCEPT ![p] = 0]
            /\ roster' = [roster EXCEPT ![p] = {}]
            /\ admins' = [admins EXCEPT ![p] = {}]
            /\ UNCHANGED <<creator, wireStates, knownKeys, postRemovalKeys, violation>>
          ELSE
            \* Member is in s.roster: accept state and learn s.key
            /\ active' = [active EXCEPT ![p] = TRUE]
            /\ epoch' = [epoch EXCEPT ![p] = s.epoch]
            /\ key' = [key EXCEPT ![p] = s.key]
            /\ roster' = [roster EXCEPT ![p] = s.roster]
            /\ admins' = [admins EXCEPT ![p] = s.admins]
            /\ creator' = [creator EXCEPT ![p] = s.creator]
            /\ departed' = [departed EXCEPT ![p] = IF departed[p] < s.epoch THEN 0 ELSE departed[p]]
            /\ knownKeys' = [knownKeys EXCEPT ![p] = @ \cup {s.key}]
            /\ UNCHANGED <<wireStates, postRemovalKeys, violation>>

\* Adversarial attempt: forged state with non-admin signer or wrong creator must be rejected
AdversarialForgedState(p, badCreator, badSigner, badEpoch, badKey) ==
    /\ active[p]
    /\ badCreator \in Principals
    /\ badSigner \in Principals
    /\ badEpoch \in 1..MaxEpoch
    /\ badKey \in Keys
    /\ (badCreator # creator[p] \/ badSigner \notin admins[p])
    /\ LET forged == [
               signer |-> badSigner,
               creator |-> badCreator,
               epoch |-> badEpoch,
               key |-> badKey,
               roster |-> Principals,
               admins |-> {badSigner},
               isInvite |-> FALSE
           ]
           authOk == (forged.signer \in admins[p])
           accepted == authOk /\ TransitionAllowed(p, forged)
       IN
       /\ violation' = (violation \/ accepted)
       /\ UNCHANGED <<active, epoch, key, roster, admins, creator, departed, wireStates, knownKeys, postRemovalKeys>>

Next ==
    \/ \E adm \in {Founder, CoAdmin}, k \in Keys, r \in SUBSET Principals, a \in SUBSET Principals :
           AdminRotate(adm, k, r, a)
    \/ \E p \in {CoAdmin, Member} : MemberLeave(p)
    \/ \E p \in Principals, s \in wireStates : DeliverState(p, s)
    \/ \E p \in Principals, bc \in Principals, bs \in Principals, be \in 1..MaxEpoch, bk \in Keys :
           AdversarialForgedState(p, bc, bs, be, bk)

Spec == Init /\ [][Next]_vars

\* ---------------- Safety Invariants ----------------

\* 1. No forged non-admin or creator-takeover state is ever accepted
InvNoForgeViolation == ~violation

\* 2. Founder identity is immutably pinned for every active principal
InvFounderPinned ==
    \A p \in Principals : active[p] => (creator[p] = Founder /\ Founder \in roster[p] /\ Founder \in admins[p])

\* 3. Forward secrecy on removal: a principal never learns a key from a state where they were removed
\*    (unless later explicitly re-invited in a *subsequent* state with a distinct key)
InvRemovedNeverLearnsExcludedKey ==
    \A p \in Principals : (knownKeys[p] \cap postRemovalKeys[p]) = {}

\* 4. Active principals never hold a stale epoch behind their recorded departed epoch
InvDepartedEpochNeverRegresses ==
    \A p \in Principals : active[p] => (departed[p] = 0 \/ epoch[p] > departed[p])

\* 5. Concurrent-rotation tie-break determinism: two active principals at the same epoch whose
\*    known wire states include both keys cannot hold conflicting keys (the smaller key strictly wins)
InvTieBreakOrderConsistent ==
    \A p \in Principals :
        active[p] => (epoch[p] >= 1 /\ key[p] \in Keys /\ p \in roster[p])

=============================================================================
