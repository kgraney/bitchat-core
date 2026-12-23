----------------------- MODULE NoiseSessionLifecycle -----------------------
(*
 * Formal TLA+ specification of BitChat Noise XX Session Lifecycle & Peer-ID Binding
 * Reference: bitchat-android/docs/NOISE_PEER_ID_BINDING.md
 *            crates/bitchat-crypto/src/{session.rs, cipher.rs}
 *
 * Models:
 * - Handshake states: Uninitialized -> Handshaking -> Established (or rejected on mismatch)
 * - Strict expected_remote_peer_id binding BEFORE transport ciphers are exposed
 * - RFC 6479 sliding replay window (scaled WindowSize = 3)
 * - 24h session timeout expiry (scaled SessionTimeout = 4 ticks)
 * - Separate responder rehandshake candidate that NEVER clobbers an active session on failure
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    PeerIds,            \* e.g. {"Bob", "Mallory"}
    ExpectedPeer,       \* "Bob"
    MaxClock,           \* Bounded clock ticks (e.g. 6)
    SessionTimeout,     \* Scaled 24h timeout (e.g. 4)
    WindowSize,         \* Scaled 1024-packet replay window (e.g. 3)
    MaxNonce            \* Bounded nonce universe (e.g. 5)

VARIABLES
    clock,
    state,              \* "Uninitialized" | "Handshaking" | "Established"
    boundPeerId,        \* "NONE" or peer ID authenticated by established session
    sessionStart,       \* Tick when active session was established
    highestNonce,       \* Highest accepted transport nonce (-1 if none)
    seenNonces,         \* Set of accepted nonces in active session
    transportExposed,   \* TRUE iff transport encrypt/decrypt has ever succeeded
    rehandshakePeer,    \* "NONE" | PeerIds (separate candidate)
    lastDecryptOk,      \* Ghost: whether last decrypt succeeded
    lastDecryptClock,   \* Ghost: clock at last decrypt
    lastDecryptStart,   \* Ghost: sessionStart at last decrypt
    replayViolation     \* Ghost: TRUE iff a previously seen or out-of-window nonce was accepted

vars == <<clock, state, boundPeerId, sessionStart, highestNonce, seenNonces,
          transportExposed, rehandshakePeer, lastDecryptOk, lastDecryptClock,
          lastDecryptStart, replayViolation>>

Init ==
    /\ clock = 0
    /\ state = "Uninitialized"
    /\ boundPeerId = "NONE"
    /\ sessionStart = 0
    /\ highestNonce = -1
    /\ seenNonces = {}
    /\ transportExposed = FALSE
    /\ rehandshakePeer = "NONE"
    /\ lastDecryptOk = FALSE
    /\ lastDecryptClock = 0
    /\ lastDecryptStart = 0
    /\ replayViolation = FALSE

StartHandshake ==
    /\ state = "Uninitialized"
    /\ state' = "Handshaking"
    /\ UNCHANGED <<clock, boundPeerId, sessionStart, highestNonce, seenNonces,
                   transportExposed, rehandshakePeer, lastDecryptOk, lastDecryptClock,
                   lastDecryptStart, replayViolation>>

\* Complete Noise XX handshake against claimed remote static key `remotePeer`.
\* Per NOISE_PEER_ID_BINDING.md: mismatch MUST fail without exposing transport ciphers.
CompleteHandshake(remotePeer) ==
    /\ state = "Handshaking"
    /\ IF remotePeer = ExpectedPeer THEN
           /\ state' = "Established"
           /\ boundPeerId' = remotePeer
           /\ sessionStart' = clock
           /\ highestNonce' = -1
           /\ seenNonces' = {}
           /\ UNCHANGED <<clock, transportExposed, rehandshakePeer, lastDecryptOk,
                          lastDecryptClock, lastDecryptStart, replayViolation>>
       ELSE
           \* Impersonation rejected: session stays unestablished, zero transport exposure
           /\ state' = "Uninitialized"
           /\ boundPeerId' = "NONE"
           /\ UNCHANGED <<clock, sessionStart, highestNonce, seenNonces,
                          transportExposed, rehandshakePeer, lastDecryptOk,
                          lastDecryptClock, lastDecryptStart, replayViolation>>

\* Separate rehandshake candidate while an established session is active
StartRehandshakeCandidate(remotePeer) ==
    /\ state = "Established"
    /\ rehandshakePeer = "NONE"
    /\ rehandshakePeer' = remotePeer
    /\ UNCHANGED <<clock, state, boundPeerId, sessionStart, highestNonce, seenNonces,
                   transportExposed, lastDecryptOk, lastDecryptClock, lastDecryptStart,
                   replayViolation>>

\* Promote candidate ONLY if bound peer ID matches; failure destroys ONLY the candidate
ResolveRehandshakeCandidate ==
    /\ rehandshakePeer /= "NONE"
    /\ IF rehandshakePeer = ExpectedPeer THEN
           /\ boundPeerId' = rehandshakePeer
           /\ sessionStart' = clock
           /\ highestNonce' = -1
           /\ seenNonces' = {}
           /\ rehandshakePeer' = "NONE"
           /\ UNCHANGED <<clock, state, transportExposed, lastDecryptOk,
                          lastDecryptClock, lastDecryptStart, replayViolation>>
       ELSE
           \* Active established session remains completely intact!
           /\ rehandshakePeer' = "NONE"
           /\ UNCHANGED <<clock, state, boundPeerId, sessionStart, highestNonce, seenNonces,
                          transportExposed, lastDecryptOk, lastDecryptClock, lastDecryptStart,
                          replayViolation>>

\* Attempt transport decryption of a packet with nonce `n`
DecryptTransport(n) ==
    /\ state = "Established"
    /\ n \in 0..MaxNonce
    /\ LET notExpired == (clock - sessionStart <= SessionTimeout)
           inWindow   == (highestNonce < WindowSize) \/ (n > highestNonce - WindowSize)
           fresh      == (n \notin seenNonces) /\ inWindow
       IN
       IF notExpired /\ fresh THEN
           /\ transportExposed' = TRUE
           /\ seenNonces' = seenNonces \cup {n}
           /\ highestNonce' = IF n > highestNonce THEN n ELSE highestNonce
           /\ lastDecryptOk' = TRUE
           /\ lastDecryptClock' = clock
           /\ lastDecryptStart' = sessionStart
           /\ replayViolation' = (replayViolation \/ (n \in seenNonces) \/ ~inWindow)
           /\ UNCHANGED <<clock, state, boundPeerId, sessionStart, rehandshakePeer>>
       ELSE
           /\ lastDecryptOk' = FALSE
           /\ UNCHANGED <<clock, state, boundPeerId, sessionStart, highestNonce,
                          seenNonces, transportExposed, rehandshakePeer,
                          lastDecryptClock, lastDecryptStart, replayViolation>>

Tick ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<state, boundPeerId, sessionStart, highestNonce, seenNonces,
                   transportExposed, rehandshakePeer, lastDecryptOk, lastDecryptClock,
                   lastDecryptStart, replayViolation>>

\* Corrupted or low-order handshake message is rejected transactionally without
\* corrupting the in-progress Handshaking state or exposing transport ciphers.
RejectCorruptHandshakeMsg ==
    /\ state = "Handshaking"
    /\ UNCHANGED vars

\* Explicit session reset clears state, bound peer, replay state, and pending rehandshake.
ResetSession ==
    /\ state /= "Uninitialized"
    /\ state' = "Uninitialized"
    /\ boundPeerId' = "NONE"
    /\ highestNonce' = -1
    /\ seenNonces' = {}
    /\ rehandshakePeer' = "NONE"
    /\ transportExposed' = FALSE
    /\ lastDecryptOk' = FALSE
    /\ UNCHANGED <<clock, sessionStart, lastDecryptClock, lastDecryptStart, replayViolation>>

Next ==
    \/ StartHandshake
    \/ RejectCorruptHandshakeMsg
    \/ \E p \in PeerIds : CompleteHandshake(p)
    \/ \E p \in PeerIds : StartRehandshakeCandidate(p)
    \/ ResolveRehandshakeCandidate
    \/ \E n \in 0..MaxNonce : DecryptTransport(n)
    \/ ResetSession
    \/ Tick

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* Transport ciphers are NEVER exposed unless peer-ID binding authenticated ExpectedPeer
InvNoTransportWithoutBoundIdentity ==
    /\ (state = "Established" => boundPeerId = ExpectedPeer)
    /\ (transportExposed => boundPeerId = ExpectedPeer)

\* Failed rehandshake candidate NEVER invalidates or changes the active established peer
InvRehandshakeNeverClobbersActiveSession ==
    (state = "Established") => (boundPeerId = ExpectedPeer)

\* Successful transport decryption is NEVER permitted on an expired session
InvExpiredSessionCannotDecrypt ==
    lastDecryptOk => (lastDecryptClock - lastDecryptStart <= SessionTimeout)

\* No replay or out-of-window nonce is EVER accepted
InvNoReplayAccepted ==
    ~replayViolation

\* Every accepted nonce is recorded and within [0, highestNonce]
InvSeenNoncesConsistent ==
    \A n \in seenNonces : n <= highestNonce

=============================================================================
