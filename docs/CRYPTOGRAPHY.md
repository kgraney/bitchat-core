# Cryptography

`bitchat-core` implements all BitChat cryptographic operations in **pure Rust** across [`crates/bitchat-crypto`](../crates/bitchat-crypto) (Noise Protocol sessions, Ed25519 signatures, verification QR/challenges, Groups & Crews AEAD/dual-signing, Blossom AES-256-GCM remote media, peer ID rotation & courier tags, and legacy PBKDF2 channel encryption) and [`crates/bitchat-nostr`](../crates/bitchat-nostr) (secp256k1/Schnorr, NIP-44 v2, legacy `v2:` AEAD, NIP-17/59 gift-wrapping, Place Feed, Blossom BUD-01/02/11, Friend Invites, and Nostr interop).

All secret key material is zeroized on `Drop` and after intermediate key derivations via `zeroize`; all randomness is drawn directly from the OS CSPRNG via `getrandom`.

## Contents

- [1. Key Hierarchy & Peer Identity](#1-key-hierarchy--peer-identity)
- [2. Noise Protocol Framework (`bitchat-crypto`)](#2-noise-protocol-framework-bitchat-crypto)
  - [Supported Patterns & Cipher Suite](#supported-patterns--cipher-suite)
  - [Cryptographic Hardening](#cryptographic-hardening)
  - [Transport Framing & RFC 6479 Replay Protection](#transport-framing--rfc-6479-replay-protection)
  - [`NoiseSession` Lifecycle & Peer-ID Binding](#noisesession-lifecycle--peer-id-binding)
- [3. Ed25519 Mesh Signatures & Peer Verification](#3-ed25519-mesh-signatures--peer-verification)
- [4. Groups & Crews Cryptography (`groups.rs`)](#4-groups--crews-cryptography-groupsrs)
- [5. Encrypted Remote Media, Peer Rotation & Channel Encryption](#5-encrypted-remote-media-peer-rotation--channel-encryption)
  - [Blossom Encrypted Remote Media (`remote_media.rs`)](#blossom-encrypted-remote-media-remote_mediars)
  - [Courier Tags, Prekeys & Peer ID Rotation (`peer_rotation.rs`)](#courier-tags-prekeys--peer-id-rotation-peer_rotationrs)
  - [Legacy Password-Protected Channel Encryption (`channel_encryption.rs`)](#legacy-password-protected-channel-encryption-channel_encryptionrs)
- [6. Nostr Cryptography, Envelopes & Interop (`bitchat-nostr`)](#6-nostr-cryptography-envelopes--interop-bitchat-nostr)
  - [secp256k1, BIP-340 Schnorr & Bech32](#secp256k1-bip-340-schnorr--bech32)
  - [NIP-44 v2 Authenticated Encryption](#nip-44-v2-authenticated-encryption)
  - [Legacy BitChat `v2:` Envelope Compatibility](#legacy-bitchat-v2-envelope-compatibility)
  - [NIP-17 / NIP-59 Gift-Wrapping & `bitchat1:` Embedded Packets](#nip-17--nip-59-gift-wrapping--bitchat1-embedded-packets)
  - [NIP-01 Relay Admission, Quarantine & Anti-Eclipse Geo-Relay Directory](#nip-01-relay-admission-quarantine--anti-eclipse-geo-relay-directory)
  - [Favorites, Friend Invites, Place Feed, Blossom Auth & Kind-10050 Interop](#favorites-friend-invites-place-feed-blossom-auth--kind-10050-interop)
- [7. Memory Zeroization Summary](#7-memory-zeroization-summary)

---

## 1. Key Hierarchy & Peer Identity

Every BitChat peer maintains three independent keypairs with strict domain separation:

| Keypair | Primitive | Crate | Purpose |
|---|---|---|---|
| **Noise Static Identity** | X25519 (`x25519-dalek`) | `bitchat-crypto` | Authenticated key exchange in Noise `XX`/`IK`/`X`; **defines the peer's canonical mesh identity** |
| **Mesh Signing Key** | Ed25519 (`ed25519-dalek`) | `bitchat-crypto` | Signs public mesh packets, verification QRs/responses, group messages/states, prekey bundles, and peer-rotation bindings |
| **Nostr Identity** | secp256k1 (`k256`) | `bitchat-nostr` | BIP-340 Schnorr event signing, NIP-44 v2 / legacy `v2:` ECDH, Blossom BUD-01/02/11 auth, `npub`/`nsec` Bech32 encoding |

### Peer ID & Fingerprint Derivation (`bitchat-wire::peer`)

```math
\text{fingerprint} = \text{SHA-256}(\text{pk}_{\text{X25519}}) \in \{0,1\}^{256},
\qquad
\text{peer\_id} = \text{fingerprint}[0..8] \in \{0,1\}^{64}
```

- **Full Fingerprint:** 32 bytes (64 lowercase hex characters)
- **Short Routing Peer ID:** First 8 bytes (16 lowercase hex characters)

Because the short routing `PeerID` is derived directly from the Noise X25519 static public key, an attacker cannot impersonate a peer's ID during a Noise handshake without possessing that peer's X25519 private key.

---

## 2. Noise Protocol Framework (`bitchat-crypto`)

### Supported Patterns & Cipher Suite

`bitchat-crypto` implements **Noise Protocol Framework Revision 34** over `25519_ChaChaPoly_SHA256` (`X25519`, `ChaCha20-Poly1305`, `SHA-256`):

| Pattern | Protocol Name | Handshake Messages | Primary Use Case |
|---|---|---|---|
| **`XX`** | `Noise_XX_25519_ChaChaPoly_SHA256` | `-> e`, `<- e, ee, s, es`, `-> s, se` | Standard BitChat BLE/mesh mutual authentication (no prior key required) |
| **`IK`** | `Noise_IK_25519_ChaChaPoly_SHA256` | `<- s` (pre); `-> e, es, s, ss`, `<- e, ee, se` | 1-RTT mutual auth when responder's static key is already known |
| **`NK`** | `Noise_NK_25519_ChaChaPoly_SHA256` | `<- s` (pre); `-> e, es`, `<- e, ee` | Anonymous initiator to known responder static key |
| **`X`** | `Noise_X_25519_ChaChaPoly_SHA256` | `<- s` (pre); `-> e, es, s, ss` | One-way authenticated sealing (`seal_one_way_x` / `open_one_way_x`) for courier envelopes |

```mermaid
sequenceDiagram
    participant A as Initiator (Alice)
    participant B as Responder (Bob)
    A->>B: 1. m1: e
    B->>A: 2. m2: e, ee, s, es (Bob proves static key)
    A->>B: 3. m3: s, se (Alice proves static key)
    Note over A,B: Both verify expected_remote_peer_id BEFORE exposing Split() transport ciphers
```

### Cryptographic Hardening

- **Low-Order & Blacklisted X25519 Key Rejection (`validate_x25519_public_key`, `x25519_dh`):** Constant-time validation rejects wrong lengths, all 15 blacklisted X25519 points (14 RFC 7748 low-order/MSB-set points plus `[0xFF; 32]`, proven in Kani), and any all-zero Diffie-Hellman output (`CryptoError::WeakPublicKey`).
- **ChaCha20-Poly1305 Nonce Encoding (Noise Rev 34 §4.1):**
  $`\text{nonce}_{96} = \texttt{0x00000000} \parallel \text{LE}_{64}(n)`$ (proven zero-prefixed and strictly injective over all $`n \in [0, 2^{64}-1]`$ in Kani).
- **Standard Noise Rekey:**
  $`k' = \text{ENCRYPT}(k,\; 2^{64} - 1,\; \text{ad} = \varepsilon,\; \text{pt} = 0^{256})[0..32]`$, immediately zeroizing the superseded key.
- **Official Vector Parity:** Verified against official Noise test vectors in [`spec/noise-test-vectors.json`](../spec/noise-test-vectors.json) using `NoiseHandshakeState::new_with_fixed_ephemeral`.

### Transport Framing & RFC 6479 Replay Protection

Because BLE and multi-hop mesh links reorder and drop packets, Noise transport sessions carry an explicit **4-byte big-endian nonce** on the wire:

```mermaid
flowchart LR
    subgraph Frame["BitChat Noise Transport Frame (20 B total overhead)"]
        N["nonce (4 B BE u32)"] --- C["ciphertext (N bytes)"] --- T["Poly1305 tag (16 B)"]
    end
```

- **Outbound Nonce Ceiling:** Increments monotonically and fails with `CryptoError::NonceExceeded` before reaching `u32::MAX`.
- **1024-Packet Circular-Bitmap Sliding Window (`REPLAY_WINDOW_SIZE = 1024`):**
  - Stored as a WireGuard/RFC 6479-style 32-word × 64-bit circular ring (`replay_ring: [u64; 32]`, 2048 bit slots for word-aligned sliding advance).
  - **Pre-AEAD Check:** Rejects any duplicate nonce or stale nonce satisfying $`h \ge 1024 \land n \le h - 1024`$ before running decryption.
  - **Atomic Post-AEAD Commit:** `mark_nonce_as_seen(received)` executes **only after** Poly1305 authentication succeeds. Forged packets carrying arbitrary huge nonces can **never** advance `highest_received_nonce` or evict legitimate in-flight packets.
  - **Formally Verified:** Kani proves exact equivalence to an idealized set-based RFC 6479 specification over all $`(n_1, n_2, n_3) \in [0, 2^{64}-1]^3`$ plus ring wraparound; `proptest` fuzzes arbitrary nonce streams against a `HashSet` oracle.

### `NoiseSession` Lifecycle & Peer-ID Binding

`NoiseSession` (`crates/bitchat-crypto/src/session.rs`) manages the full handshake-to-transport lifecycle with an explicit clock (`now_ms: u64`):

1. **Pre-Exposure Peer-ID Binding:** When `expected_remote_peer_id: Some([u8; 8])` is set, handshake completion derives `short_peer_id_bytes(&remote_static_pub)` and enforces equality **before** transitioning to `NoiseSessionState::Established` or storing transport ciphers (`NoiseSessionLifecycle.tla`).
2. **Channel-Binding Session Token:** Exposes the 32-byte final `handshake_hash` (`h`) for SAS/QR verification and peer-state `0x21` generation binding.
3. **Payload Size Ceilings & `.privateFile` Extension:** Handshake messages capped at `2_048` B; standard transport plaintext capped at `65_535` B; `.privateFile` extension allows up to `MAX_PRIVATE_FILE_PLAINTEXT_SIZE` (~1.18 MiB minus outer/transport overhead) **only** when plaintext begins with `NoisePayloadType::PrivateFile (0x20)` or its prerelease alias `0x09`.
4. **Expiry & Proactive Renegotiation:** Hard expiry at `SESSION_TIMEOUT_MS = 86_400_000 ms` (24 hours) or `1_000_000_000` messages; `needs_renegotiation(now_ms)` triggers at `>= 90%` message quota, `> 90%` session age, or `> 24 h` idle.

`NoiseSessionManager` (`session_manager.rs`) owns one session per peer and adds these rules:

- **Peer binding & slot-key normalization:** `normalize_noise_slot_key` canonicalizes `noise:` / 64-hex static keys and 16-hex short IDs to one deterministic 16-hex slot key (proven idempotent with antisymmetric simultaneous-handshake collision tie-breaking in Kani). Any other peer identifier fails with `PeerIdentityMismatch`, so an unbound session cannot be established. Full 64-hex static-key pins (`PeerBinding::FullStaticKey`) are preserved on `ManagedSession` and `QuarantinedTransport` across subsequent 16-hex mesh frames so a 32-byte key pin is never downgraded to an 8-byte short-ID check. A handshake reply that authenticates a different key is rejected the same way but does not end the handshake: replies are unauthenticated, so the genuine one can still complete it until it times out.
- **Unconfirmed replacements & fallback decryption:** The responder of a replacement handshake cannot tell whether the peer already switched keys until Message 3 arrives. If it does not arrive in 10 s, `expire_stale_handshakes` asks for a recovery handshake, repeating at most once a minute and five times in all, until any handshake with that peer completes. Responders have a hard 20 s deadline that repeated Message 1s cannot extend (and displacing an already-expired responder never inherits its past deadline), so forged ones cannot hold a peer's slot. During an in-flight handshake or absent primary slot, `decrypt_with_session` falls back across receive-only `quarantined_transports` and the 30 s `previous_sessions` grace window; `EarlyCiphertextBuffer` normalizes peer IDs via `normalize_noise_slot_key`.
- **Retirement & iOS quarantine policy:** An expired or nonce-exhausted session is dropped when it is next used or swept, and an in-flight replacement handshake takes its place. When iOS quarantine mode is enabled (`set_ios_quarantine_mode(true)`), incoming 32-byte Message 1 keys are validated (`validate_x25519_public_key`) **before** quarantining an established session so invalid weak keys cannot arm the 60 s rollback cooldown; rollback-cooldown suppression skips slots with an active `replacement_candidates` entry (preventing simultaneous-initiation deadlocks); stale-responder cleanup in `initiate_handshake` restores any quarantined session instead of destroying it; idempotent `initiate_handshake` calls leave cooldown intact; and all rollback-cooldown, 1 s initiator-grace, and recovery timers self-heal on wall-clock rollbacks.
- **Handshake admission:** only a 32-byte first message starts a responder handshake. A forged or malformed message leaves the handshake in progress untouched, and at most `MAX_PENDING_RESPONDER_HANDSHAKES = 64` unfinished responder handshakes are kept, oldest evicted first.

---

## 3. Ed25519 Mesh Signatures & Peer Verification

Implemented in `crates/bitchat-crypto/src/keys.rs` and `crates/bitchat-crypto/src/verification.rs`:

- **Strict Ed25519 Verification (`ed25519_verify`):** Rejects all small-order torsion points (`!vk.is_weak()`), requires canonical 32-byte compressed point encodings, and uses `ed25519-dalek`'s `verify_strict()` across every Ed25519 verification path (packets, announcements, verification QRs/responses, vouches, bulletin board posts/tombstones, prekey bundles, and group states/messages).
- **Packet Signing & Dual-Preimage Verification (`sign_packet`, `verify_packet_signature`):** Encodes via `encode_packet_for_signing` (`ttl = 0`, `signature = None`, `is_rsr = false`, legacy signing block padding) and verifies against `signing_preimages_for_verification`.
- **Announcement Identity Binding (`verify_announcement_binding`):** Atomically decodes `AnnouncementPacket`, validates `noise_public_key` with `validate_x25519_public_key`, checks `short_peer_id_bytes(noise_public_key) == packet.sender_id`, and strictly verifies the Ed25519 packet signature.
- **QR & Interactive Peer Verification (`verification.rs`):**
  - Signed `bitchat://verify?...` QR URL generation & verification (`VERIFICATION_QR_VERSION = 1`, domain-separated `VERIFICATION_QR_CONTEXT`), enforcing strict 64-hex `noise_key_hex` format and `validate_x25519_public_key`.
  - Binary challenge/response TLV codecs (`encode_verify_challenge` / `decode_verify_challenge`, `encode_verify_response_with_signature` / `decode_verify_response`) and Ed25519 signature verification over `VERIFICATION_RESPONSE_CONTEXT` (proven panic-free and round-trip exact in Kani).
  - **Overflow-Safe QR Freshness (`is_qr_timestamp_fresh`, `qr_timestamp_skew_seconds`):** Uses `i128` widening (default $`\pm 300\text{ s}`$), exhaustively proven across all $`2^{192}`$ triples in Kani:

```math
\text{fresh}(t_{\text{qr}}, t_{\text{now}}, s_{\max}) \iff s_{\max} \ge 0 \;\land\; \lvert t_{\text{qr}} - t_{\text{now}} \rvert \le s_{\max}
```

---

## 4. Groups & Crews Cryptography (`groups.rs`)

Implemented in `crates/bitchat-crypto/src/groups.rs` and formally verified in `GroupEpochSafety.tla` and Kani:

- **Group Message Sealing (`seal_group_message`, `open_group_message`):**
  - Encrypts group TLV plaintexts (message ID, sender signing key, nickname, timestamp, text content, optional dual-signed Nostr binding, optional Crew Mode telemetry) with **ChaCha20-Poly1305** using the 32-byte symmetric group epoch key, fresh 96-bit nonce, and AAD binding `(group_id, epoch)`.
  - Produces/verifies Ed25519 v2 signatures (`group_message_signing_preimages`), legacy v1 compatibility signatures, and optional Crew telemetry signatures (`crew_telemetry_signing_content`)—also supporting external hardware/Keystore signing via `seal_group_message_with_signatures`.
  - **169-Byte Crew Beacon MTU Omission (`group_should_include_nostr_binding`):** Automatically omits `SignedNostrBinding` TLVs (`0x07..=0x09`, 169 bytes) whenever `crew.location` is present (both silent live beacons and located Crew check-ins/SOS) so outer BLE frames stay below the 512-byte MTU without fragmenting into peer gossip caches.
- **Dual-Signed `CrewInvite` (`bitchat-nostr::crew_invite`):** Signed `https://bitchat.free/crew#...` and `bitchat://crew?...` invite links binding `(group_id, SHA-256(group_name), crew_mode_enabled, noise_pk, signing_pk, invite_token)` under BIP-340 Schnorr (`bitchat-crew-invite-v1`) and fail-closed optional Ed25519 co-signature (`bitchat-crew-invite-ed25519-v1`).
- **1-Hop Vouching (`bitchat-crypto::vouch`):** Signs and verifies `VouchAttestation` payloads over the 88-byte domain-separated preimage `b"bitchat-vouch-v1" || vouchee_fp || vouchee_signing_key || BE64(timestamp_ms)` after validating `vouchee_signing_key` as a canonical Ed25519 public key.
- **Dual-Signed Nostr Binding (`make_group_nostr_binding`, `verify_group_nostr_binding`):** Cross-signs a group member's Ed25519 signing key and secp256k1 Nostr pubkey so peers can authenticate relay-routed group messages.
- **Group State & Key-Sync Signing (`sign_group_state`, `verify_group_state`, `sign_group_key_sync_request`, `verify_group_key_sync_request`):** Authenticates founder-pinned group rosters, admin lists, epoch keys, and key-sync requests. `verify_group_state` enforces `is_well_formed()` (unique member fingerprints and unique 32-byte `signing_key`s, creator always in `admin_fingerprints`, every admin in `members`), requires v3 signatures (`0x0C`) whenever `admin_fingerprints != [creator]` or `signer != creator`, and pins both `group_id` and `creator_fingerprint` against `existing` when updating an existing group.
- **Epoch Transition & Tie-Break State Machine (`evaluate_group_state_transition`):** Enforces founder pinning, forward epoch step limit (`0 <= delta <= GROUP_MAX_EPOCH_STEP`), deterministic lexicographic key tie-breaking on concurrent co-admin rotations at equal epochs, and departed-group replay rejection (proven in Kani and `GroupEpochSafety.tla`).

---

## 5. Encrypted Remote Media, Peer Rotation & Channel Encryption

### Blossom Encrypted Remote Media (`remote_media.rs`)

- **Cipher:** **AES-256-GCM** with fresh CSPRNG 256-bit key and 96-bit nonce, producing `blob = nonce (12 B) || ciphertext || tag (16 B)` (capped at `REMOTE_MEDIA_MAX_PLAINTEXT_BYTES = 2 MiB`).
- **Descriptor Integrity (`seal_remote_media` / `open_remote_media`):** Computes and verifies both `cipher_sha256` (before decryption) and `plain_sha256` (after decryption) in constant time (`subtle::ConstantTimeEq`) along with exact ciphertext/plaintext lengths.

### Courier Tags, Prekeys & Peer ID Rotation (`peer_rotation.rs`)

- **Courier Recipient Tags & Noise `X` Envelope Sealing:** Daily-epoch (`courier_epoch_day`) HKDF/HMAC-derived tags (`courier_recipient_tag`, `courier_candidate_tags`), domain-separated Courier v1 (`COURIER_PROLOGUE`, `seal_courier_payload` / `open_courier_payload`) and Prekey v2 (`prekey_envelope_prologue`, 53 B binding `prekey_id` + recipient static key, `seal_prekey_payload` / `open_prekey_payload`) Noise `X` sealing.
- **Rotating Peer IDs (`AnnounceV2`):** Epoch-based rotating 8-byte peer IDs (`peer_rotation_epoch`, `peer_rotation_secret`, `peer_rotation_id`) paired with Ed25519 rotation bindings (`peer_rotation_binding_message`), per-contact recognition keys/tags, and fixed-size recognition tag blocks (`pack_recognition_tag_block`, `recognition_block_matches`).
- **Prekey Signing & Verification:** `sign_prekey_bundle` and `verify_prekey_bundle` authenticate signed one-time prekey batches (plus optional `prekeysV1` backup validation in `validate_identity_backup_json`) before asynchronous session setup.
- **At-Rest Sealed Envelopes & Standalone XChaCha20-Poly1305 (`sealed_envelope.rs`):** Generic magic-prefixed ChaCha20-Poly1305 `sealed_envelope_seal` / `sealed_envelope_open` (with opt-in empty-AAD migration fallback) and standalone 24-byte-nonce `xchacha20poly1305_seal` / `xchacha20poly1305_open`.

### Legacy Password-Protected Channel Encryption (`channel_encryption.rs`)

Used for legacy password-protected mesh channels:

- **Key Derivation:** RFC 2898 **PBKDF2-HMAC-SHA256** (`CHANNEL_PBKDF2_ITERATIONS = 100_000`, UTF-8 channel name as salt, 256-bit AES key), verified against official RFC 6070 / NIST test vectors and cross-verified against JVM JCA.
- **Message AEAD:** **AES-256-GCM** with fresh CSPRNG 96-bit IV prepended (`nonce (12 B) || ciphertext || tag (16 B)`, minimum length `28` bytes proven in Kani).
- **Key Commitment & Sharing:** Lowercase hex SHA-256 key commitments compared in constant time (`constant_time_ascii_eq_ignore_case`, proven in Kani), JSON key-sharing packet codec (`create_channel_key_packet` / `process_channel_key_packet`), and `ChannelEncryptionStore` keeping all derived keys and passwords inside `Zeroizing<...>` wrappers.

---

## 6. Nostr Cryptography, Envelopes & Interop (`bitchat-nostr`)

### secp256k1, BIP-340 Schnorr & Bech32

- Pure-Rust `k256` (`arithmetic`, `schnorr`, `std`) — avoiding `secp256k1-sys` C symbol collisions with iOS.
- **NIP-01 & BIP-340:** Computes canonical event IDs (`SHA-256([0, pubkey, created_at, kind, tags, content])`), signs/verifies BIP-340 Schnorr signatures, and enforces strict lowercase-hex pubkeys/signatures.
- **Inbound Tag Safety Bounds:** Caps inbound event parsing at `MAX_EVENT_TAGS = 64`, `MAX_EVENT_TAG_VALUES = 16`, and `MAX_EVENT_TAG_VALUE_BYTES = 1_024`.
- **BIP-173 Bech32 (`bech32.rs`):** Strict `npub`/`nsec` encoding and decoding with canonical zero-padding validation and extended Nostr payload support.
- **NIP-13 Proof-of-Work (`pow.rs`):** Leading zero-bit difficulty calculation (bounded in Kani), `nonce` tag commitment validation, and event mining.

### NIP-44 v2 Authenticated Encryption

Full specification-compliant NIP-44 v2 (`crates/bitchat-nostr/src/nip44.rs`):

```math
\text{shared}_x = \text{ECDH}_{\text{x-only}}(\text{sk}, \text{pk}_{\text{peer}}),
\qquad
\text{conv\_key} = \text{HKDF-Extract}_{\text{SHA-256}}\!\left(\texttt{"nip44-v2"},\; \text{shared}_x\right)
```

```math
k_{\text{chacha}} \parallel \text{iv}_{\text{chacha}} \parallel k_{\text{hmac}}
= \text{HKDF-Expand}_{\text{SHA-256}}\!\left(\text{conv\_key},\; \text{nonce},\; 76\right)
```

```math
p(L) =
\begin{cases}
32 & \text{if } L \le 32, \\
c \cdot \left(\left\lfloor \dfrac{L - 1}{c} \right\rfloor + 1\right) & \text{otherwise, where } c = \max\!\left(32,\; \dfrac{2^{\lfloor \log_2(L - 1) \rfloor + 1}}{8}\right)
\end{cases}
```

```math
\text{padded} = \text{BE}_{16}(L) \parallel \text{plaintext} \parallel 0^{p(L) - L},
\qquad
\text{output} = \text{Base64}\!\left(\texttt{0x02} \parallel \text{nonce} \parallel \text{ct} \parallel \text{HMAC-SHA256}(k_{\text{hmac}}, \text{nonce} \parallel \text{ct})\right)
```

- Base64 payload lengths are strictly bounded ($`132 \le \lvert \text{output} \rvert \le 87\,472`$ bytes).
- On decrypt, `mac` is verified in constant time (`subtle::ConstantTimeEq`) **before** decryption or unpadding, and `unpad` rejects any non-zero padding byte (proven in Kani along with exact $`p(L)`$ compliance and monotonicity across all $`65\,535`$ lengths).

### Legacy BitChat `v2:` Envelope Compatibility

Maintains full backward compatibility with deployed BitChat legacy Nostr DMs (verified against frozen fixtures in [`spec/nostr-fixtures/`](../spec/nostr-fixtures)):

```math
k = \text{HKDF-SHA256}\!\left(\text{salt} = \varepsilon,\; \text{ikm} = P_{\text{shared},33},\; \text{info} = \texttt{"nip44-v2"},\; L = 32\right)
```

```math
\text{output} = \texttt{"v2:"} \parallel \text{Base64URL}_{\text{nopad}}\!\left(\text{nonce}_{24} \parallel \text{XChaCha20-Poly1305}_k(\text{nonce}_{24}, \text{pt})\right)
```

Because Nostr pubkeys are 32-byte x-only, `decrypt_legacy_v2` tries both even-Y (`0x02`) and odd-Y (`0x03`) SEC1 point lifts when deriving the shared point. Both `encrypt_legacy_v2*` and `decrypt_legacy_v2*` reject empty plaintext. The standard envelope ceiling is `87,472` bytes (`MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES`), while `encrypt_legacy_v2_with_limit` / `decrypt_legacy_v2_with_limit` support up to `MAX_LEGACY_V2_CIPHERTEXT_BYTES` (`640 KiB`) for large group messages that exceed NIP-44 v2's 65,535-byte plaintext limit.

### NIP-17 / NIP-59 Gift-Wrapping & `bitchat1:` Embedded Packets

- **3-Layer Privacy Envelope (`protocol.rs`):** `Rumor (unsigned kind 14)` → `Seal (kind 13, signed by real sender, empty tags)` → `Gift Wrap (kind 1059, signed by ephemeral keypair)`.
- **Configurable Timestamp Obfuscation (`TimestampRandomization`):** Supports `Backdate { max_past_secs }` (`[now - max_past_secs, now]`, defaulting to `NIP17_DEFAULT_MAX_PAST_SECONDS = 172_800` (48 h), with `ANDROID_NIP17_MAX_PAST_SECONDS = 79_200` (22 h) available for 24 h lookback windows) and `SymmetricJitter { max_jitter_secs }` (`LEGACY_V2_JITTER_SECONDS = ±900 s`, computed in `i128` without signed underflow).
- **Single-Rumor Linked-Device Sync:** `create_nip17_private_message_with_self_copy` constructs **one** canonical unsigned kind-14 rumor (carrying recipient `p` tag and optional `bitchat-mid` / `bitchat-wire` tags) and wraps the identical `rumor_id` into both `to_recipient` and `self_copy` gift-wraps; `create_bitchat_private_message` automatically selects NIP-44 v2 when within size limits and falls back to `640 KiB` legacy `v2:` for oversized BitChat group payloads.
- **Strict 5-Step Decryption & DM Pipeline (`protocol.rs`, `dm_pipeline.rs`):** Verifies outer size/kind/recipient `p`-tag/Schnorr signature, inner seal kind/empty-tags/Schnorr signature, **anti-downgrade** `inner_format == outer_format`, unsigned kind-14 rumor, and **anti-forgery** `seal.pubkey == rumor.pubkey`. `preflight_and_decrypt_dm_gift_wrap` enforces verify-before-dedup before `classify_decrypted_dm` routes Account vs. Geohash DMs (rejecting favorites/groups on geohash, requiring `EnvelopeFormat::Nip44V2` before classifying a plaintext DM as `StandardNip17Plaintext`, enforcing `bitchat-wire` linked-device hints, and validating `PrivateFile` packets); `plan_outbound_dm` / `plan_outbound_control` (proven in Kani) suppress BitChat controls for standard NIP-17 peers, and `StandardRumorClock` provides a bounded 64-entry SHA-256 LRU monotonic rumor clock.
- **Unlinkable Geohash DMs & Group Embeds (`embedded.rs`):** `bitchat1:` base64url embedded packets generate fresh random 8-byte `sender_id`s for recipient-less geohash DMs/acks, enforce `MAX_EMBEDDED_BITCHAT_DECODED_BYTES` on both encoded wire frames and pre-decode base64 ceilings, and support `encode_group_payload_for_nostr` for relay-routed group envelopes.

### NIP-01 Relay Admission, Quarantine & Anti-Eclipse Geo-Relay Directory

- **NIP-01 Wire, Named Filters & Scoped Inbound Gate (`relay_admission.rs`):** Deterministic sorted-key `NostrFilter` JSON serialization (including 8 named filter constructors for gift-wraps, geohash notes/feeds, author notes/profiles, bridge rendezvous, and kind-1401 courier drops) and client-side matching (case-insensitive `#g`/`#G`; case-sensitive `#p`/`#e`/`#d`/`#r`/`#x`), `encode_client_event` / `encode_client_req` / `encode_client_close`, inbound relay frame parsing (`EVENT`, `EOSE`, `OK`, `NOTICE`, `CLOSED`, `AUTH`, `COUNT`) capped at `256 KiB`, `BoundedRelayFrameQueue`, `SubscriptionScopedInboundGate` (monotonic non-resetting generation fencing across pruning/reset), `event_verification_fingerprint`, and `closed_should_keep_subscription`.
- **Zeroizing Shared-Key Cache & Custom Relay Settings (`nip44.rs`, `relays.rs`):** Generation-fenced 256-entry LRU `SharedKeyCache` (wiping cached NIP-44 conversation keys on panic clear) and `CustomRelaySettings` (inferring `ws://` for `.onion` and `wss://` for clearnet, dedup-before-cap, and opt-in DM relay list publication).
- **Verify-Before-Dedup `RelayInboundAdmissionGate`:** Prevents malicious relays from poisoning the event deduplicator with forged signatures sharing a legitimate `event.id`—signature verification runs **before** deduplication insertion, and only verified events enter the LRU cache (supporting `observe_only` mode and subscription filter/scope matching). Call `forget_event` for an event whose handler could not use it yet, such as a DM whose timestamp was rejected because the local clock may be wrong.
- **Forged-Signature Relay Quarantine:** Tracks invalid-signature strikes per relay (`8` strikes within a `60 s` rolling window), quarantining offending relays along an escalating cooldown ladder (`60 s → 120 s → 300 s` cap) and resetting escalation only after `5 min` of strike-free connected uptime (any invalid-signature strike resets the clean-connection timestamp).
- **Relay Reliability & Tor Isolation (`relay_reliability.rs`):**
  - **Tor `RelayPoolKey` & Stream-Isolation Contexts:** Separates DM (`nostr-dm`), feed (`nostr-feed`), geohash/bridge (`nostr-geo:<token>`), and courier (`nostr-courier`) circuits on shared relay URLs via `pipeline_key`.
  - **Jittered Backoff & Tor Wave Recovery:** `RelayBackoffPolicy` (with ±20% jitter, wall-clock rollback recovery, and Tor vs. clearnet permanent-error classification), `effective_reconnect_delay_ms` (15-min background dead-relay clamp + quarantine floor), `stalled_tor_restart_cooldown_ms` (`120 s → 1800 s`, proven in Kani), and `TorFailureWaveTracker` (rollback-safe).
  - **Publish Confirmations, EOSE & Pending Queue:** `PublishConfirmationTracker` (supersession-safe NIP-01 `OK` tracking with connecting-relay rescue and token-fenced timeouts), `RelayEoseRegistry` (post-first-EOSE grace timer & Tor-parked target retention), `PendingEventQueue` (bounded FIFO with monotonic queue IDs, TTL pruning, owner/live-location purging, and expiry/auth-preserving in-flight write rescue), and `PendingGiftWrapTracker`.
- **SSRF-Hardened URLs (`relays.rs`):** Validates public `wss://` (and valid v3 `.onion` `ws://`) relay URLs and `https://` remote URLs (`validate_remote_https_url_with_options` with optional `allow_onion` for Tor-routed custom Blossom servers; cleartext `http://` always blocked), blocking loopback, RFC 1918, CGNAT, link-local, documentation/multicast/reserved IPv4/IPv6 ranges, trailing-dot DNS bypasses, backslashes, port `0`, percent-encoded hosts, credentials, and legacy non-canonical IPv4 notations (octal `0177.0.0.1`, hex `0x7f000001`, shorthand `127.1`, and decimal integer `2130706433`). `canonical_directory_relay_url` strips `#fragment` before splitting `?query`, and Push/Blossom base-URL validators reject `?query`/`#fragment` suffixes.
- **Strict Anti-Eclipse Geo-Relay Directory CSV Validation & 3-Day Hold (`relay_directory.rs`):** All-or-nothing parser enforcing `<= 512 KiB`, `<= 5,000` rows/entries, UTF-8 with no BOM, strict header, printable-ASCII RFC 1123 DNS hostnames (`>= 2` labels, no raw/legacy IPv4 or homoglyphs), finite non-`NaN` coordinates with conflicting-coordinate rejection for duplicate hosts, `>= 50` entries on live remote refreshes, **`>= 50%` exact `(url, lat, lon)` retention** against the original trusted baseline (preventing incremental Ship-of-Theseus drift), and `decide_remote_relay_directory_csv` quarantining low-retention candidates in a 3-day (`RELAY_DIRECTORY_HOLD_PERIOD_MS`) anti-eclipse hold that resets on clock setback or candidate drift (proven in Kani).

### Favorites, Friend Invites, Place Feed, Blossom Auth & Kind-10050 Interop

- **Favorites & Anti-Hijacking (`favorites.rs`, `friend_invite.rs`):**
  - Signed `bitchat://invite?...` and `https://bitchat.free/invite#...` friend-invite links binding Noise static, Ed25519 signing, and Nostr pubkeys.
  - Signed 250-byte BLE `[FAVORITED]` / `[UNFAVORITED]` control encoding with Ed25519 binding verification, `NOSTR_ROUTE_EXCHANGE (0x22)` evaluation, and fail-closed `evaluate_inbound_favorite_control` anti-hijacking admission (enforcing BLE-only / authenticated signing-key guards and preventing an attacker from overwriting an established favorite's Nostr pubkey or signing key).
  - Stateful `FavoritesStore` (JSON persistence, dual-key lookup by Noise key / fingerprint / peer ID / Nostr pubkey), `NostrPeerRouteStore` (bounded LRU route cache), and `FavoriteNotificationQueue` (retry queue for offline or pre-identity favorite notifications).
- **Place Feed & Event Builders (`place_feed.rs`, `place_feed_session.rs`, `protocol.rs`):** Full sans-I/O `PlaceFeedSession` (500-post / 200-reply caps, multi-backing-event reaction deletion & flood-safe eviction, per-`(target_id, emoji, actor_pubkey)` reaction ownership so per-cell personas and persistent public identities never cross-reference each other's NIP-09 deletions, local deletion cleanup of aggregated reactions, replayable orphan-reply sweeps, NIP-09 pending deletions, NIP-40 expiry tombstones, missing-target budgets, `#e` deletion watch, cached-root gateway forwarding, optimistic echoes, reaction toggle planning, and own-post engagement notifications), NIP-10/13/25/40/92 parsing/ranking, plus signed builders for kind-1 geohash notes (fail-closed PoW), kind-7 reactions, kind-5 deletions, kind-20000 ephemeral geohash/bridge messages, kind-20001 bridge presence, and kind-1401 courier drops.
- **Canonical Contact Folding (`contacts.rs`):** Strict BIP-173 `nostr_pubkey_hex_strict` (rejecting mixed-case Bech32 and non-ASCII lookalikes), canonical `contact_<fingerprint>` conversation IDs folding mesh peer IDs, Noise keys, favorites, and Nostr aliases without ambiguous prefix collisions (keeping location-scoped geohash DM aliases strictly isolated from favorite account/mesh threads), and complete-sequence arrival ordering (`order_private_message_ids_by_arrival`).
- **Blossom Media (`blossom.rs`):** BUD-01/02/11 upload (`t=upload`) and delete (`t=delete`) authorization event/header builders (`kind 24242`) supporting both ephemeral single-use signers and explicit Nostr signers, strict 64-hex SHA-256 validation, encrypted-blob vs. public-media server pools, fail-closed custom-server target resolution (`allow_onion`), bounded upload response validation, and the Sans-I/O `BlossomServerPool` (5-minute per-`(host, content_type)` failure cooldowns, sticky last-working server preference, backward wall-clock jump recovery).
- **Event Filtering & Interop (`policy.rs`, `interop.rs`):** `VerifiedEventFilter`, DM timestamp clamping & reconnect backoff schedules (proven in Kani), O(1) LRU `NostrEventDeduplicator`, bounded v1-JSON `NostrPeerInteropState` (modes, DM relays, `nostr_<16hex>` aliases, 72 h own-outgoing rumors), `DmRelayListRetrySchedule` (proven in Kani), and `DmRelayListResolverState` (concurrency/pending caps, cooldowns, kind-10050 Schnorr verification, and strict version monotonicity).
- **Zero-Knowledge Push Gateway & Inline Decryptor (`push.rs`):** 6-hour rotating blinded wake tags (`HMAC-SHA256`), NIP-98 HTTP auth headers (`kind 27235`), `/v1/register` & `/v1/unregister` presigned requests, fail-closed Tor-only post-panic revocation (never leaks wiped pubkeys/tokens over clearnet), inline NIP-17/59 + `bitchat1:` gift-wrap decryptor & classifier for mobile Notification Service Extensions, lock-screen Cashu bearer-token preview redaction (proven panic-free in Kani), and `ChaCha20-Poly1305` sealed NSE metadata.
- **Social Layer (`social.rs`):** Kind-0 profile metadata builders/parsers, kind-3 follow list codecs & merge helpers, public kind-1 text note builders (with NIP-10 replies and NIP-40 expiration), and Sans-I/O `HomeFeedSession` merging bookmarked places and followed authors with batched profile-fetch scheduling.

### Additional Pure-Rust Cryptographic Primitives (`bitchat-crypto`)

- **Encrypted Identity Backups & Multi-Device Linking (`scrypt.rs`, `identity_backup.rs`):** Pure-Rust RFC 7914 `scrypt` (`Salsa20/8`, `BlockMix`, `ROMix`, parameter bounds proven overflow-free in Kani) + `ChaCha20-Poly1305` portable `"bitchat-backup-v2:..."` encryption (with legacy `v1:` decryption fallback) and short-lived pairing-secret `"bitchat://link2?..."` multi-device transfer envelopes.
- **Cashu NUT-00 BDHKE & NUT-12 Offline DLEQ (`cashu.rs`):** Pure-`k256` `hash_to_curve` (`"Secp256k1_HashToCurve_Cashu_"`), blind/sign/unblind (`B_ = Y + rG`, `C_ = kB_`, `C = C_ - rK`), exact power-of-two denomination splitting (proven in Kani), and offline DLEQ proof creation & verification (`R1 = sG - eK`, `R2 = sY - eC`, `e == SHA-256(R1 || R2 || K || C)`).
- **Tri-Band Radio Crypto (`triband.rs`) & Bulletin Board Signatures (`board.rs`):** Symmetric 6-digit UWB SAS derivation, HKDF-SHA256/HMAC-SHA256/ChaCha20-Poly1305 chunked Wi-Fi bulk transfer stream sealing/opening (bound to `transfer_id`, `chunk_index`, and whole-payload SHA-256), and domain-separated Ed25519 Bulletin Board post (`bitchat-board-v1`) & tombstone (`bitchat-board-del-v1`) signing/verification.

---

## 7. Memory Zeroization Summary

| Secret Material | Zeroization Mechanism |
|---|---|
| `X25519Keypair.private_key` | `Zeroize` in `Drop` + temporary generation buffers zeroized immediately |
| `Ed25519Keypair.seed` | `Zeroize` in `Drop` + temporary generation buffers zeroized immediately |
| `NoiseCipherState` (`key`, `replay_ring`) | `Zeroize` in `Drop`, on `initialize_key`, and on old key during `rekey` |
| `NoiseSymmetricState` (`ck`, `h`, intermediate HKDF outputs) | `Zeroize` in `Drop` and after every `mix_key` / `split` |
| `ChannelEncryptionStore` (PBKDF2 keys & passwords) + PBKDF2 `U`/`T` buffers | Stored in `Zeroizing<[u8; 32]>` / `Zeroizing<String>`; intermediate HMAC blocks zeroized after each block |
| Remote media AES-256-GCM keys (`seal_remote_media` / `open_remote_media`) | Held in `Zeroizing<[u8; 32]>` and wiped immediately on return |
| `NostrKeypair.private_key` & ECDH shared secrets | `Zeroize` in `Drop` and immediately after `HKDF-Extract` / `derive_legacy_v2_key` |
| NIP-44 expanded `okm`, `chacha_key`, `hmac_key` & `SharedKeyCache` | `Zeroize` immediately after cipher/HMAC initialization and on panic cache clear |
| Cashu NUT-12 DLEQ nonces (`cashu.rs`) | Random nonce scalars generated without hex string allocations and zeroized alongside mint scalar `k` / nonce `p` immediately after proof creation |
| Identity backup & device-link secrets (`identity_backup.rs`) | Decoded backup keys, prekey material, normalized pairing secrets, and decrypted plaintext buffers wrapped in `Zeroizing` |
