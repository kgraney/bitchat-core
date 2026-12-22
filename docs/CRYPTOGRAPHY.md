# Cryptography

`bitchat-core` implements all BitChat cryptographic operations in **pure Rust** across [`crates/bitchat-crypto`](../crates/bitchat-crypto) (Noise Protocol sessions, Ed25519 signatures, and peer-ID binding) and [`crates/bitchat-nostr`](../crates/bitchat-nostr) (secp256k1/Schnorr, NIP-44 v2, legacy `v2:` AEAD, and NIP-17/59 gift-wrapping).

All secret key material is zeroized on `Drop` and after intermediate key derivations via `zeroize`; all randomness is drawn directly from the OS CSPRNG via `getrandom`.

## Contents

- [1. Key Hierarchy & Peer Identity](#1-key-hierarchy--peer-identity)
- [2. Noise Protocol Framework (`bitchat-crypto`)](#2-noise-protocol-framework-bitchat-crypto)
  - [Supported Patterns & Cipher Suite](#supported-patterns--cipher-suite)
  - [Cryptographic Hardening](#cryptographic-hardening)
  - [Transport Framing & RFC 6479 Replay Protection](#transport-framing--rfc-6479-replay-protection)
  - [`NoiseSession` Lifecycle & Peer-ID Binding](#noisesession-lifecycle--peer-id-binding)
- [3. Ed25519 Mesh Signatures & QR Verification](#3-ed25519-mesh-signatures--qr-verification)
- [4. Nostr Cryptography & Envelopes (`bitchat-nostr`)](#4-nostr-cryptography--envelopes-bitchat-nostr)
  - [secp256k1, BIP-340 Schnorr & Bech32](#secp256k1-bip-340-schnorr--bech32)
  - [NIP-44 v2 Authenticated Encryption](#nip-44-v2-authenticated-encryption)
  - [Legacy BitChat `v2:` Envelope Compatibility](#legacy-bitchat-v2-envelope-compatibility)
  - [NIP-17 / NIP-59 Gift-Wrapping & `bitchat1:` Embedded Packets](#nip-17--nip-59-gift-wrapping--bitchat1-embedded-packets)
- [5. Memory Zeroization Summary](#5-memory-zeroization-summary)

---

## 1. Key Hierarchy & Peer Identity

Every BitChat peer maintains three independent keypairs with strict domain separation:

| Keypair | Primitive | Crate | Purpose |
|---|---|---|---|
| **Noise Static Identity** | X25519 (`x25519-dalek`) | `bitchat-crypto` | Authenticated key exchange in Noise `XX`/`IK`/`X`; **defines the peer's canonical mesh identity** |
| **Mesh Signing Key** | Ed25519 (`ed25519-dalek`) | `bitchat-crypto` | Signs public mesh packets (`Announce`, `Message`, `Leave`, `FileTransfer`, etc.) |
| **Nostr Identity** | secp256k1 (`k256`) | `bitchat-nostr` | BIP-340 Schnorr event signing, NIP-44 v2 / legacy `v2:` ECDH, `npub`/`nsec` Bech32 encoding |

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

- **Low-Order X25519 Public Key Rejection (`x25519_dh`):** Every Diffie-Hellman output is checked in constant time (`subtle::ConstantTimeEq`) against `[0u8; 32]`. Any non-contributory or low-order public key aborts immediately with `CryptoError::WeakPublicKey`.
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

- **Outbound Nonce Ceiling:** Increments monotonically and fails with `CryptoError::NonceExceeded` before reaching `u32::MAX` (preventing 32-bit wraparound).
- **1024-Packet Circular-Bitmap Sliding Window (`REPLAY_WINDOW_SIZE = 1024`):**
  - Stored as a WireGuard/RFC 6479-style 32-word × 64-bit circular ring (`replay_ring: [u64; 32]`, 2048 bit slots for word-aligned sliding advance).
  - **Pre-AEAD Check:** Rejects any duplicate nonce or stale nonce satisfying $`h \ge 1024 \land n \le h - 1024`$ (where $`h`$ is `highest_received_nonce`) before running decryption.
  - **Atomic Post-AEAD Commit:** `mark_nonce_as_seen(received)` executes **only after** Poly1305 authentication succeeds. Forged packets carrying arbitrary huge nonces can **never** advance `highest_received_nonce` or evict legitimate in-flight packets.
  - **Formally Verified:** Kani proves exact equivalence to an idealized set-based RFC 6479 specification over all $`(n_1, n_2, n_3) \in [0, 2^{64}-1]^3`$ plus ring wraparound; `proptest` fuzzes arbitrary nonce streams against a `HashSet` oracle.

### `NoiseSession` Lifecycle & Peer-ID Binding

`NoiseSession` (`crates/bitchat-crypto/src/session.rs`) manages the full handshake-to-transport lifecycle with an explicit clock (`now_ms: u64`):

1. **Pre-Exposure Peer-ID Binding:**
   - When `expected_remote_peer_id: Some([u8; 8])` is set, handshake completion derives `short_peer_id_bytes(&remote_static_pub)` and enforces equality **before** transitioning to `NoiseSessionState::Established` or storing transport ciphers.
   - Any mismatch fails with `CryptoError::PeerIdentityMismatch`, leaving the session unestablished with zero transport exposure (verified in `NoiseSessionLifecycle.tla`).
2. **Channel-Binding Session Token:** Exposes the 32-byte final `handshake_hash` (`h`) for SAS/QR identity verification.
3. **Payload Size Ceilings & `.privateFile` Extension:**
   - Handshake messages: `MAX_HANDSHAKE_MESSAGE_SIZE = 2_048` bytes.
   - Standard transport plaintext: `MAX_MESSAGE_SIZE = 65_535` bytes.
   - `.privateFile` extension: Up to `MAX_PRIVATE_FILE_PLAINTEXT_SIZE` (~1.18 MiB minus outer header & 20 B transport overhead) is allowed on encrypt and decrypt **only** when the plaintext begins with `NoisePayloadType::PrivateFile (0x20)` or its prerelease alias `0x09`.
4. **Expiry & Proactive Renegotiation:**
   - Hard expiry: `SESSION_TIMEOUT_MS = 86_400_000 ms` (24 hours) or `MAX_MESSAGES_PER_SESSION = 1_000_000_000` messages. Expired sessions unconditionally refuse encrypt and decrypt.
   - `needs_renegotiation(now_ms)` signals proactive rekeying at **>= 90%** of message quota, **> 90%** of session age, or when idle for `> 24 hours`.

---

## 3. Ed25519 Mesh Signatures & QR Verification

Implemented in `crates/bitchat-crypto/src/keys.rs`:

- **Packet Signing (`sign_packet`):** Encodes via `encode_packet_for_signing` (`ttl = 0`, `signature = None`, `is_rsr = false`, legacy signing block padding) and signs with the peer's 32-byte Ed25519 seed.
- **Dual-Preimage Verification (`verify_packet_signature`):** Verifies against `signing_preimages_for_verification`, accepting both the canonical signing-padded preimage and the 256-byte wire-padded preimage.
- **Announcement Identity Binding (`verify_announcement_binding`):** Atomically checks that:
  1. `AnnouncementPacket` decodes cleanly,
  2. `short_peer_id_bytes(announcement.noise_public_key) == packet.sender_id`, and
  3. `verify_packet_signature(packet, announcement.signing_public_key)` passes.
#### Overflow-Safe QR Freshness (`is_qr_timestamp_fresh`)

Default tolerance is `DEFAULT_QR_MAX_SKEW_SECS = 300` seconds ($`\pm 5\text{ min}`$). Freshness is evaluated using `i128` widening to eliminate signed 64-bit overflow edge cases (exhaustively proven across all $`2^{192}`$ triples $`(t_{\text{qr}}, t_{\text{now}}, s_{\max}) \in [-2^{63}, 2^{63}-1]^3`$ in Kani):

```math
\text{fresh}(t_{\text{qr}}, t_{\text{now}}, s_{\max}) \iff s_{\max} \ge 0 \;\land\; \lvert t_{\text{qr}} - t_{\text{now}} \rvert \le s_{\max}
```

---

## 4. Nostr Cryptography & Envelopes (`bitchat-nostr`)

### secp256k1, BIP-340 Schnorr & Bech32

- Pure-Rust `k256` (`arithmetic`, `ecdh`, `schnorr`) — avoiding `secp256k1-sys` C symbol collisions with iOS.
- **NIP-01 & BIP-340:** Computes canonical event IDs (`SHA-256([0, pubkey, created_at, kind, tags, content])`), signs/verifies BIP-340 Schnorr signatures, and enforces strict lowercase-hex pubkeys/signatures.
- **Inbound Tag Safety Bounds:** Caps inbound event parsing at `MAX_EVENT_TAGS = 256`, `MAX_EVENT_TAG_VALUES = 32`, and `MAX_EVENT_TAG_VALUE_BYTES = 4_096`.
- **BIP-173 Bech32 (`bech32.rs`):** Strict `npub`/`nsec` encoding and decoding with canonical zero-padding validation and extended Nostr payload support.
- **NIP-13 Proof-of-Work (`pow.rs`):** Leading zero-bit difficulty calculation (bounded in Kani), `nonce` tag commitment checks, and event mining.

### NIP-44 v2 Authenticated Encryption

Full specification-compliant NIP-44 v2 (`crates/bitchat-nostr/src/nip44.rs`):

#### Step 1 — Conversation Key

```math
\text{shared}_x = \text{ECDH}_{\text{x-only}}(\text{sk}, \text{pk}_{\text{peer}}),
\qquad
\text{conv\_key} = \text{HKDF-Extract}_{\text{SHA-256}}\!\left(\texttt{"nip44-v2"},\; \text{shared}_x\right)
```

#### Step 2 — Per-Message Key Expansion

Using a fresh 32-byte CSPRNG $`\text{nonce} \in \{0,1\}^{256}`$:

```math
k_{\text{chacha}} \parallel \text{iv}_{\text{chacha}} \parallel k_{\text{hmac}}
= \text{HKDF-Expand}_{\text{SHA-256}}\!\left(\text{conv\_key},\; \text{nonce},\; 76\right)
```

with $`\lvert k_{\text{chacha}} \rvert = 32`$, $`\lvert \text{iv}_{\text{chacha}} \rvert = 12`$, and $`\lvert k_{\text{hmac}} \rvert = 32`$ bytes.

#### Step 3 — Power-of-Two Chunk Padding

For plaintext byte length $`L \in [1, 65\,535]`$ (yielding $`p(L) \in [32, 65\,536]`$):

```math
p(L) =
\begin{cases}
32 & \text{if } L \le 32, \\
c \cdot \left(\left\lfloor \dfrac{L - 1}{c} \right\rfloor + 1\right) & \text{otherwise, where } c = \max\!\left(32,\; \dfrac{2^{\lfloor \log_2(L - 1) \rfloor + 1}}{8}\right)
\end{cases}
```

```math
\text{padded} = \text{BE}_{16}(L) \parallel \text{plaintext} \parallel 0^{p(L) - L}
```

#### Step 4 — Encrypt-then-MAC

```math
\text{ct} = \text{ChaCha20}(k_{\text{chacha}}, \text{iv}_{\text{chacha}}, \text{padded}),
\qquad
\text{mac} = \text{HMAC-SHA256}\!\left(k_{\text{hmac}},\; \text{nonce} \parallel \text{ct}\right)
```

```math
\text{output} = \text{Base64}\!\left(\texttt{0x02} \parallel \text{nonce} \parallel \text{ct} \parallel \text{mac}\right)
```

- Base64 payload lengths are strictly bounded ($`132 \le \lvert \text{output} \rvert \le 87\,472`$ bytes).
- On decrypt, `mac` is verified in constant time (`subtle::ConstantTimeEq`) **before** decryption or unpadding, and `unpad` rejects any non-zero padding byte (proven in Kani along with exact $`p(L)`$ compliance and monotonicity across all $`65\,535`$ lengths).

### Legacy BitChat `v2:` Envelope Compatibility

Maintains full backward compatibility with deployed BitChat iOS (`733098bb`) and Android (`b7f0b33d`) legacy Nostr DMs (verified against frozen fixtures in [`spec/nostr-fixtures/`](../spec/nostr-fixtures)):

```math
k = \text{HKDF-SHA256}\!\left(\text{salt} = \varepsilon,\; \text{ikm} = P_{\text{shared},33},\; \text{info} = \texttt{"nip44-v2"},\; L = 32\right)
```

```math
\text{output} = \texttt{"v2:"} \parallel \text{Base64URL}_{\text{nopad}}\!\left(\text{nonce}_{24} \parallel \text{XChaCha20-Poly1305}_k(\text{nonce}_{24}, \text{pt})\right)
```

Because Nostr pubkeys are 32-byte x-only, `decrypt_legacy_v2` tries both even-Y (`0x02`) and odd-Y (`0x03`) SEC1 point lifts when deriving the shared point.

### NIP-17 / NIP-59 Gift-Wrapping & `bitchat1:` Embedded Packets

- **3-Layer Privacy Envelope (`protocol.rs`):**
  `Rumor (unsigned kind 14)` → encrypted into `Seal (kind 13, signed by real sender, empty tags)` → encrypted into `Gift Wrap (kind 1059, signed by fresh ephemeral keypair)`.
- **Timestamp Obfuscation:**
  - NIP-17 / NIP-44 v2 gift-wraps randomize `created_at` backward by up to `NIP17_DEFAULT_MAX_PAST_SECONDS = 79_200` (**22 hours**), reserving 2 hours of slack inside iOS's 24-hour subscription lookback window.
  - Legacy `v2:` envelopes apply `±LEGACY_V2_JITTER_SECONDS = 900` (±15 minutes).
- **Linked-Device Sync:** `create_nip17_self_copy` wraps a NIP-17 copy addressed to the sender's own pubkey carrying a `bitchat-mid` tag for multi-device deduplication.
- **Strict 5-Step Decryption (`decrypt_private_message`):**
  1. Validate outer gift-wrap size (`<= 87,472` B), `kind == 1059`, recipient `p`-tag addressing, and BIP-340 Schnorr signature.
  2. Decrypt outer layer and parse inner seal (`kind == 13`, **must have empty tags**, valid sender Schnorr signature).
  3. **Anti-downgrade check:** Verify `inner_format == outer_format` (prevents mixing `LegacyV2` and `Nip44V2` across layers).
  4. Decrypt inner seal and parse rumor (`kind == 14`, **must be unsigned** `sig == None`).
  5. **Anti-forgery check:** Verify `seal.pubkey == rumor.pubkey` (case-insensitive) and validate inner rumor `p`-tags.
- **Unlinkable Geohash DMs (`embedded.rs`):** `bitchat1:` base64url-encoded embedded packets generate a fresh random 8-byte `sender_id` in `encode_pm_for_nostr_no_recipient` and `encode_ack_for_nostr_no_recipient` so ephemeral/geohash DMs cannot be correlated with a peer's persistent BLE routing ID.

---

## 5. Memory Zeroization Summary

| Secret Material | Zeroization Mechanism |
|---|---|
| `X25519Keypair.private_key` | `Zeroize` in `Drop` + temporary generation buffers zeroized immediately |
| `Ed25519Keypair.seed` | `Zeroize` in `Drop` + temporary generation buffers zeroized immediately |
| `NoiseCipherState` (`key`, `replay_ring`) | `Zeroize` in `Drop`, on `initialize_key`, and on old key during `rekey` |
| `NoiseSymmetricState` (`ck`, `h`, intermediate HKDF outputs) | `Zeroize` in `Drop` and after every `mix_key` / `split` |
| `NostrKeypair.private_key` & ECDH shared secrets | `Zeroize` in `Drop` and immediately after `HKDF-Extract` / `derive_legacy_v2_key` |
| NIP-44 expanded `okm`, `chacha_key`, `hmac_key` | `Zeroize` immediately after cipher and HMAC initialization |
