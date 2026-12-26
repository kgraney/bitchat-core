# bitchat-core

**`bitchat-core`** is the shared, pure-Rust, formally verified protocol core for **`bitchat-ios`** and **`bitchat-android`**.

It provides BitChat's binary wire framing, cryptography, Courier store-and-forward & Kind-1401 bridge drops, One-Time Prekey lifecycle, BLE transport policy engines, Cashu Pocket Wallet, Tri-Band radio (UWB / Wi-Fi bulk / LoRa), Bulletin Board, encrypted identity backups & device linking, zero-knowledge push gateway & inline decryptor, Nostr interoperability & social feeds, disappearing-message history policy, relay admission, favorites & friend invites, privacy & geohash policies, Groups & Crews, Internet Bridge & Gateway, anti-spam filtering, and mesh routing/sync state machines as one synchronous **Sans-I/O** library—exported via **UniFFI 0.33** as reproducible vendored native artifacts (`BitChatCoreFFI.xcframework` for Apple platforms and 16 KiB-aligned `libbitchat_core.so` for Android).

---

## Architecture at a Glance

```mermaid
flowchart TD
    iOS["bitchat-ios (Swift 6 / SwiftPM)"] --> XCF["BitChatCoreFFI.xcframework"]
    Android["bitchat-android (Kotlin / Gradle + JNA)"] --> SO["libbitchat_core.so (4 ABIs, 16 KiB aligned)"]
    XCF --> FFI["crates/bitchat-ffi (UniFFI 0.33)"]
    SO --> FFI
    FFI --> Proto["bitchat-protocol"]
    FFI --> Crypto["bitchat-crypto"]
    FFI --> Nostr["bitchat-nostr"]
    FFI --> Wire["bitchat-wire"]
    Proto --> Wire
    Crypto --> Wire
    Nostr --> Wire
```

- **Pure, Synchronous, Sans-I/O:** Zero async runtime (`tokio`, `async-std`, `smol`), zero network/BLE/disk I/O, and explicit caller-supplied clocks (`now_ms` / `now_secs`) for deterministic behavior.
- **Pure-Rust Cryptography:** Zero C crypto dependencies (`secp256k1-sys` and `openssl-sys` are banned in CI), preventing symbol collisions with iOS native packages and simplifying reproducible builds.
- **Mobile & Extension Safe:** Size-optimized release profile (`opt-level = "z"`, LTO, `panic = "abort"`, stripped) with a **5 MiB** CI ceiling on the host release `cdylib` and a **10 MiB** per-ABI ceiling on Android JNI `.so` builds (linked with Android packed relocations and `lld` ICF)—safe for iOS Notification Service Extensions (24 MiB RAM limit) and Wear OS.

---

## Documentation Guide

Start with the document that matches what you're working on:

| Document | Best For | Covers |
|---|---|---|
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | New contributors & reviewers | System boundary vs. native apps, crate DAG, dependencies, end-to-end Sans-I/O packet flow, and concurrency model across all 61 stateful FFI engines. |
| **[docs/WIRE_AND_PROTOCOL.md](docs/WIRE_AND_PROTOCOL.md)** | Protocol & mesh engineers | Outer v1/v2 frame layout, 17-type `MessageType` admission limits, `NotificationStreamAssembler`, 8-prefix `UnifiedPeerId`, padding/DEFLATE, inner TLV/group/voice/vouch/board/Tri-Band/LoRa/Cashu V3–V4 codecs, GCS sync & 3-pass fail-closed archive restore, and protocol engines (`MeshTopologyGraph`, `RelayEngine`, `GossipSyncEngine`, `MessageRouter`, `CourierStore` & `BridgeCourierEngine`, `LocalPrekeyStore` & `PrekeyBundleStore`, BLE transport policies, `SpamFilter`, `LiveVoiceReassembler`, `BoardStore`, `DeviceLinkingState`, `HistoryPolicyState`, `UwbProximitySession`, `LoRaRelayEngine`, `CashuWalletState`, security & peer-state `0x21` policies, `PrivacyMode` / geohash / remote-media & live-location consent policies, 1-hop `VouchStore` & `FeedAuthorTrust`, Bridge/Gateway + rendezvous admission, `GroupRegistry` & Groups/Crews delivery/radar, nicknames, linear-time rich-text/URL/Lightning tokenization, anti-spoof action emotes, reactions/quoted replies, and IRC/mid-string composer commands). |
| **[docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)** | Security auditors | Key hierarchy & `PeerID` binding, Noise Rev 34 (`XX`/`IK`/`NK`/`X`) & iOS quarantine rollback/cooldown, 1024-packet RFC 6479 replay window, Courier v1 & Prekey v2 Noise `X` sealing, at-rest `sealed_envelope` & standalone XChaCha20-Poly1305, Ed25519 & verification QR/challenge-response/vouching/board posts, RFC 7914 scrypt identity backups & multi-device linking, Cashu NUT-00 BDHKE & NUT-12 offline DLEQ, Tri-Band UWB SAS & Wi-Fi bulk AEAD, Groups & Crews AEAD/dual-signing (`CrewInvite`, 169 B beacon MTU omission), Blossom AES-256-GCM remote media & BUD-02/11 pools, peer ID rotation & courier tags, PBKDF2-HMAC-SHA256 channel encryption, NIP-01/44/17/59/98, zero-knowledge push gateway & inline decryptor, Nostr social profiles/follows & `HomeFeedSession`, legacy `v2:`, `SharedKeyCache`, `CustomRelaySettings`, Nostr DM inbound classifier/outbound planner & `StandardRumorClock`, relay verify-before-dedup admission/reliability & 3-day anti-eclipse CSV hold, favorites/friend-invite anti-hijacking, canonical contact/alias folding, Place Feed session/event builders, and memory zeroization. |
| **[docs/FFI_AND_WRAPPERS.md](docs/FFI_AND_WRAPPERS.md)** | iOS & Android engineers | UniFFI 0.33 exports across all 21 FFI modules (61 stateful objects), Android `:core:bitchat-core` Gradle/JNA (`5.17.0` 16 KiB alignment), iOS/macOS SwiftPM XCFramework, Kotlin/Swift examples, and adding new FFI APIs. |
| **[docs/FORMAL_VERIFICATION.md](docs/FORMAL_VERIFICATION.md)** | Verification & QA | 3-layer formal verification: **93 Kani CBMC proofs**, **6 TLA+/TLC specs (32 safety invariants)**, **23 `proptest` refinement & oracle suites**, golden vectors, coverage, mutation testing, and CI gates. |
| **[docs/BINARY_PROVENANCE.md](docs/BINARY_PROVENANCE.md)** | Release & supply-chain audits | Pinned Docker Android NDK r27d & Apple XCFramework reproducible builds, `PROVENANCE.json`, `SHA256SUMS`, and GitHub Release pipeline. |
| **[docs/MOTIVATION.md](docs/MOTIVATION.md)** | Background & rationale | Why `bitchat-core` was created, architectural tradeoffs, and the historical iOS/Android protocol divergences it reconciled. |

---

## Workspace Crates

| Crate | Summary |
|---|---|
| [`crates/bitchat-wire`](crates/bitchat-wire) | Outer v1/v2 `BinaryProtocol` framing, 17-type `MessageType` registry (`0x01`–`0x2C`), `NotificationStreamAssembler`, 8-prefix `UnifiedPeerId`, PKCS#7 padding, raw-DEFLATE (+ RFC 1950 fallback), per-type `DecodeLimits`, deterministic 16-byte sync packet IDs, inner TLV codecs (`Announcement`, `AuthenticatedPeerState`, `NoisePayload`, `PrivateMessage`, `ChatMessage`, `FilePacket`, `Fragment` with custom-MTU v1/v2 sizing, `RequestSync`, `VouchAttestation`, `BoardPost`/`BoardTombstone`), Tri-Band (`UwbHandshake`, `WiFiBulkOffer`/`Accept`) & LoRa (`LoRaChunkFrame`, CRC-16/CCITT, KISS, Meshtastic protobuf), Groups & Crews TLV/envelope/telemetry codecs, `MeshPingPayload`, `VoiceBurstPacket` & `VoiceBurstPacketizer`, `CourierEnvelope`, `PrekeyBundle`, `AnnounceV2`, `NostrCarrier`, reactions/stable IDs/remote media descriptors, full Cashu V3 JSON & V4 CBOR token encoder/decoder + NUT-02 v1/v2 keyset ID derivation, Golomb-Coded Sets (`GcsFilter`), and stateful `FragmentReassembler`. |
| [`crates/bitchat-nostr`](crates/bitchat-nostr) | Pure-Rust secp256k1 (`k256`), BIP-340 Schnorr signing/verification, strict BIP-173 Bech32 (`npub`/`nsec`), NIP-01 canonical events/8 named filters & wire codec (`EVENT`/`REQ`/`CLOSE` + relay frame parser + `BoundedRelayFrameQueue` + `SubscriptionScopedInboundGate`), verify-before-dedup `RelayInboundAdmissionGate` with 8-strike forged-signature quarantine, relay reliability engines (`PublishConfirmationTracker`, `RelayEoseRegistry`, `PendingEventQueue`, `TorFailureWaveTracker`, `PendingGiftWrapTracker`, jittered backoff, Tor `RelayPoolKey`), NIP-13 Proof-of-Work & adaptive budgets, NIP-44 v2 AEAD & zeroizing LRU `SharedKeyCache`, configurable legacy `v2:` XChaCha20-Poly1305 (up to 640 KiB for group payloads), NIP-17/59 gift-wrapping, inbound DM classifier & outbound DM/control planner (`dm_pipeline.rs`, `StandardRumorClock`), zero-knowledge push gateway (`push.rs`: rotating wake tags, NIP-98 auth, Tor-gated panic revocation, inline gift-wrap decryptor, Cashu-redacting preview sanitizer, sealed NSE metadata), social layer (`social.rs`: kind-0 profiles, kind-3 follows, public kind-1 notes, `HomeFeedSession`), full Nostr event builders, `bitchat1:` embedded packets & group embeds, geohash math, SSRF-hardened relay/HTTPS URL normalization & `CustomRelaySettings` (`.onion -> ws://`, opt-in DM list), strict anti-eclipse geo-relay directory CSV validation with 3-day hold (`relay_directory.rs`), canonical contact/alias folding (`contacts.rs`), full sans-I/O `PlaceFeedSession`, Blossom BUD-01/02/11 auth, key-bound cache filenames & `BlossomServerPool`, Favorites & dual-signed `CrewInvite`, `VerifiedEventFilter`, O(1) LRU `NostrEventDeduplicator`, `NostrPeerInteropState`, `DmRelayListRetrySchedule`, and `DmRelayListResolverState`. |
| [`crates/bitchat-crypto`](crates/bitchat-crypto) | Noise Protocol Rev 34 (`XX`, `IK`, `NK`, `X`) over `25519_ChaChaPoly_SHA256`, low-order & blacklisted X25519 key rejection, zeroized secrets, BitChat 4-byte BE transport framing with 1024-packet RFC 6479 circular-bitmap replay protection, Sans-I/O `NoiseSession` & `NoiseSessionManager` (slot-key normalization, iOS quarantine rollback/60s anti-DoS cooldown/1s initiator grace, `.privateFile` extension), Courier v1 & Prekey v2 Noise `X` sealing (`seal_courier_payload`, `seal_prekey_payload`), at-rest `sealed_envelope` & standalone XChaCha20-Poly1305 (`sealed_envelope.rs`), Ed25519 dual-preimage packet signing, `verify_announcement_binding`, verification QR/challenge-response, `VouchAttestation` & Bulletin Board post/tombstone signing/verification, pure-Rust RFC 7914 scrypt (`scrypt.rs`) & encrypted identity backup v2 / device-link v2 (`identity_backup.rs`), Cashu NUT-00 BDHKE & NUT-12 offline DLEQ proofs (`cashu.rs`), Tri-Band UWB 6-digit SAS & Wi-Fi bulk HKDF/HMAC/ChaCha20-Poly1305 streaming (`triband.rs`), Groups & Crews AEAD/dual-signing/epoch transition state machine (including 169-byte Crew beacon MTU binding omission), Blossom AES-256-GCM encrypted remote media (`seal_remote_media` / `open_remote_media`), courier tags & rotating peer IDs / recognition tag blocks / `sign_prekey_bundle` & `verify_prekey_bundle`, and legacy password-protected channel encryption (`ChannelEncryptionStore`). |
| [`crates/bitchat-protocol`](crates/bitchat-protocol) | `MeshTopologyGraph` (strict two-way confirmed edges, deterministic BFS v2 source routing, all 6 gates of `SOURCE_ROUTING.md` §8), `RelayEngine` & `PacketDeduplicator`, `GossipSyncEngine`, `RequestSyncTracker` & 3-pass fail-closed gossip archive validator (`validate_restored_gossip_archive`), `MessageRouter` & `PrivateDeliveryAttemptTracker`, Courier Store-and-Forward (`CourierStore`, `BridgeCourierEngine`), One-Time Prekey lifecycle (`LocalPrekeyStore`, `PrekeyBundleStore`, `PendingPrekeyBundleQueue`), BLE transport-layer policy engines (`ble_policies.rs`: ping RTT/rate limiter, fanout selector, fragment transfer scheduler, prioritized relay store, directed spool, source-route failure cache, Noise queues, private-media receipt store, connection/link-retirement schedulers), `SpamFilter`, `LiveVoiceReassembler`, `BoardStore`, `DeviceLinkingState`, `HistoryPolicyState`, `UwbProximitySession`, `LoRaRelayEngine`, `CashuWalletState`, security & admission engines (`LinkAuthState`, `NoiseRateLimiter`, `AnnouncementPreflight`, HSTS private-media send policy, `PeerStateCoordinatorState`), privacy & location policies, 1-hop Web-of-Trust `VouchStore`, `FeedAuthorTrust` & `resolve_local_wot_trust`, Internet Bridge & Gateway, Groups & Crews (`GroupRegistry`, `GroupInboxBuffer`, `GroupOutboxQueue`, `GroupKeyDeliveryTracker`, `CrewRadarState`, `GroupMeshResendTracker`), nicknames, rich-text/URL/Lightning tokenization, anti-spoof action emotes, unified peer projection / silent cross-identity block & geohash activity trackers (`peer_utilities.rs`), reactions/quoted replies, and IRC/extended composer commands. |
| [`crates/bitchat-ffi`](crates/bitchat-ffi) | Thin UniFFI 0.33 proc-macro facade split across 21 modules (`lib.rs`, `crypto.rs`, `nostr.rs`, `place_feed.rs`, `dm_pipeline.rs`, `protocol.rs`, `chat_text.rs`, `groups.rs`, `bridge.rs`, `favorites.rs`, `relay_admission.rs`, `relay_reliability.rs`, `privacy.rs`, `vouch.rs`, `board.rs`, `identity_backup.rs`, `push.rs`, `social.rs`, `triband.rs`, `cashu_wallet.rs`, `ios_parity.rs`) exporting stateless functions, value types, and 61 `Mutex`-guarded stateful objects to Swift 6, Kotlin/Android, and Python. |
| [`spec/`](spec) | Cross-platform golden vectors (`wire-format-test-vectors.json`, `noise-test-vectors.json`) and frozen released iOS (`733098bb`) & Android (`b7f0b33d`) legacy Nostr DM fixtures. |

---

## Testing & Formal Verification

Run the standalone verification suite locally (zero dependency on `bitchat-ios` or `bitchat-android`):

```sh
./scripts/check-invariants.sh   # Enforce zero async runtime & zero C crypto dependencies
./scripts/test-all.sh           # Rust tests + golden-bindings diff + Python FFI E2E
./scripts/coverage.sh           # LLVM source-based coverage report (enforces >= 85% line floor)
./scripts/mutants.sh            # Mutation testing via cargo-mutants across core crates
./scripts/verify-formal.sh      # Layer 3 (proptest) + Layer 2 (TLA+/TLC) + Layer 1 (Kani CBMC)
```

All gates run automatically in GitHub Actions:
- [ci.yml](.github/workflows/ci.yml) — `rustfmt`, `clippy -D warnings`, invariants, Linux Rust tests, golden-bindings diff check, Python / Kotlin JVM FFI E2E, 5 MiB host release size gate, and `>= 85%` LLVM coverage gate.
- [formal-verification.yml](.github/workflows/formal-verification.yml) — 93 Kani CBMC proofs, 6 TLA+/TLC protocol models (32 invariants), and 23 `proptest` refinement & oracle suites (`PROPTEST_CASES=1000`).
- [mutation-testing.yml](.github/workflows/mutation-testing.yml) — Weekly & manual `cargo-mutants` sweep enforcing per-crate mutation kill-rate floors.
- [security-audit.yml](.github/workflows/security-audit.yml) — RustSec `cargo audit` on push/PR and weekly schedule.
- [release-artifacts.yml](.github/workflows/release-artifacts.yml) — Reproducible Android artifact builds and release publishing.

The macOS jobs (Rust tests, Swift 6 FFI E2E, Apple artifact build) are commented out for now. Run those checks on a Mac; releases carry only the Android bundle.

---

## Building Reproducible Native Artifacts

```sh
# 1. Generate Swift & Kotlin UniFFI bindings into bindings/ and verify against tests/golden_bindings/
python3 tests/test_golden_bindings.py

# 2. Build & verify reproducible 4-ABI Android JNI bundle (pinned Rust 1.100.1 + NDK r27d container, 16 KiB aligned)
./scripts/rebuild-android-in-container.sh

# 3. Build & verify reproducible Apple XCFramework + SwiftPM bundle (macOS + Xcode)
./scripts/build-apple.sh

# 4. Re-verify SHA256SUMS, PROVENANCE.json, host-path leaks, and ELF 16 KiB alignment
./scripts/verify-artifacts.sh android
./scripts/verify-artifacts.sh apple
```

See [docs/BINARY_PROVENANCE.md](docs/BINARY_PROVENANCE.md) and [docs/FFI_AND_WRAPPERS.md](docs/FFI_AND_WRAPPERS.md) for packaging and app integration details.
