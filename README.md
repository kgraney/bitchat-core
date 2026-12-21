# bitchat-core

Shared Rust protocol core for `bitchat-ios` and `bitchat-android`, exported via **UniFFI** as vendored native artifacts (`BitChatCoreFFI.xcframework` + `libbitchat_core.so`) with deterministic build provenance.

## Current Scope (Slices 1–5)

- `crates/bitchat-wire` — Pure, synchronous, Sans-I/O protocol & wire layer:
  - **Slice 1 (Outer Framing & Limits):**
    - Canonical 17-type `MessageType` registry (`0x01`–`0x2C`)
    - Outer v1/v2 `BinaryProtocol` framing, `WirePayloadEncoding` preservation, and `expected_frame_length`
    - PKCS#7 block padding (256-byte wire stride + legacy signing block sizes + dual verification preimages)
    - Raw-DEFLATE compression + strict exact-length decompression (with RFC 1950 zlib fallback)
    - Per-type payload & expansion-ratio admission limits (`DecodeLimits::canonical()` + `DecodeLimits::android_compat()`)
    - Deterministic 16-byte sync packet IDs (`SHA-256`)
  - **Slice 2 (Inner Codecs, Fragmentation & Sync Primitives):**
    - `PeerCapabilities` (minimal little-endian + canonical validation) & `PeerID` fingerprint/short routing ID derivation
    - `AnnouncementPacket` (with `unknown_tlvs` preservation) & `AuthenticatedPeerStatePacket`
    - `NoisePayload` (including legacy `0x09` → canonical `0x20` private-file upgrade) & `PrivateMessagePacket` (`0x01` + extended `0x02`)
    - `ChatMessagePayload` (flags, timestamps, UTF-8 byte lengths, encrypted content substitution)
    - `FilePacket` (mixed-width v2 TLV + legacy 8-byte size / 2-byte content decode + 1 MiB ceiling)
    - `FragmentPayload`, `split_frame_into_fragments`, and stateful Sans-I/O `FragmentReassembler` (bounded by per-type frame caps & explicit-clock TTL expiry)
    - `GcsFilter` (Golomb-Coded Set build/trim/decode/contains) + `SyncTypeFlags` + `RequestSyncPacket` (with `fragment_id_filter`)
- `crates/bitchat-nostr` — **Slice 3 (Nostr Crypto, Private Envelopes, Geohash & Relays):**
  - Pure-Rust secp256k1 (`k256`): keypair gen, x-only pubkey derivation, BIP-340 Schnorr signing & strict lowercase-hex verification, x-only & compressed-point ECDH
  - Strict BIP-173 Bech32 (`npub`/`nsec` + canonical zero-padding & extended Nostr payload support)
  - NIP-01 canonical event ID/JSON & inbound tag safety bounds, plus NIP-13 Proof-of-Work mining & validation
  - Full spec-compliant NIP-44 v2 authenticated encryption AND BitChat legacy `v2:` (XChaCha20-Poly1305) backward-compatible encryption
  - NIP-17 / NIP-59 gift-wrap/seal/rumor creation (with 22h max outbound randomization slack inside iOS's 24h lookback), multi-device self-copies, strict decryption (anti-forgery & anti-downgrade), kind-10050 DM relay lists, and kind-20000/20001 geohash events
  - `bitchat1:` base64url embedded packets (with fresh random 8-byte unlinkable sender IDs for recipient-less geohash DMs/acks)
  - Geohash encode/decode/neighbors (integer bit-grid) and canonical built-in DM relays + security-hardened relay URL normalization
- `crates/bitchat-crypto` — **Slice 4 (Noise XX/IK/NK/X, Replay Protection, Ed25519 & Peer-ID Binding):**
  - Pure-Rust Noise Protocol Framework (Rev 34) over `25519_ChaChaPoly_SHA256` (`XX`, `IK`, `NK`, `X`) with zeroized secrets and low-order key rejection
  - BitChat transport framing (`<4B BE nonce><ciphertext><16B tag>`) with 1024-packet RFC 6479 circular-bitmap sliding-window replay protection (atomic post-AEAD updates)
  - Sans-I/O `NoiseSession` with explicit clock (`now_ms`), strict `expected_remote_peer_id` binding before transport exposure, 32-byte `handshake_hash` session token, `.privateFile` size extension, and 90%/100% timeout renegotiation/expiry
  - Ed25519 packet signing & dual-preimage verification, `verify_announcement_binding`, and overflow-safe verification QR freshness (`NOISE_PEER_ID_BINDING.md`)
- `crates/bitchat-protocol` — **Slice 5 (Mesh Topology, Source Routing, Relay, Gossip Sync & MessageRouter):**
  - `MeshTopologyGraph`: strict two-way confirmed neighbor edges, v2 capability tracking, deterministic BFS `find_source_route`, all 6 gates of `SOURCE_ROUTING.md` §8 (`plan_source_route_for_packet`), route-failure cooldowns, and expiry
  - `RelayEngine` & `PacketDeduplicator`: bounded time-expiring 16-byte packet-ID dedup, link-local filtering, VoiceFrame TTL capping, v2 source-route unicast forwarding with loop detection, `WirePayloadEncoding` preservation, and deterministic adaptive flood throttling
  - `GossipSyncEngine` & `RequestSyncTracker`: GCS filter building with `since_timestamp` cursor, targeted `fragment_id_filter` resync, `is_rsr = true` / `ttl = 0` serving, per-peer 8/30s response rate limiting, and strict RSR allowlist/window/skew validation (`REQUEST_SYNC_MANAGER.md`)
  - `MessageRouter`: Sans-I/O private-message outbox with 4s transport failover, BLE vs Nostr content-length gating, Nostr OK / courier / bridge-courier fallback, monotonic delivery/read receipt retirement, and 24h TTL expiry
- `crates/bitchat-ffi` — Thin UniFFI facade exporting Slices 1–5 (including stateful `FragmentReassembler`, `NoiseSession`, `MeshTopologyGraph`, `RelayEngine`, `GossipSyncEngine`, and `MessageRouter` objects) to Swift, Kotlin, and Python.
- `spec/` — Shared cross-platform golden vectors (`wire-format-test-vectors.json`, `noise-test-vectors.json`) and frozen released iOS (`733098bb`) & Android (`b7f0b33d`) Nostr DM fixtures.

See [docs/SLICE_1_DESIGN.md](docs/SLICE_1_DESIGN.md) for the design and reconciled iOS/Android divergences.

## Isolated Testing & Standalone E2E

Run the full isolated verification suite (zero dependency on `bitchat-ios` or `bitchat-android`):

```sh
./scripts/test-all.sh
```

This runs:
1. `crates/bitchat-wire/tests/golden_vectors.rs` — 100% of `spec/wire-format-test-vectors.json` (with real Ed25519 signature verification) + 100% of Android's `ClientRewriteWireContractTest` & `PacketPayloadLimitsWireContractTest` vectors.
2. `crates/bitchat-wire/tests/exhaustive_negative_tests.rs` — Exhaustive prefix-truncation sweeps across every codec, 2,000 deterministic fuzz/corruption iterations, decompression bomb & trailing-byte checks, TLV duplicate/non-canonical rejections, fragment DoS/TTL bounds, and GCS edge cases.
3. `crates/bitchat-wire/tests/e2e_mesh_scenarios.rs` — Standalone multi-node Alice ↔ Relay ↔ Bob E2E scenarios (announce relay + Ed25519 verify, fragmented 6 KiB private file over scrambled/duplicating BLE link, 50-packet GCS gossip sync diff + targeted fragment resync, private DM + receipt + authenticated peer state).
4. `tests/e2e_ffi_python.py` — Real C-ABI foreign-language E2E test executing UniFFI-generated Python bindings against the compiled `libbitchat_core.so`.

## Vendored Artifact Builds

```sh
# Regenerate Swift & Kotlin UniFFI bindings
./scripts/generate-bindings.sh

# Build vendored Apple XCFramework (macOS + Xcode)
./scripts/build-apple.sh

# Build vendored Android JNI libraries (4 ABIs + 16 KiB alignment check)
./scripts/build-android.sh
```
