# Wire Format & Protocol State Machines

This document specifies the binary wire format and codecs in [`crates/bitchat-wire`](../crates/bitchat-wire) and the Sans-I/O protocol state machines in [`crates/bitchat-protocol`](../crates/bitchat-protocol).

## Contents

- [Part 1: Outer Binary Framing (`bitchat-wire`)](#part-1-outer-binary-framing-bitchat-wire)
  - [Frame Layout (v1 & v2)](#frame-layout-v1--v2)
  - [Relay Byte Preservation (`WirePayloadEncoding`)](#relay-byte-preservation-wirepayloadencoding)
  - [Message Types & Admission Limits](#message-types--admission-limits)
  - [Padding, Compression & Sync Packet IDs](#padding-compression--sync-packet-ids)
- [Part 2: Inner Codecs, Fragmentation & Structured Decoders (`bitchat-wire`)](#part-2-inner-codecs-fragmentation--structured-decoders-bitchat-wire)
  - [Peer Identity & Capabilities](#peer-identity--capabilities)
  - [Inner TLV Payloads](#inner-tlv-payloads)
  - [Groups & Crews Wire Codecs (`groups.rs`)](#groups--crews-wire-codecs-groupsrs)
  - [Mesh Ping, Voice Bursts, Courier, Prekeys, AnnounceV2 & Carriers](#mesh-ping-voice-bursts-courier-prekeys-announcev2--carriers)
  - [Interactions, Stable Message IDs & Cashu V3/V4 Tokens](#interactions-stable-message-ids--cashu-v3v4-tokens)
  - [Fragmentation & `FragmentReassembler`](#fragmentation--fragmentreassembler)
  - [Golomb-Coded Sets (`GcsFilter`) & `RequestSyncPacket`](#golomb-coded-sets-gcsfilter--requestsyncpacket)
- [Part 3: Protocol State Machines (`bitchat-protocol`)](#part-3-protocol-state-machines-bitchat-protocol)
  - [1. `MeshTopologyGraph` & v2 Source Routing](#1-meshtopologygraph--v2-source-routing)
  - [2. `RelayEngine` & `PacketDeduplicator`](#2-relayengine--packetdeduplicator)
  - [3. `GossipSyncEngine` & `RequestSyncTracker`](#3-gossipsyncengine--requestsynctracker)
  - [4. `MessageRouter`](#4-messagerouter)
  - [5. Anti-Spam Engine (`SpamFilter`)](#5-anti-spam-engine-spamfilter)
  - [6. Link Auth, Rate Limiting, Peer-State `0x21` & Private Media Admission (`security.rs`)](#6-link-auth-rate-limiting-peer-state-0x21--private-media-admission-securityrs)
  - [7. Internet Bridge & Gateway (`bridge.rs`)](#7-internet-bridge--gateway-bridgers)
  - [8. Groups & Crews Registry, Delivery & Crew Radar (`group_registry.rs`, `groups_delivery.rs`)](#8-groups--crews-registry-delivery--crew-radar-group_registryrs-groups_deliveryrs)
  - [9. IRC Slash Commands & Mention Autocomplete (`commands.rs`)](#9-irc-slash-commands--mention-autocomplete-commandsrs)
  - [10. Geohash Location Privacy & `PrivacyMode` (`privacy.rs`)](#10-geohash-location-privacy--privacymode-privacyrs)
  - [11. 1-Hop Web-of-Trust Vouching & Unified `FeedAuthorTrust` (`vouch.rs`)](#11-1-hop-web-of-trust-vouching--unified-feedauthortrust-vouchrs)
  - [12. Live Voice Reassembly (`live_voice.rs`)](#12-live-voice-reassembly-live_voicers)
  - [13. Nicknames, Rich-Text/URL Tokenization & Interactions (`nicknames.rs`, `rich_text.rs`, `interactions.rs`)](#13-nicknames-rich-texturl-tokenization--interactions-nicknamesrs-rich_textrs-interactionsrs)
  - [14. Bulletin Board (`board.rs`), Device Linking (`device_linking.rs`) & Disappearing History Policy (`history_policy.rs`)](#14-bulletin-board-boardrs-device-linking-device_linkingrs--disappearing-history-policy-history_policyrs)
  - [15. Tri-Band Radio & LoRa Fabric (`triband.rs`, `lora.rs`)](#15-tri-band-radio--lora-fabric-tribandrs-lorars)
  - [16. Cashu Pocket Wallet (`bitchat-wire/src/cashu.rs`, `bitchat-protocol/src/cashu_wallet.rs`)](#16-cashu-pocket-wallet-bitchat-wiresrccashurs-bitchat-protocolsrccashu_walletrs)
  - [17. Courier Store-and-Forward, One-Time Prekeys & BLE Transport Policies (`courier.rs`, `prekeys.rs`, `ble_policies.rs`, `peer_utilities.rs`)](#17-courier-store-and-forward-one-time-prekeys--ble-transport-policies-courierrs-prekeysrs-ble_policiesrs-peer_utilitiesrs)

---

## Part 1: Outer Binary Framing (`bitchat-wire`)

### Frame Layout (v1 & v2)

All mesh packets share one outer binary framing format (`BinaryProtocol`) supporting version `1` (legacy 2-byte payload length, no source route) and version `2` (4-byte payload length, optional explicit source route):

```mermaid
flowchart TD
    subgraph Header["Fixed Header (14 B v1 / 16 B v2)"]
        direction LR
        H1["version (1 B)"] --> H2["packet_type (1 B)"] --> H3["ttl (1 B)"] --> H4["timestamp (8 B BE)"] --> H5["flags (1 B)"] --> H6["payload_len (2 B v1 / 4 B v2 BE)"]
    end

    subgraph Body["Addressing, Payload & Trailer"]
        direction LR
        B1["sender_id (8 B)"] --> B2["recipient_id (0 or 8 B)"] --> B3["route (v2 only: 1 + 8*N B)"] --> B4["payload (raw or orig_size + raw-DEFLATE)"] --> B5["Ed25519 signature (0 or 64 B)"] --> B6["PKCS#7 padding (0..255 B)"]
    end

    Header --> Body
```

| Offset | Field | Size | Details |
|---|---|---|---|
| `0` | `version` | 1 B | `1` (`V1_HEADER_SIZE = 14`) or `2` (`V2_HEADER_SIZE = 16`). Any other version fails with `WireError::InvalidVersion`. |
| `1` | `packet_type` | 1 B | Canonical `MessageType` (`0x01`–`0x2C`), stored as raw `u8` so unknown future types can still be decoded and bounded. |
| `2` | `ttl` | 1 B | Remaining hop budget; decremented by 1 at each relay (`0` = link-local / do not relay). |
| `3..10` | `timestamp` | 8 B | Big-endian Unix timestamp in milliseconds. |
| `11` | `flags` | 1 B | Bitmask at `FLAGS_OFFSET = 11`: `HAS_RECIPIENT (0x01)`, `HAS_SIGNATURE (0x02)`, `IS_COMPRESSED (0x04)`, `HAS_ROUTE (0x08)`, `IS_RSR (0x10)`. |
| `12..13` (v1) / `12..15` (v2) | `payload_len` | 2 B / 4 B | Big-endian byte length of the wire payload section (including the `original_size` prefix when `IS_COMPRESSED` is set). |
| `14` (v1) / `16` (v2) | `sender_id` | 8 B | Originator's short routing ID (first 8 bytes of `SHA-256(x25519_static_pub)`). |
| optional | `recipient_id` | 0 or 8 B | Present iff `HAS_RECIPIENT`. All-`0xFF` (`BROADCAST_RECIPIENT_ID`) denotes broadcast. |
| optional | `route` | 0 or `1 + 8*N` B | **v2 only.** Per `SOURCE_ROUTING.md` §1, `HAS_ROUTE` is strictly ignored on v1 frames (proven in Kani). |
| variable | `payload` | `payload_len` B | Raw bytes, or `[original_size (2 B v1 / 4 B v2 BE) || raw_deflate_bytes]`. |
| optional | `signature` | 0 or 64 B | Present iff `HAS_SIGNATURE`. Ed25519 signature over the canonical signing preimage. |
| optional | `padding` | `0..255` B | Optional PKCS#7 wire padding up to the 256-byte bucket stride. |

### Relay Byte Preservation (`WirePayloadEncoding`)

Relays must forward packets with decremented `ttl` without altering the originator's compressed bytes—otherwise Ed25519 verification would fail at downstream hops. When `bitchat-wire::decode` parses a frame, it attaches `BitchatPacket.wire_payload`:

```rust
WirePayloadEncoding::Compressed(Vec<u8>)  // exact compressed wire bytes from originator
WirePayloadEncoding::Uncompressed         // originator sent raw uncompressed bytes
```

On re-encode, `encode()` reuses `wire_payload` verbatim instead of re-running compression heuristics.

### Message Types & Admission Limits

Before allocating payload or decompression buffers, `DecodeLimits` enforces per-type maximum payload lengths, frame lengths, and DEFLATE expansion ratios ($`\text{original\_size} / \text{compressed\_size} \le R_{\max}`$):

| Byte | `MessageType` | Role | Canonical Max Payload | Max Deflate Ratio |
|---|---|---|---|---|
| `0x01` | `Announce` | Signed peer presence + identity/neighbor/capability TLVs | 4 KiB | 1032× |
| `0x02` | `Message` | Public broadcast / channel chat message | 128 KiB | 1032× |
| `0x03` | `Leave` | Peer departure notice | 4 KiB | 1032× |
| `0x04` | `CourierEnvelope` | Store-and-forward envelope carried by a trusted peer | 64 KiB | 1032× |
| `0x10` | `NoiseHandshake` | Noise `XX`/`IK` handshake message (`m1`/`m2`/`m3`) | 4 KiB | 1032× |
| `0x11` | `NoiseEncrypted` | Noise AEAD transport payload (DMs, receipts, peer state, private files) | ~1.18 MiB (`MAX_FRAMED_FILE_BYTES`) | **32×** |
| `0x20` | `Fragment` | Chunk of a fragmented outer frame | 1,280 B | 1032× |
| `0x21` | `RequestSync` | Link-local GCS gossip sync request | 8 KiB | 1032× |
| `0x22` | `FileTransfer` | Binary file / image / voice note TLV packet (1 MiB content cap) | ~1.18 MiB (`MAX_FRAMED_FILE_BYTES`) | **32×** |
| `0x23` | `BoardPost` | Signed geohash bulletin-board post or tombstone | 4 KiB | 1032× |
| `0x24` | `PrekeyBundle` | Signed batch of one-time prekeys (gossiped) | 4 KiB | 1032× |
| `0x25` | `GroupMessage` | Group-encrypted broadcast | 128 KiB | 1032× |
| `0x26` | `Ping` | Directed echo request (nonce + origin TTL) | 4 KiB | 1032× |
| `0x27` | `Pong` | Directed echo reply | 4 KiB | 1032× |
| `0x28` | `NostrCarrier` | Signed Nostr event ferried between mesh peer and gateway | 64 KiB | 1032× |
| `0x29` | `VoiceFrame` | Ephemeral push-to-talk burst (never gossip-synced) | 4 KiB | 1032× |
| `0x2C` | `AnnounceV2` | Identity-free presence for rotating peer IDs | 4 KiB | 1032× |
| *Other* | *Unknown future type* | Preserved as raw `u8` for forward compatibility | 128 KiB | 1032× |

- **`DecodeLimits::canonical()` (default):** Enforces `MAX_FRAMED_FILE_BYTES` (~1.18 MiB) and a tight **32×** DEFLATE ratio cap on `FileTransfer` and `NoiseEncrypted`—stopping decompression-bomb amplification on incompressible media or ciphertext.
- **`DecodeLimits::android_compat()`:** Relaxed compatibility profile (`10_485_760` B, same `32×` media ratio) for callers requiring the extended 10 MiB media payload ceiling.
- **Strict Framing & Pre-Inflation Bounds (`packet.rs`):** `decode_with_limits` validates exact frame length (`offset == valid_len`) **before** DEFLATE inflation (preventing 2× decompression amplification on padded or malformed compressed packets); `encode` rejects malformed non-64-byte signatures and omits compression whenever compressed bytes would exceed raw payload size.

### Padding, Compression & Sync Packet IDs

- **Wire Padding (`optimal_block_size`):** Frames of `1..=2048` bytes are PKCS#7-padded up to a 256-byte bucket stride (`256, 512, 768, 1024, 1280, 1536, 1792, 2048`) to reduce packet-size fingerprinting; frames `> 2048` bytes are left unpadded.
- **Compression (`compression.rs`):** Encodes with raw DEFLATE (RFC 1951). Decodes raw DEFLATE with exact declared `original_size` and strict EOF/no-trailing-bytes enforcement, with automatic fallback to RFC 1950 zlib streams for older peers.
- **Signing Preimages:**
  - `encode_packet_for_signing()` clears `ttl = 0`, strips `signature`, clears `IS_RSR (0x10)`, and pads using the legacy signing block sizes (`[256, 512, 1024, 2048]`) so Ed25519 signatures remain valid across hops and sync replay.
  - `signing_preimages_for_verification()` returns both the canonical signing-padded preimage and (when distinct) the 256-byte wire-padded preimage for backward-compatible signature verification.

#### Deterministic 16-Byte Sync Packet ID (`compute_packet_id`)

```math
\text{packet\_id} = \text{SHA-256}\!\left(\text{packet\_type} \parallel \text{sender\_id} \parallel \text{BE}_{64}(\text{timestamp}) \parallel \text{payload}\right)[0..16]
```

Because mutable routing fields (`ttl`, `route`, `is_rsr`) are excluded, every relay and gossip peer computes the exact same 16-byte ID for a packet.

---

## Part 2: Inner Codecs, Fragmentation & Structured Decoders (`bitchat-wire`)

### Peer Identity & Capabilities

- **Full Fingerprint:** `SHA-256(x25519_static_public_key)` (32 bytes / 64 lowercase hex characters).
- **Short Routing Peer ID:** First 8 bytes of the fingerprint (16 lowercase hex characters).
- **8-Prefix `UnifiedPeerId` (`peer.rs`):** Typed parser/formatter spanning bare mesh short/full hex plus all 7 cross-platform prefixes (`noise:`, `nostr_`, `nostr:`, `mesh:`, `group_`, `bridge_`, `contact_`) with canonical rendering and short-hex projection.
- **`PeerCapabilities(u64)`:** Minimal little-endian byte encoding (no trailing `0x00` bytes). `decode_canonical` rejects any encoding with trailing zero bytes (proven as an exact bijection over all $`2^{64}`$ values in Kani). Defines capability bits `PREKEYS (0)` through `LORA_BRIDGE (12)`, including `PRIVATE_MEDIA (8)`, `PRIVATE_MEDIA_RECEIPTS (9)`, and `NON_DESTRUCTIVE_NOISE_REPLACEMENT (10)`.

### Inner TLV Payloads

- **`AnnouncementPacket`:** TLV-encoded nickname, 32-byte Noise X25519 static public key, 32-byte Ed25519 signing public key, direct neighbor list (chunks of 8-byte peer IDs), optional `PeerCapabilities` TLV, and `unknown_tlvs` preserving unrecognized TLVs verbatim for forward compatibility.
- **`AuthenticatedPeerStatePacket`:** Authenticated inner payload carried inside Noise sessions (`NoisePayloadType::AuthenticatedPeerState = 0x21`) carrying `PeerCapabilities` and the 32-byte Ed25519 signing public key.
- **`NoisePayload` (`[type_byte][body...]`):** Carries 15 typed inner payloads inside `MessageType::NoiseEncrypted`:
  - `PrivateMessage (0x01)`, `ReadReceipt (0x02)`, `Delivered (0x03)`, `GroupInvite (0x06)`, `GroupKeyUpdate (0x07)`, `VoiceFrame (0x08)`, `VerifyChallenge (0x10)`, `VerifyResponse (0x11)`, `Vouch (0x12)`, `PrivateFile (0x20)`, `AuthenticatedPeerState (0x21)`, `NostrRouteExchange (0x22)`, `UwbHandshake (0x23)`, `WifiBulkOffer (0x24)`, `WifiBulkAccept (0x25)`.
  - Automatically upgrades the prerelease private-file alias `0x09` to canonical `0x20` on decode.
- **`PrivateMessagePacket`:** Inner TLV body of `NoisePayloadType::PrivateMessage (0x01)`:
  - Tag `0x00`: `message_id` (1-byte length, non-empty `<= 255` UTF-8 bytes; empty IDs rejected in Kani)
  - Tag `0x01`: `content` (1-byte length, `<= 255` UTF-8 bytes — default for BLE/mesh)
  - Tag `0x02`: `extended_content` (2-byte BE length, `<= 16,000` UTF-8 bytes — opt-in via `allow_extended_content` for Nostr)
- **`ChatMessagePayload`:** Binary public/channel chat payload with flags, millisecond timestamp, UTF-8 byte-length prefixes, and encrypted-content substitution support.
- **`FilePacket`:** Mixed-width v2 TLV file metadata (`fileName`, `fileSize`, `mimeType`, `content`) with backward-compatible decoding for legacy 8-byte `fileSize` and non-empty 2-byte `content` headers, linear-time reassembly of split `CONTENT` TLVs, explicit empty `CONTENT` support (`0x04 00 00 00 00` decodes to 0 bytes while missing `CONTENT` and truncated headers reject), strict `u16::MAX` metadata checks on encode, and 1 MiB payload cap (`file_transfer_limits::MAX_PAYLOAD_BYTES`; voice notes and compressed images capped at 512 KiB).
- **`VouchAttestation` (`vouch.rs`):** 1-byte-length TLV (`0x01` vouchee fingerprint, `0x02` vouchee Ed25519 key, `0x03` big-endian timestamp, `0x04` 64-byte Ed25519 signature; 144 B canonical) and `NoisePayloadType::Vouch (0x12)` batch codec (`<= 16` declared entries, bounded by entry count while skipping malformed individual entries) with overflow-safe `vouch_is_expired` (30 d max age, 1 h future skew, proven in Kani).

### Groups & Crews Wire Codecs (`groups.rs`)

- **Group Identity & Roster:** 16-byte `group_id` mapped to `group_<32hex>` peer IDs, canonical binary roster encoding (`count || (fingerprint[32] || signing_key[32] || nick_len || nick)*`) with grapheme-cluster-safe 64-byte nickname truncation, unique routing fingerprints (`decode_group_routing`), unique member fingerprints & signing keys, founder-pinning checks, and group name/message-ID validation.
- **Encrypted Envelope (`GroupMessageEnvelope`):** `group_id (16 B)`, `epoch (4 B)`, `nonce (12 B)`, `ciphertext || Poly1305 tag` (`> 16` B enforced on both encode and decode), and `is_silent_telemetry` flag (duplicate known TLVs rejected; non-`0x01` TLV `0x05` marker values decode forward-compatibly as `false`).
- **State & Key-Sync Payloads:** `GroupStatePayload` (including optional admin/signer TLV extensions, strict boolean TLV `0x0B`, and legacy dual-signature wire compatibility) and `GroupKeySyncRequest` (`0x07`, rejecting duplicate/malformed known TLVs) with canonical domain-separated signing preimages.
- **Crew Mode Binary Telemetry:**
  - `CrewLocationBeacon`: compact **15-byte** wire frame encoding microdegree coordinates ($`[-90^\circ, 90^\circ] \times [-180^\circ, 180^\circ]`$), accuracy, heading (`0..359` or unknown), battery (`0..100` or unknown), and TTL (`>= 60 s`), proven round-trip exact and bounded in Kani.
  - `CrewCheckInPayload`: **2-byte** wire frame (`status` `0..4` + optional battery) with localized fallback text and offline great-circle distance/bearing/cardinal math (`crew_relative_vector`).

### Mesh Ping, Voice Bursts, Courier, Prekeys, AnnounceV2 & Carriers

- **`MeshPingPayload` (`mesh_ping.rs`):** 9-byte `Ping`/`Pong` payload (`nonce[8] || origin_ttl`) and validated hop-count arithmetic (`1..=256`, proven in Kani).
- **`VoiceBurstPacket` & `VoiceBurstPacketizer` (`voice_burst.rs`):** Push-to-talk AAC burst framing (`stream_id`, sequence number, sample rate, ADTS 7-byte header generation `adts_frame_aac_16k_mono` capped at 8,184 B, and stateful streaming packetization/reassembly).
- **`CourierEnvelope` (`courier.rs`):** Store-and-forward envelope carrying daily-rotated `recipient_tag`, encrypted inner payload, and TTL metadata.
- **`PrekeyBundle` (`prekey_bundle.rs`):** Signed batch of one-time X25519 prekeys for asynchronous session setup.
- **`AnnounceV2` (`announce_v2.rs`):** Identity-free rotating peer-ID announcement carrying a fixed-size recognition tag block (`PeerIDRotation`).
- **`NostrCarrier` (`nostr_carrier.rs`):** Binary carrier envelope ferrying signed Nostr events (`TO_GATEWAY` / `FROM_GATEWAY` / `TO_BRIDGE` / `FROM_BRIDGE`) across the BLE mesh.

### Interactions, Stable Message IDs & Cashu V3/V4 Tokens

- **Interactions, Stable IDs & Media Validation (`interactions.rs`, `media_validation.rs`):**
  - Deterministic `mesh_message_stable_id`, `private_media_stable_id` (canonical `img_<uuid>.jpg` / `voice_<uuid>.m4a` only), and `is_stable_private_media_id`.
  - Reaction control codec (`[REACT:<target>:<emoji>]`) enforcing single-grapheme emoji validation via `unicode-segmentation` plus 128-byte UTF-8 caps on both target ID and emoji (blocking combining-mark bombs).
  - Encrypted remote media marker codec (`[bitchat-media:v1:<base64url-json>]`) and `RemoteMediaDescriptor` validation (strict marker/MIME/filename caps, non-empty URL, `NAME_MAX`-safe dotfile/control-free local filenames), alongside `media_validation.rs` (64-bit ISOBMFF `ftyp` `largesize` validation and linear-time leading-dot filename sanitization).
- **Cashu V3/V4 Token Codec (`cashu.rs`):**
  - Strict, panic-free encoder & decoder for Cashu V3 (`cashuA...` base64url JSON) and V4 (`cashuB...` base64url CBOR) bearer tokens with a custom bounded CBOR reader (`CASHU_MAX_NESTING_DEPTH = 16`, proven panic-free and depth-bounded in Kani), pre-validation length bounds on `cashu_bare_token_with_max_len`, case-insensitive keyset-ID deduplication, unit/amount/duplicate-proof/length enforcement on encode, and overflow-checked total amount extraction.

### Fragmentation & `FragmentReassembler`

- **`FragmentPayload`:** 13-byte fixed header (`fragment_id[8] || index: u16 BE || total: u16 BE || original_type: u8`) followed by chunk bytes, enforcing `total > 0 && index < total` (proven in Kani).
- **`split_frame_into_fragments`, `plan_outbound_fragments` & Custom-MTU Sizing:** Splits oversized encoded outer frames into MTU-sized fragments using exact 14-byte (v1) / 16-byte (v2) headers (`compute_outbound_fragment_data_size_with_mtu`, proven in Kani), accounting for recipient and non-empty source-route header overhead while clamping to `MAX_FRAGMENT_DATA_SIZE`.
- **`FragmentReassembler`:** Stateful Sans-I/O reassembler enforcing sender-scoped stream isolation, bounded concurrent streams (`max_streams`), accurate total byte budgets, per-type maximum reassembled frame size (`DecodeLimits`), inner `ttl == 0 && !is_rsr` enforcement on reassembled `RequestSync` packets, per-chunk RSR responder tracking, oldest-first stalled broadcast detection, surgical `remove_fragments_for_key`, and explicit-clock TTL expiry (`stream_ttl_ms`).
- **`NotificationStreamAssembler` (`stream_assembler.rs`):** BLE GATT notification stream framer enforcing an 8 MiB hard buffer cap, 250 ms partial-frame stall reset, PKCS#7 leading-pad discarding, byte-by-byte resynchronization past junk (accepting only a header with a plausible timestamp), and amortized compaction (pure `inspect_stream_prefix` verified panic-free in Kani).

### Golomb-Coded Sets (`GcsFilter`) & `RequestSyncPacket`

Bandwidth-efficient set reconciliation for mesh gossip hashes each 16-byte sync packet ID to a 63-bit non-negative integer, derives the Golomb-Rice parameter $`P`$ from the target false-positive rate $`\text{FPR}`$, and maps into $`[1, M)`$ (remapping $`0 \mapsto 1`$ so every delta is $`\ge 1`$):

```math
h(\text{id}) = \text{BE}_{64}\!\left(\text{SHA-256}(\text{id})[0..8]\right) \mathbin{\&} \left(2^{63} - 1\right)
```

```math
P = \text{clamp}\!\left(\left\lceil \log_2(1 / \text{FPR}) \right\rceil,\; 1,\; 32\right),
\qquad
M = \min\!\left(N \cdot 2^P,\; 2^{32} - 1\right)
```

```math
\text{bucket}(h, M) =
\begin{cases}
1 & \text{if } h \bmod M = 0, \\
h \bmod M & \text{otherwise}
\end{cases}
\;\in [1, M)
```

Bucketing and delta decoding guard against quotient shift overflow before `q << p` (`decode_to_sorted_set`). Buckets are sorted and delta-encoded with Golomb-Rice coding using parameter $`P`$, trimming from the tail if needed to fit the BLE byte budget (`estimate_max_elements`). **`RequestSyncPacket`** bundles `SyncTypeFlags` (omitting TLV `0x04` when empty, proven in Kani), optional `since_timestamp` cursor, GCS parameters $`(P, M, \text{data})`$, and optional `fragment_id_filter`.

---

## Part 3: Protocol State Machines (`bitchat-protocol`)

Every engine in `bitchat-protocol` is purely synchronous and takes an explicit `now_ms` clock.

### 1. `MeshTopologyGraph` & v2 Source Routing

Builds the local topology view from verified `AnnouncementPacket`s and v2 traffic (`crates/bitchat-protocol/src/graph.rs`). An undirected edge is **confirmed** iff both endpoints mutually announce each other and neither claim has expired (`DEFAULT_TOPOLOGY_ENTRY_TTL_MS = 60_000 ms`):

```math
\{A, B\} \in E_{\text{confirmed}} \iff (A \ne B) \;\land\; (B \in \text{claims}[A]) \;\land\; (A \in \text{claims}[B])
```

- **Claim Hygiene:** Self-loops are stripped, per-peer neighbors are capped at `MAX_NEIGHBORS_PER_PEER = 10`, and older/equal `packet_timestamp_ms` updates cannot overwrite newer, unexpired claims.
- **Deterministic BFS (`find_source_route`):** Computes the shortest intermediate-hop path (excluding `from` and `to`) over sorted confirmed adjacency lists, requiring every intermediate hop and the destination to be v2-capable, up to `DEFAULT_MAX_INTERMEDIATE_HOPS = 4`.
- **All 6 Origination Policy Gates (`plan_source_route_for_packet`, `SOURCE_ROUTING.md` §8, proven in Kani):** locally authored, directed non-broadcast/non-self unicast, `ttl > 1`, not directly connected, confirmed v2 path, and no active 60 s route-failure cooldown.

### 2. `RelayEngine` & `PacketDeduplicator`

Evaluates each inbound packet and returns `RelayDecision::Drop(DropReason)`, `ForwardUnicast { next_hop, packet, fallback_flood }`, or `Flood { packet }` (`crates/bitchat-protocol/src/relay.rs`):

- **Deduplication (`PacketDeduplicator`):** Bounded cache (`DEFAULT_DEDUP_CAPACITY = 2_048`, `DEFAULT_DEDUP_TTL_MS = 300_000 ms`) keyed by 16-byte `compute_packet_id`.
- **TTL Computation (`compute_relay_ttl`, proven in Kani):** Never emits `0` on relayed frames; link-local types (`RequestSync`, `AnnounceV2`) and `ttl <= 1` are never relayed; session-critical (`NoiseHandshake`) and directed frames bypass dense-network clamping; non-directed `Fragment`/`VoiceFrame` and general broadcasts clamp deterministically in dense networks (`HIGH_DEGREE_THRESHOLD`).
- **v2 Source-Route Unicast & Loop Rejection:** Rejects any route containing duplicate hops (`DropReason::RouteLoopDetected`), decrements `ttl` while preserving `WirePayloadEncoding`, and forwards to `route[idx + 1]` (or `recipient_id` at the final intermediate hop).
- **Timestamp Skew Helper:** `is_timestamp_within_standard_skew` enforces $`\lvert t_{\text{pkt}} - t_{\text{now}} \rvert \le 120\,000\text{ ms}`$ ($`\pm 2\text{ min}`$, proven overflow-free in Kani).

#### Adaptive Flood Throttling (`adaptive_relay_probability`)

A pure helper for hosts that want probabilistic flooding, given a caller-supplied $`u \in [0, 1)`$ (forward iff $`u < p(\text{ttl}', n)`$). `RelayEngine` itself does not use it: like iOS, it limits floods only by clamping the TTL to the node degree.

```math
p(\text{ttl}', n) =
\begin{cases}
1.00 & \text{if } \text{ttl}' \ge 4 \;\lor\; n \le 10, \\
0.85 & \text{if } 10 < n \le 30, \\
0.70 & \text{if } 30 < n \le 50, \\
0.55 & \text{if } 50 < n \le 100, \\
0.40 & \text{if } n > 100
\end{cases}
```

### 3. `GossipSyncEngine` & `RequestSyncTracker`

Implements GCS-based mesh reconciliation with strict anti-amplification and anti-injection controls (`crates/bitchat-protocol/src/sync_engine.rs`, `REQUEST_SYNC_MANAGER.md`):

- **Strict Sync Allowlist:** Only `{Announce (0x01), Message (0x02), FileTransfer (0x22), BoardPost (0x23), PrekeyBundle (0x24), GroupMessage (0x25)}` are gossip-syncable (exhaustively proven over all 256 byte values in Kani). Silent Crew telemetry envelopes are excluded from gossip caching.
- **Prekey Bundles & Board Posts:** Kept in separate stores of `200`, so neither can evict the other. Bundles are keyed by the owner's static key inside them: the newest per owner is kept, for 24 h, and a full store refuses new owners rather than evicting known ones.
- **Anti-Eclipse Sync Framing & Store Protection:** Limits `Announce` entries to at most half of a GCS filter so sybil announce floods can never starve chat messages or advance `since_timestamp` past older messages, ignores older `Announce` packets that would regress `latest_announcements`, rejects oversized packets before mutating caches, enforces `PUBLIC_MESSAGE_MAX_BYTES` in `restore_archive_snapshot`, bounds per-peer `response_history` keys, and recovers cleanly from wall-clock rollbacks.
- **Serving Sync Responses & Fail-Closed Archive Restore:** Diffs peer GCS filters against bounded per-type stores, marks outgoing packets `is_rsr = true` and `ttl = 0`, never serves expired packets or the requester's own, enforces **`8` responses per `30_000 ms`** per peer, and provides the 3-pass fail-closed `validate_restored_gossip_archive` validator (enforcing blocklists except self, Noise `0x21` authenticated signing-key supremacy over TOFU, dual-preimage Ed25519 verification, 6h broadcast freshness, 128 KiB payload cap, and sender dependency closure).
- **Inbound RSR Validation (`RequestSyncTracker`):** Accepts `is_rsr = true` packets only when allowlisted, non-directed, within skew bounds, and inside an active solicited window (unicast `30_000 ms` sliding / **`300_000 ms` hard lifetime**; broadcast `30_000 ms`), with clock-rollback resilience.

### 4. `MessageRouter`

Sans-I/O private-message outbox and multi-transport failover state machine (`crates/bitchat-protocol/src/router.rs`):

- **Transports & Content Limits:** Supports `BleMesh`, `WifiAware`, `Nostr`, `Courier`, and `BridgeCourier`. Mesh/Courier accept `<= 255` UTF-8 bytes; extended Nostr encoding (`> 255` B up to `16,000` B) is restricted to structured `[bitchat-media:v1:...]` and `[FAVORITED]:...` payloads (proven in Kani). `PrivateDeliveryAttemptTracker` ranks `WifiAware` alongside `BleMesh` and `BridgeCourier` alongside `Courier`, refuses `reached == 0` as `Delivered`, and prevents status downgrades after `Delivered` or `PartiallyDelivered`.
- **Receipt Routing (`select_receipt_transport`):** Prioritizes directly connected/secure transports over Nostr, live Nostr over stale disconnected BLE, and strictly obeys `nostr_allowed == false` (both proven in Kani).
- **Failover & Outbox Backoff:** Exponential mesh/Nostr/handshake backoff schedules (proven bounded in Kani), 4 s failover, max 3 courier deposits, clock-rollback resilience, and monotonic delivery states (`Sending → Carried → Sent → Delivered → Read` or `Failed`). A link that has just come up is tried at once; repeating an unchanged reachability snapshot, or a failover, retries a link only after its backoff. A receipt that arrives after the router gave up is still reported.
- **After a Nostr `OK`:** The message is never republished or given to a courier, but a live mesh link may still deliver it. Neither running out of attempts nor the TTL marks it failed.
- **Failed Handoffs (`on_transport_failed`):** Tries another live transport, then a courier. A failed courier or bridge deposit gives its slot back.
- **Late Receipts:** A read receipt after the delivery receipt, or a first receipt after a silent expiry, is still reported (last `1_024` messages).

### 5. Anti-Spam Engine (`SpamFilter`)

Multi-stage public chat spam & abuse filter (`crates/bitchat-protocol/src/spam.rs`):

- **Unicode Normalization (`icu_normalizer`, `icu_properties`):** NFKC decomposition, diacritic/combining-mark stripping, Cyrillic/Greek confusable folding, and invisible/zero-width character removal.
- **Repetition & Cross-Message Similarity:** Early-exit self-similarity (`self_similarity_reaches`, proven equivalent to full `self_similarity` in Kani), shifted text alignment (`align_texts` / `cross_similarity`), sorted trigram Jaccard overlap (`trigram_overlap`, proven symmetric and in $`[0, 1]`$ in Kani), Unicode-whitespace-aware link-count detection, and Sybil-hardened cross-user checks (only `SpamVerdict::Allowed` messages enter global `recent_texts`, and `repeats_other_senders` counts distinct senders).
- **Multi-Bucket Token Schedule (`TokenBucketSchedule`):** 3-tier rate limiter (burst, sustained, long-horizon) proven never to exceed capacity or mutate state on rejection in Kani, with clock-rollback recovery.

### 6. Link Auth, Rate Limiting, Peer-State `0x21` & Private Media Admission (`security.rs`)

- **`LinkAuthState`:** Tracks per-link Noise authentication ownership, reconnect revalidation reservations with cooldowns (`60 s`), and link rebind / redundant-retirement containment cooldowns.
- **`NoiseRateLimiter`:** Dual sliding-window rate limiter enforcing global and per-peer ceilings on both Noise handshakes (100 global / 10 per peer per 60 s) and encrypted messages (1,000 global / 100 per peer per 1 s).
- **Packet & Announcement Security Preflight:** Signature requirement checks, overflow-safe packet/announcement timestamp bounds (`PACKET_FUTURE_SKEW_MS = 10 min`, `LEAVE_CLOCK_SKEW_MS = 5 min`, proven in Kani), bridged local-Noise drop policy, and side-effect-free `preflight_announcement_identity` returning all acceptable `signing_preimages` (canonical + iOS 2.0/2.1 wire-padded compatibility preimage when distinct).
- **`PeerStateCoordinatorState`:** Generation-scoped state machine for Noise payload `0x21` authenticated peer-state exchange—validates peer-ID binding and non-zero 32-byte session tokens, tracks monotonic `generation_seq`, separates side-effect-free `preflight_receive` from post-persistence `commit_received`, enforces idempotence on equal replays, and rejects conflicting proofs within the same generation.
- **HSTS Private Media Policy & Transfer Framing:** `evaluate_private_media_send_policy` and `plan_private_media_transfer` guarantee fail-fast payload upper-bound rejection (`max_fragments * max_fragment_size`) and HSTS pin enforcement (a pinned peer can **never** downgrade to unencrypted `0x22`, even if `allow_legacy_fallback` is requested — both proven in Kani), alongside packet version (`1`/`2`), packet type (`0x11`/`0x22`), shared stable ID, and fragment-count limit checks.

### 7. Internet Bridge & Gateway (`bridge.rs`)

Sans-I/O coordination for relaying public mesh messages and Place Feed events between BLE islands and Nostr relays (modeled in `CarrierBridgeSafety.tla`):

- **`BridgeOutboundPolicy`:** Captures `(enabled, nearby_only)` at message creation and checks against live settings before publication—a message authored while disabled or `nearby_only` can **never** leak to relays, and disabling immediately blocks queued sends (proven in Kani).
- **Carrier Freshness & NIP-40 Expiry:** `is_carrier_event_fresh` and `is_gateway_event_fresh` enforce overflow-safe 15-minute symmetric windows (24-hour downlink for Place Feed) and strict NIP-40 expiration rejection (proven in Kani).
- **`CarrierRelayState`, `BridgeTimelineTracker` & `BridgeSessionState`:** Bounded dedup/loop sets (`BoundedIdSet`, `BoundedRateTracker`, `TokenBucketLimiter`), uplink/downlink queues, per-signer rate limits, radio-wins-over-bridge deduplication via verified `m`-tag hints, and two-phase verified-first `#r` rendezvous relay admission (`verify_rendezvous_event` / `admit_verified_rendezvous_event`) ensuring forged events never trigger identity derivation or poison dedup/rate state.

### 8. Groups & Crews Registry, Delivery & Crew Radar (`group_registry.rs`, `groups_delivery.rs`)

- **`GroupRegistry` (`group_registry.rs`):** Sans-I/O private-group store enforcing well-formedness (unique 64-hex fingerprints & unique 32-byte signing keys), founder pinning, admin normalization (founder always included), quotas (`64` total, `8` unsolicited, `2` unsolicited per creator), bounded departed-epoch LRU (`128`), sticky `Invite` pending key deliveries & short-peer-ID matching, anti-hijacking `record_verified_member_nostr_pubkey` + reverse lookup, epoch rotation (`rotate_key`), and cold-load snapshot merging (`export_snapshot` / `import_snapshot` / `restore_from_backup_snapshot`, upgrading already-live groups even at the 64-group cap).
- **`GroupInboxBuffer`:** Bounded waiting queues for messages awaiting invites or epoch keys (`32` msgs / `64 KiB` per msg / `4 MiB` total), exponential key-sync retry scheduling without phantom schedules or empty queues when payloads are rejected (proven bounded in Kani), state-acceptance draining, and textless check-in dedup.
- **`GroupOutboxQueue`:** Durable-friendly per-group (`100`) and global (`400` / `4 MiB`) outbox with per-recipient relay attempt tracking (`max 8`), 24 h pruning, mesh-sent flags, and one entry per message even when it is re-added or restored.
- **`GroupKeyDeliveryTracker`:** Strictly-newer key-sync answer gating (6 answers / 60 s per recipient), 10 s mesh reconnect replay cooldown, relay-generation-fenced in-flight & capped exponential retry attempt FSM (`15 s` → `300 s`, max 8 attempts, destination/version-change exhaustion reset, disconnect budget preservation), and bounded 256-entry remembered-removals LRU for throwaway-key removal notices.
- **`CrewRadarState`:** In-memory Crew Mode state reducer independently merging location pins (author TTL) and check-ins (`30 min` TTL) using out-of-order monotonic timestamps (`sent_at_ms >= existing`, proven in Kani), earliest-expiry scheduling (`next_expiry_ms`), recency-sorted snapshots, and live-location sharing windows (`1h`, `3h`, `8h`, `UntilStopped`).
- **Group Delivery Scheduler:** `group_is_valid_message_content` (non-blank, `<= 60,000` Unicode scalar values), `group_initial_delivery_status` (proven in Kani), and `GroupMeshResendTracker` (10 min window, 10 s per-message reconnect resend throttle).

### 9. IRC Slash Commands & Mention Autocomplete (`commands.rs`)

- **`parse_slash_command`:** Parses `/j`/`/join`, `/m`/`/msg` (preserving internal whitespace in the body), `/pay` (with trailing `public` confirmation), `/w`/`/who`, `/clear`, `/pass`, `/block`/`/ban`, `/unblock`, `/hug`, `/slap`, `/channels`, `/group`, and `Unknown`. Block, unblock, hug and slap take the rest of the line as the nickname, so names may contain spaces.
- **`command_suggestions`:** Context-aware, alias-matching, alphabetically sorted command catalog that adds `/pass` in named channels, hides `/pay` in public geohash channels, and hides `/group` in geohash/Nostr contexts (`is_geohash_command_context`).
- **Mention Autocomplete & Mid-String UTF-16 Composer Helpers:** `split_nickname_suffix`, `is_unannounced_nickname` (filters bare `anon` / `anon#xxxx` while keeping announced names like `anon1234`), `extract_mention_query`, `apply_mention_suggestion`, `filter_mention_candidates`, plus UTF-16 surrogate-pair-safe mid-string `mention_query_at_utf16` (proven bounded in Kani), `complete_mention_utf16`, `append_mention_utf16`, stable prefix-first `rank_mention_candidates`, and `composer_command_suggestions` with `is_listed` / trailing-space `is_chosen` semantics.

### 10. Geohash Location Privacy & `PrivacyMode` (`privacy.rs`)

Pure policy functions and stateful consent-epoch enforcement for geohash relay exposure and Stealth Mode ([`crates/bitchat-protocol/src/privacy.rs`](../crates/bitchat-protocol/src/privacy.rs)):

- **Geohash Channel Precision Ceilings:**
  - `PASSIVE_SAMPLING_MAX_PRECISION = 5` (`City`): Passive background relay sampling (`filter_passive_sampling_targets`) caps live location cells at `{Region (2), Province (4), City (5)}` so fine-grained cells (`Neighborhood (6)`, `Block (7)`, `Building (8)`) are never passively leaked to Nostr relays; explicit user-bookmarked channels remain eligible at any valid base32 precision (`1..=12`), and the currently active channel is excluded to avoid duplicate subscriptions.
  - `PRESENCE_ALLOWED_PRECISIONS = [2, 4, 5]`: `kind 20001` presence heartbeats (`filter_presence_targets`) are restricted to foreground-only emission at `{Region, Province, City}` with randomized loop intervals (`40–80 s`) and per-channel decorrelation delays (`2–5 s`), and `should_warn_share_precision` flags sharing any cell of precision `>= 6`.
  - **Opaque Subscription IDs:** `generate_opaque_subscription_id` produces non-identifying random hex IDs (`<prefix>-<16hex>`) instead of embedding geohash strings in NIP-01 `REQ`/`CLOSE` subscription identifiers.
- **`LiveLocationAccessPolicy` & Subscription Revocation:**
  - Monotonic consent-epoch state machine (`capture_token` / `accepts_token` / `set_enabled` / `invalidate`): disabling live location immediately increments the generation epoch so in-flight async callbacks carrying an earlier token fail closed—and re-enabling live location later **never** revives a previously revoked token (proven in Kani).
  - `plan_live_subscription_revocation` separates live-derived relay subscriptions from explicitly bookmarked ones when live location is revoked so only live-derived subscriptions are closed.
- **PRV-1 `PrivacyMode` Policy Matrix (`Everyday` vs. `Stealth`):**
  - `effective_privacy_policy(mode, prefs)` computes the authoritative 18-flag policy bundle (`EffectivePrivacyPolicy`): `Stealth` unconditionally forces Tor (`force_tor = true`), disables persisted private history, read receipts, kind-10050 DM relay publication, `NOSTR_ROUTE_EXCHANGE`, Internet Bridge, clearnet geocoding, Crew location sharing, Wi-Fi bulk/tri-band transfers, nearby notifications, live voice auto-play, and remote media auto-fetch, while hiding notification previews/app-switcher screenshots, disabling keyboard learning, and arming triple-tap panic wipe (`panic_wipe_next_mode` preserves `Stealth`).
  - `should_wipe_persisted_state_on_transition` requires wiping persisted conversation history on `Everyday -> Stealth` transitions (proven across all $`2^9`$ mode/preference combinations in Kani).
  - **Remote-Media Rendering & Auto-Fetch Policy:** `remote_media_allows_rendering` and `remote_media_allows_auto_fetch` enforce fail-closed Stealth blocking, reject public mesh/geohash rendering and generic `File` auto-fetch, restrict `GeohashDm` auto-fetch to own messages, and require self or trusted peer in `PrivateDm` / `PrivateGroup` (exhaustively proven in Kani).

### 11. 1-Hop Web-of-Trust Vouching & Unified `FeedAuthorTrust` (`vouch.rs`)

- **`VouchStore`:** Strictly 1-hop Web-of-Trust state machine—only directly verified fingerprints may give or receive vouch batches (vouched peers cannot vouch for third parties). Retains up to 8 newest live vouchers per vouchee (filtering revoked/expired entries before truncation), enforces 30-day expiry and 1-hour future skew, performs read-time revocation without cascade deletion (re-verifying a voucher restores their vouches), tracks direct Noise-authenticated signing keys separately from vouch-derived keys so revoked/expired vouchers cannot permanently poison `authenticated_signing_keys`, rejects conflicting keys, and enforces the race-tolerant `PeerCapabilities::VOUCH` gate + 24-hour per-peer outbound batch rate limit (up to 16 candidates sorted by `verified_at_ms` descending).
- **Unified `FeedAuthorTrust` & `TrustLevel`:** Total trust ordering `None < Favorite < Vouched { voucher_count } < Verified` (proven in Kani), supporting both strict physical Web-of-Trust (`is_physically_trusted`) and favorite-contact trust (`is_trusted`) alongside the 5-tier local `TrustLevel` ladder (`Unknown < Casual < Vouched < Trusted < Verified`).

### 12. Live Voice Reassembly (`live_voice.rs`)

- **`LiveVoiceReassembler`:** Sans-I/O inbound burst reassembler supporting `DirectMessage`, `PublicMesh`, and `Group` scopes with bounded concurrency (`8` active streams), bounded reorder buffer (`128` packets), exact integer flood-rate limiting (`6,000 B/s` + `2,000 ms` initial credit, `384 KiB` burst cap, proven in Kani), explicit `500 ms` gap-skip and `3,000 ms` idle deadlines, RFC 1982 modular `u16` sequence wrap-around, and finalized voice-note absorption before/during/after live streams (`burst_id_from_voice_filename` with strict UUID-prefixed `.m4a` validation).

### 13. Nicknames, Rich-Text/URL Tokenization & Interactions (`nicknames.rs`, `rich_text.rs`, `interactions.rs`)

- **Nicknames (`nicknames.rs`):** ICU GeneralCategory visibility cleaning (`clean_peer_nickname`), double-NFC case-folded canonicalization (`canonical_nickname`), impersonation-proof `#xxxx` disambiguation (`disambiguated_display_name`, `resolve_peer_id_for_nickname`, keeping standalone `#1234` non-empty and avoiding 4-hex nickname shadowing in `find_geohash_pubkey_for_block`), group member selector parsing (`resolve_member_selector` supporting both `@{nick}#{last8}` disambiguators and literal `#<hex>` nicknames), and grapheme-cluster-safe UTF-8/UTF-16 truncation.
- **Rich-Text & Safe URLs (`rich_text.rs`):** Linear-time zero-backtracking UTF-16 tokenizer (`tokenize_rich_text`, `extract_safe_urls`, `find_standalone_geohashes`) with enclosing-URL preservation for `/@handle` paths, Unicode word-boundary checks on geohashes, balanced trailing punctuation stripping, `url::Url` validation rejecting `javascript:`/`file:`/`data:` schemes, and `classify_channel_attention` (ignoring reaction controls, supporting NFD combining marks in mentions, and splitting only 4-hex suffixes in reply identities so names like `C#` match cleanly).
- **Reactions & Quoted Replies (`interactions.rs`):** Odd-count toggle `aggregate_reactions` (collapsing 1:1 DM peers across transports while isolating group members and blocking group nickname spoofing in `reactor_of`, preferring direct radio over bridged copies on tie, with consistent 8-char prefix matching), `is_reaction_removal`, `should_notify_reaction`, `latest_message_id_for_preview`, Cashu-redacting `reply_preview_for_message` (`"Cashu ecash"`), and NFC-normalized `find_quoted_message_id` with cross-locale English media fallback.

### 14. Bulletin Board (`board.rs`), Device Linking (`device_linking.rs`) & Disappearing History Policy (`history_policy.rs`)

- **Bulletin Board (`bitchat-wire/src/board.rs`, `bitchat-protocol/src/board.rs`):** Signed `MessageType::BoardPost (0x23)` TLV wire codec (`BoardPostPacket` and author-authenticated `BoardTombstonePacket`), zero-copy `board_wire_urgent_flag` for relay TTL urgency (`compute_relay_ttl_with_urgency` grants urgent notices `Announce` TTL headroom, proven in Kani), and Sans-I/O `BoardStore` enforcing ±1 h clock-skew bounds, 7-day max lifetime, per-author (`5`) and global (`200`) post caps, orphan-tombstone DoS caps (`5/author`, `100` global), unified mesh+Nostr notice merging with 15-minute heuristic bridge dedup, and a 4-second urgent-alert coalescer.
- **Multi-Device Linking (`device_linking.rs`):** Sans-I/O `DeviceLinkingState` tracking linked devices and enforcing that an explicit unlink of the last device blocks silent implicit re-linking until an explicit re-link or panic reset (proven in Kani).
- **Disappearing Messages & History Policy (`history_policy.rs`):** Monotonic disappearing-timer lattice (`Off < 7d < 24h < Ephemeral`, proven commutative/associative/idempotent in Kani), fail-closed `HistoryPolicyState::requires_memory_only_media` (stays RAM-only while durable timers are loading/unavailable or `Ephemeral`), thread-isolated geohash-DM tombstones, legacy `nostr_<pubkey16>` location-thread migration (including per-thread deletions and read-receipt maps), and on-disk/in-memory `HistorySnapshot` pruning & reconciliation (applying `live_timers` even when `disk` is `None` and returning `orphaned_remote_media` for both pruned and tombstoned messages).

### 15. Tri-Band Radio & LoRa Fabric (`triband.rs`, `lora.rs`)

- **Capabilities & Stealth Gate:** `effective_triband_capabilities` gates UWB, Wi-Fi bulk, and LoRa capability bits—and `PrivacyMode::Stealth` unconditionally returns `0` (proven in Kani).
- **UWB Proximity (`UwbProximitySession`):** TLV handshake (`UwbHandshakePayload`), replay-safe nonce retirement & non-regressing state transitions, 3-sample consecutive close-distance gate (`<= 0.5 m`), and 6-digit Short Authentication String (SAS) confirmation.
- **LoRa Fabric (`lora.rs`, `LoRaRelayEngine`):** CRC-16/CCITT-authenticated `LoRaChunkFrame` packetization & non-destructive reassembly (bounded 16-assembly timeout table), RFC 1055 KISS byte-stuffing (including command byte escaping and dangling-`FESC` rejection in `KissStreamDecoder`), Meshtastic `ToRadio`/`FromRadio` protobuf framing (rejecting field number `0` and 10th-byte varint overflow), allowlisted mesh packet admission with strict `TTL <= 3` clamping (proven in Kani), priority queueing (`Urgent > Normal > Low`), and rolling 60-second airtime budget enforcement per region preset (`LongFast`, `MediumFast`, `ShortFast`).

### 16. Cashu Pocket Wallet (`bitchat-wire/src/cashu.rs`, `bitchat-protocol/src/cashu_wallet.rs`)

- **Token & Keyset Wire Codecs:** Full Cashu V3 JSON (`cashuA`) and V4 CBOR (`cashuB`) token encoding/decoding with bounded CBOR container/depth/proof caps (`8192/12/2048`, `<= 256` proofs, `<= 2.1e15` sats), `canonical_mint_url`, and NUT-02 v1 (`"00"` + 14 hex) / v2 (`"01"` + 64 hex) keyset ID derivation & commitment verification.
- **Mint HTTP Codecs (NUT-02/03/07/09):** `cashu_validated_mint_base_url` (HTTPS + Tor-gated `.onion`, SSRF-blocked), `/v1/keysets` & `/v1/keys` parsers with commitment checks, `/v1/swap` encoder stripping `dleq`/`r` from inputs, fail-closed `/v1/checkstate` parser collapsing conflicting `SPENT`/`UNSPENT` entries for the same `Y` to `Pending` (proven in Kani), `/v1/restore` codec, and strict HTTP 400/422+detail definitive-rejection classification.
- **Wallet State Machine (`CashuWalletState`):** Exact descending greedy + bounded 2048 DP zero-fee offline coin selection, fee-aware minimal cover (`ceil(sum(ppk)/1000)`, proven overflow-free in Kani, resilient to net-non-positive high-fee proofs and case-insensitive keyset/canonical mint keys), trusted-mint allowlist, interrupted swap recovery exponential backoff (`60 s .. 86,400 s`), 250-transaction trimming protecting the newest 20 and all reclaimable `PendingRecipient` sends, Stealth metadata scrubber (preserving all ecash proofs), and emergency panic wipe.

### 17. Courier Store-and-Forward, One-Time Prekeys & BLE Transport Policies (`courier.rs`, `prekeys.rs`, `ble_policies.rs`, `peer_utilities.rs`)

- **Courier Store-and-Forward & Kind-1401 Bridge Drops (`courier.rs`):**
  - `CourierStore`: Bounded 40-envelope / 20-verified / 5-per-favorite / 2-per-verified quota store with 5-stage priority eviction, dedup without post-handover/post-spray replenishment (`!has_progressed()`), 2-phase direct/remote/bridge handovers, Binary Spray-and-Wait copy splitting (conservation proven in Kani), and deferred-load merging; paired with `select_eligible_couriers` and self-compacting `ExpiringIdSet`.
  - `BridgeCourierEngine`: Kind-1401 pending/active/held bridge drop queue (cap 20, 20 KiB payload limit), recipient-bound v2 dedup keys with legacy fallback, 60 s leading+trailing announce debounce, and deferred-commit inbound preflight (`preflight_inbound_drop_event` / `mark_drop_event_consumed`).
- **One-Time Prekey Lifecycle (`prekeys.rs`):**
  - `LocalPrekeyStore`: Zeroizing private keys, strictly monotonic `generated_at_ms`, 48 h idempotent consumed grace window, 30-day unconsumed retention, backward clock-skew (`> 5 min`) fail-closed expiration hardening (proven in Kani), `<= 3 -> 8` replenishment, reset floor clamp (`now + 299 s`), and validated JSON snapshot import/export.
  - `PrekeyBundleStore` & `PendingPrekeyBundleQueue`: 200-peer LRU remote bundle store with 7-day age limit, Noise `0x21` signing-key pin invalidation, unchanged `(id, pubkey)` consumption carryover, idempotent lowest-unused-ID assignment, deferred-load merging, and a 64-entry pre-auth pending queue.
- **BLE Transport-Layer Policy Engines (`ble_policies.rs`):**
  - `BleMeshPingTracker` (RTT probe matching + per-link inbound rate limits), `select_ble_fanout_targets`, `BleOutboundFragmentTransferScheduler` (dedup + concurrency/direct-link gating), `BleScheduledRelayStore` (`High > Normal > Low` priority queue, proven bounded in Kani), `BleDirectedRelaySpool`, `BleSourceRouteFailureCache`, `evaluate_ble_route_forwarding`, `BleNoiseSessionQueues`, `BlePrivateMediaReceiptStore` (accepted/tombstone/quarantine lifecycle), `BleConnectionScheduler`, and `select_redundant_links_to_retire`.
- **Cross-Platform Utilities (`commands.rs`, `rich_text.rs`, `interactions.rs`, `router.rs`, `vouch.rs`, `peer_utilities.rs`):**
  - Extended slash commands (`/ping`, `/trace`, `/help`, `/pay` Pocket Wallet vs. Cashu token modes), Bolt11 / LNURL / `lightning:` URI extraction & normalization (`extract_lightning_tokens`, `normalize_lightning_uri`), anti-spoof Unicode action emotes (`parse_action_emote`, `is_valid_action_name_token`, proven BiDi/control-free in Kani), `resolve_local_wot_trust`, `ExtendedDeliveryStatus` (`NotSentYet`, `PartiallyDelivered`) & `PrivateDeliveryAttemptTracker`, unified peer projection (`project_unified_peers`), silent cross-identity blocking & safe Nostr unblocking (`plan_silent_cross_identity_block`, `nostr_pubkeys_safe_to_unblock`), and `GeohashParticipantTracker` / `GeohashChatActivityTracker`.
