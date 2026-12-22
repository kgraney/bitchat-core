# Wire Format & Protocol State Machines

This document specifies the binary wire format in [`crates/bitchat-wire`](../crates/bitchat-wire) (Slices 1–2) and the Sans-I/O mesh protocol state machines in [`crates/bitchat-protocol`](../crates/bitchat-protocol) (Slice 5).

## Contents

- [Part 1: Outer Binary Framing (`bitchat-wire`)](#part-1-outer-binary-framing-bitchat-wire)
  - [Frame Layout (v1 & v2)](#frame-layout-v1--v2)
  - [Relay Byte Preservation (`WirePayloadEncoding`)](#relay-byte-preservation-wirepayloadencoding)
  - [Message Types & Admission Limits](#message-types--admission-limits)
  - [Padding, Compression & Sync Packet IDs](#padding-compression--sync-packet-ids)
- [Part 2: Inner Codecs, Fragmentation & GCS Sync (`bitchat-wire`)](#part-2-inner-codecs-fragmentation--gcs-sync-bitchat-wire)
  - [Peer Identity & Capabilities](#peer-identity--capabilities)
  - [Inner TLV Payloads](#inner-tlv-payloads)
  - [Fragmentation & `FragmentReassembler`](#fragmentation--fragmentreassembler)
  - [Golomb-Coded Sets (`GcsFilter`) & `RequestSyncPacket`](#golomb-coded-sets-gcsfilter--requestsyncpacket)
- [Part 3: Protocol State Machines (`bitchat-protocol`)](#part-3-protocol-state-machines-bitchat-protocol)
  - [1. `MeshTopologyGraph` & v2 Source Routing](#1-meshtopologygraph--v2-source-routing)
  - [2. `RelayEngine` & `PacketDeduplicator`](#2-relayengine--packetdeduplicator)
  - [3. `GossipSyncEngine` & `RequestSyncTracker`](#3-gossipsyncengine--requestsynctracker)
  - [4. `MessageRouter`](#4-messagerouter)

---

## Part 1: Outer Binary Framing (`bitchat-wire`)

### Frame Layout (v1 & v2)

All mesh packets share one outer binary framing format (`BinaryProtocol`) supporting version `1` (legacy 2-byte payload length, no source route) and version `2` (4-byte payload length, optional explicit source route):

```text
Offset (bytes)   Size            Field
──────────────────────────────────────────────────────────────────────────
0                1 B             version       (1 or 2)
1                1 B             packet_type   (canonical u8 registry)
2                1 B             ttl           (remaining hops; 0 = local)
3..10            8 B             timestamp     (Unix ms, big-endian u64)
11               1 B             flags         (FLAGS_OFFSET = 11)
12..13 (v1)      2 B (v1)        payload_len   (big-endian u16 / u32)
12..15 (v2)      4 B (v2)
──────────────────────────────────────────────────────────────────────────
14 (v1)/16 (v2)  8 B             sender_id     (short routing ID)
optional         8 B             recipient_id  (if HAS_RECIPIENT)
optional         1 + 8*N B       route         (v2 ONLY, if HAS_ROUTE)
variable         payload_len B   [original_size (2B/4B BE if IS_COMPRESSED)]
                                 payload bytes (raw or raw-DEFLATE)
optional         64 B            signature     (if HAS_SIGNATURE, Ed25519)
optional         0..255 B        PKCS#7 padding (to 256 B wire stride)
```

| Field | Size | Details |
|---|---|---|
| `version` | 1 B | `1` (`V1_HEADER_SIZE = 14`) or `2` (`V2_HEADER_SIZE = 16`). Any other version fails with `WireError::InvalidVersion`. |
| `packet_type` | 1 B | Canonical `MessageType` (`0x01`–`0x2C`), stored as raw `u8` so unknown future types can still be decoded and bounded. |
| `ttl` | 1 B | Remaining hop budget; decremented by 1 at each relay (`0` = link-local / do not relay). |
| `timestamp` | 8 B | Big-endian Unix timestamp in milliseconds. |
| `flags` | 1 B | Bitmask at `FLAGS_OFFSET = 11`: `HAS_RECIPIENT (0x01)`, `HAS_SIGNATURE (0x02)`, `IS_COMPRESSED (0x04)`, `HAS_ROUTE (0x08)`, `IS_RSR (0x10)`. |
| `payload_len` | 2 B / 4 B | Big-endian byte length of the wire payload section (including the `original_size` prefix when `IS_COMPRESSED` is set). |
| `sender_id` | 8 B | Originator's short routing ID (first 8 bytes of `SHA-256(x25519_static_pub)`). |
| `recipient_id` | 0 or 8 B | Present iff `HAS_RECIPIENT`. All-`0xFF` (`BROADCAST_RECIPIENT_ID`) denotes broadcast. |
| `route` | 0 or `1 + 8*N` B | **v2 only.** Per `SOURCE_ROUTING.md` §1, `HAS_ROUTE` is strictly ignored on v1 frames (proven in Kani). |
| `payload` | variable | Raw bytes, or `[original_size (2 B v1 / 4 B v2 BE) || raw_deflate_bytes]`. |
| `signature` | 0 or 64 B | Present iff `HAS_SIGNATURE`. Ed25519 signature over the canonical signing preimage. |

### Relay Byte Preservation (`WirePayloadEncoding`)

Relays must forward packets with decremented `ttl` without altering the originator's compressed bytes—otherwise Ed25519 verification would fail at downstream hops. When `bitchat-wire::decode` parses a frame, it attaches `BitchatPacket.wire_payload`:

```text
WirePayloadEncoding::Compressed(Vec<u8>)  // exact compressed wire bytes from originator
WirePayloadEncoding::Uncompressed         // originator sent raw uncompressed bytes
```

On re-encode, `encode()` reuses `wire_payload` verbatim instead of re-running compression heuristics.

### Message Types & Admission Limits

Before allocating payload or decompression buffers, `DecodeLimits` enforces per-type maximum payload lengths, frame lengths, and DEFLATE expansion ratios (`original_size / compressed_size`):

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
- **`DecodeLimits::android_compat()`:** Transitional profile (`10_485_760` B / `1032×`) retained for legacy Android contract tests.
- **Strict Trailing-Byte Check:** `decode` verifies `offset == valid_len` before attempting PKCS#7 unpadding retry, preventing trailing garbage from masking truncated or corrupted frames.

### Padding, Compression & Sync Packet IDs

- **Wire Padding (`optimal_block_size`):** Frames of `1..=2048` bytes are PKCS#7-padded up to a 256-byte bucket stride (`256, 512, 768, 1024, 1280, 1536, 1792, 2048`) to reduce packet-size fingerprinting; frames `> 2048` bytes are left unpadded.
- **Compression (`compression.rs`):** Encodes with raw DEFLATE (RFC 1951). Decodes raw DEFLATE with exact declared `original_size` and strict EOF/no-trailing-bytes enforcement, with automatic fallback to RFC 1950 zlib streams for older peers.
- **Signing Preimages:**
  - `encode_packet_for_signing()` clears `ttl = 0`, strips `signature`, clears `IS_RSR (0x10)`, and pads using the legacy signing block sizes (`[256, 512, 1024, 2048]`) so Ed25519 signatures remain valid across hops and sync replay.
  - `signing_preimages_for_verification()` returns both the canonical signing preimage and (when distinct) the iOS 2.0/2.1 wire-padded preimage so peers verify historical signatures cleanly.
- **Deterministic 16-Byte Sync Packet ID (`compute_packet_id`):**
  ```text
  packet_id = SHA-256(packet_type || sender_id || timestamp_be || payload)[0..16]
  ```
  Because mutable routing fields (`ttl`, `route`, `is_rsr`) are excluded, every relay and gossip peer computes the exact same 16-byte ID for a packet.

---

## Part 2: Inner Codecs, Fragmentation & GCS Sync (`bitchat-wire`)

### Peer Identity & Capabilities

- **Full Fingerprint:** `SHA-256(x25519_static_public_key)` (32 bytes / 64 lowercase hex characters).
- **Short Routing Peer ID:** First 8 bytes of the fingerprint (16 lowercase hex characters).
- **`PeerCapabilities(u64)`:** Minimal little-endian byte encoding (no trailing `0x00` bytes). `decode_canonical` rejects any encoding with trailing zero bytes (proven as an exact bijection over all `2^64` values in Kani).

### Inner TLV Payloads

- **`AnnouncementPacket`:** TLV-encoded nickname, 32-byte Noise X25519 static public key, 32-byte Ed25519 signing public key, direct neighbor list (chunks of 8-byte peer IDs), optional `PeerCapabilities` TLV, and `unknown_tlvs` preserving unrecognized TLVs verbatim for forward compatibility.
- **`AuthenticatedPeerStatePacket`:** Authenticated inner payload carried inside Noise sessions (`NoisePayloadType::AuthenticatedPeerState = 0x21`) to exchange verified identity/capability state.
- **`NoisePayload` (`[type_byte][body...]`):** Carries 15 typed inner payloads inside `MessageType::NoiseEncrypted`:
  - `PrivateMessage (0x01)`, `ReadReceipt (0x02)`, `Delivered (0x03)`, `GroupInvite (0x06)`, `GroupKeyUpdate (0x07)`, `VoiceFrame (0x08)`, `VerifyChallenge (0x10)`, `VerifyResponse (0x11)`, `Vouch (0x12)`, `PrivateFile (0x20)`, `AuthenticatedPeerState (0x21)`, `NostrRouteExchange (0x22)`, `UwbHandshake (0x23)`, `WifiBulkOffer (0x24)`, `WifiBulkAccept (0x25)`.
  - Automatically upgrades the prerelease private-file alias `0x09` to canonical `0x20` on decode.
- **`PrivateMessagePacket`:** Inner TLV body of `NoisePayloadType::PrivateMessage (0x01)`:
  - Tag `0x00`: `message_id` (1-byte length, `<= 255` UTF-8 bytes)
  - Tag `0x01`: `content` (1-byte length, `<= 255` UTF-8 bytes — default for BLE/mesh)
  - Tag `0x02`: `extended_content` (2-byte BE length, `<= 16,000` UTF-8 bytes — opt-in via `allow_extended_content` for Nostr)
- **`ChatMessagePayload`:** Binary public/channel chat payload with flags, millisecond timestamp, UTF-8 byte-length prefixes, and encrypted-content substitution support.
- **`FilePacket`:** Mixed-width v2 TLV file metadata (`fileName`, `fileSize`, `mimeType`, `content`) with backward-compatible decoding for legacy 8-byte `fileSize` and 2-byte `content` headers, bounded by `file_transfer_limits::MAX_PAYLOAD_BYTES` (1 MiB; voice notes and compressed images capped at 512 KiB).

### Fragmentation & `FragmentReassembler`

- **`FragmentPayload`:** 13-byte fixed header (`fragment_id[8] || index: u16 BE || total: u16 BE || original_type: u8`) followed by chunk bytes, enforcing `total > 0 && index < total` (proven in Kani).
- **`split_frame_into_fragments`:** Splits an oversized encoded outer frame into MTU-sized fragment payloads.
- **`FragmentReassembler`:** Stateful Sans-I/O reassembler enforcing:
  - Bounded concurrent reassembly streams (`max_streams`),
  - Per-type maximum reassembled frame size (`DecodeLimits`), and
  - Explicit-clock TTL expiry (`stream_ttl_ms`).
  - Handles out-of-order and duplicate chunks idempotently; returns `ReassemblyStatus::Complete(frame_bytes)` once all `total` chunks arrive.

### Golomb-Coded Sets (`GcsFilter`) & `RequestSyncPacket`

Bandwidth-efficient set reconciliation for mesh gossip:
1. Hash each 16-byte sync packet ID to a 63-bit non-negative integer (`hash64(id) = SHA-256(id)[0..8] BE & 0x7fff_ffff_ffff_ffff`).
2. Map into `[1, M)` (remapping `0 -> 1` so every delta is `>= 1`), where `M = N * 2^P` and `P <= GCS_MAX_P (32)`.
3. Sort buckets and Golomb-Rice encode deltas; trim from the tail if needed to fit the BLE byte budget (`estimate_max_elements`).
4. **`RequestSyncPacket`** bundles `SyncTypeFlags`, optional `since_timestamp` cursor, GCS parameters `(p, m, data)`, and optional `fragment_id_filter` for targeted missing-fragment recovery.

---

## Part 3: Protocol State Machines (`bitchat-protocol`)

Every engine in `bitchat-protocol` is purely synchronous and takes an explicit `now_ms: u64` clock.

### 1. `MeshTopologyGraph` & v2 Source Routing

Builds the local topology view from verified `AnnouncementPacket`s and v2 traffic (`crates/bitchat-protocol/src/graph.rs`):

- **Strict Two-Way Confirmed Edges:** An edge `{A, B}` is confirmed **iff** `A` announced `B` **and** `B` announced `A`, and neither claim has expired (`DEFAULT_TOPOLOGY_ENTRY_TTL_MS = 60_000 ms`). Self-loops are stripped, per-peer neighbors are capped at `MAX_NEIGHBORS_PER_PEER = 10`, and older/equal `packet_timestamp_ms` updates cannot overwrite newer claims.
- **Deterministic BFS (`find_source_route`):** Computes the shortest intermediate-hop path (excluding `from` and `to`) over sorted confirmed adjacency lists, requiring every intermediate hop and the destination to be v2-capable, up to `DEFAULT_MAX_INTERMEDIATE_HOPS = 4`.
- **All 6 Origination Policy Gates (`plan_source_route_for_packet`, `SOURCE_ROUTING.md` §8):**
  1. **Authored locally:** `packet.sender_id == local_peer_id`.
  2. **Directed unicast:** `recipient_id` is present and is neither broadcast (`0xFF..FF`) nor `local_peer_id`.
  3. **TTL headroom:** `packet.ttl > 1` (link-local TTL 0/1 packets are never source-routed).
  4. **Not directly connected:** `recipient` is not in `directly_connected_peers` (and has no direct confirmed edge).
  5. **Confirmed v2 path:** A complete confirmed path exists where all intermediate hops and `recipient` are v2-capable (`<= 4` intermediate hops).
  6. **No active cooldown:** `(local_peer_id, recipient)` has not failed within `DEFAULT_ROUTE_FAILURE_COOLDOWN_MS = 30_000 ms`.

### 2. `RelayEngine` & `PacketDeduplicator`

Evaluates each inbound packet and returns a `RelayDecision` (`crates/bitchat-protocol/src/relay.rs`):
- `RelayDecision::Drop(DropReason)` — `AddressedToSelf`, `OwnPacket`, `TtlExpired`, `LinkLocalType`, `UnknownType`, `DuplicatePacket`, `RouteLoopDetected`, `RelayDisabled`, or `ProbabilisticThrottle`.
- `RelayDecision::ForwardUnicast { next_hop, packet, fallback_flood }` — v2 source-routed unicast hop.
- `RelayDecision::Flood { packet }` — broadcast flood to connected neighbors.

Key rules:
- **Deduplication (`PacketDeduplicator`):** Bounded cache (`DEFAULT_DEDUP_CAPACITY = 2_048`, `DEFAULT_DEDUP_TTL_MS = 300_000 ms`) keyed by 16-byte `compute_packet_id`.
- **Link-Local Filtering:** Never relays `RequestSync`, `AnnounceV2`, unknown packet types, `ttl == 0`, own echoes, or packets addressed directly to `local_peer_id`.
- **VoiceFrame TTL Cap:** When `network_size > 6`, caps decremented `VoiceFrame` TTL to `min(next_ttl, 5)`.
- **v2 Source-Route Unicast & Loop Rejection:** Rejects any route containing duplicate hops (`DropReason::RouteLoopDetected`), decrements `ttl` while preserving `WirePayloadEncoding`, and forwards to `route[idx + 1]` (or `recipient_id` at the final intermediate hop).
- **Adaptive Flood Throttling (`adaptive_relay_probability`):** Deterministic against caller-supplied `random_unit ∈ [0.0, 1.0)`:
  - `1.00` when `decremented_ttl >= 4` or `network_size <= 10`
  - `0.85` (`<= 30`), `0.70` (`<= 50`), `0.55` (`<= 100`), `0.40` (`> 100`)
- **Timestamp Skew Helper:** Exposes `is_timestamp_within_standard_skew(packet_ts, now_ms)` enforcing `±120_000 ms` (`±2 min`, proven overflow-free in Kani).

### 3. `GossipSyncEngine` & `RequestSyncTracker`

Implements GCS-based mesh reconciliation with strict anti-amplification and anti-injection controls (`crates/bitchat-protocol/src/sync_engine.rs`, `REQUEST_SYNC_MANAGER.md`):

- **Strict Sync Allowlist:** Only `{Announce (0x01), Message (0x02), FileTransfer (0x22), BoardPost (0x23), PrekeyBundle (0x24), GroupMessage (0x25)}` are gossip-syncable (exhaustively proven over all 256 byte values in Kani). `Leave`, `NoiseHandshake`, `NoiseEncrypted`, `Fragment`, `RequestSync`, `VoiceFrame`, and `AnnounceV2` are **never** gossip-synced.
- **Serving Sync Responses:** Diffs the peer's GCS filter (plus optional `since_timestamp` and `fragment_id_filter`) against cached packets, marks outgoing packets `is_rsr = true` and `ttl = 0`, and enforces a rolling per-peer rate limit of **`8` responses per `30_000 ms`** (`SYNC_RESPONSE_MAX_PER_WINDOW` / `SYNC_RESPONSE_RATE_WINDOW_MS`).
- **Inbound RSR Validation (`RequestSyncTracker`):** Accepts an `is_rsr = true` packet **only if** its type is allowlisted, it is non-directed, its timestamp is not future-dated beyond the skew bound, and it falls inside an active solicited sync window:
  - **Unicast window:** `30_000 ms` sliding activity timeout (`RSR_ACTIVITY_WINDOW_MS`), strictly bounded by a **`300_000 ms` hard lifetime** (`RSR_MAX_RESPONSE_LIFETIME_MS`) that activity can never extend past.
  - **Broadcast discovery window:** fixed `30_000 ms` (`RSR_BROADCAST_WINDOW_MS`).

### 4. `MessageRouter`

Sans-I/O private-message outbox and multi-transport failover state machine (`crates/bitchat-protocol/src/router.rs`):

- **Declarative Commands (`RouterCommand`):** Returns `SendViaTransport`, `DepositToCourier { via_bridge }`, `UpdateStatus`, and `DropMessage` for the native shell to execute.
- **Transports & Content Limits:** Supports `BleMesh`, `WifiAware`, `Nostr`, `Courier`, and `BridgeCourier`. Mesh/Courier transports accept `<= 255` UTF-8 bytes; `Nostr` accepts up to `16,000` UTF-8 bytes (`transport_can_carry_content`).
- **Receipt Routing (`select_receipt_transport`):** Prefers `reachable && secure` → `connected` → `reachable && prompt`, and strictly obeys `nostr_allowed == false` (proven in Kani).
- **Failover & Deduplicated Courier Fallback:**
  - Live transport failover every `DEFAULT_FAILOVER_DELAY_MS = 4_000 ms` up to `DEFAULT_MAX_SEND_ATTEMPTS = 8`.
  - Once a Nostr relay confirms `OK`, failover cancels and **never** deposits to a courier.
  - Non-bridge courier deposits are capped at `DEFAULT_MAX_COURIERS_PER_MESSAGE = 3`.
- **Monotonic Lifecycle & Expiry:** `Sending → Carried → Sent → Delivered → Read` (or `Failed`). Delivery/read receipts retire the outbox entry and state never regresses; unacknowledged messages expire after `DEFAULT_MESSAGE_TTL_MS = 24 hours`.
