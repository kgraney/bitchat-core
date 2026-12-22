# Wire Format & Protocol State Machines

This document specifies the binary wire format in [`crates/bitchat-wire`](../crates/bitchat-wire) and the Sans-I/O mesh protocol state machines in [`crates/bitchat-protocol`](../crates/bitchat-protocol).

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

Before allocating payload or decompression buffers, `DecodeLimits` enforces per-type maximum payload lengths, frame lengths, and DEFLATE expansion ratios ($\text{original\_size} / \text{compressed\_size} \le R_{\max}$):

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
- **`DecodeLimits::android_compat()`:** Relaxed compatibility profile (`10_485_760` B / `1032×`) for callers requiring the extended 10 MiB media payload ceiling.
- **Strict Trailing-Byte Check:** `decode` verifies `offset == valid_len` before attempting PKCS#7 unpadding retry, preventing trailing garbage from masking truncated or corrupted frames.

### Padding, Compression & Sync Packet IDs

- **Wire Padding (`optimal_block_size`):** Frames of `1..=2048` bytes are PKCS#7-padded up to a 256-byte bucket stride (`256, 512, 768, 1024, 1280, 1536, 1792, 2048`) to reduce packet-size fingerprinting; frames `> 2048` bytes are left unpadded.
- **Compression (`compression.rs`):** Encodes with raw DEFLATE (RFC 1951). Decodes raw DEFLATE with exact declared `original_size` and strict EOF/no-trailing-bytes enforcement, with automatic fallback to RFC 1950 zlib streams for older peers.
- **Signing Preimages:**
  - `encode_packet_for_signing()` clears `ttl = 0`, strips `signature`, clears `IS_RSR (0x10)`, and pads using the legacy signing block sizes (`[256, 512, 1024, 2048]`) so Ed25519 signatures remain valid across hops and sync replay.
  - `signing_preimages_for_verification()` returns both the canonical signing-padded preimage and (when distinct) the 256-byte wire-padded preimage for backward-compatible signature verification.
- **Deterministic 16-Byte Sync Packet ID (`compute_packet_id`):**

  $$
  \text{packet\_id} = \text{SHA-256}\!\left(\text{packet\_type} \parallel \text{sender\_id} \parallel \text{BE}_{64}(\text{timestamp}) \parallel \text{payload}\right)[0..16]
  $$

  Because mutable routing fields (`ttl`, `route`, `is_rsr`) are excluded, every relay and gossip peer computes the exact same 16-byte ID for a packet.

---

## Part 2: Inner Codecs, Fragmentation & GCS Sync (`bitchat-wire`)

### Peer Identity & Capabilities

- **Full Fingerprint:** `SHA-256(x25519_static_public_key)` (32 bytes / 64 lowercase hex characters).
- **Short Routing Peer ID:** First 8 bytes of the fingerprint (16 lowercase hex characters).
- **`PeerCapabilities(u64)`:** Minimal little-endian byte encoding (no trailing `0x00` bytes). `decode_canonical` rejects any encoding with trailing zero bytes (proven as an exact bijection over all $2^{64}$ values in Kani).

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

1. Hash each 16-byte sync packet ID to a 63-bit non-negative integer, derive the Golomb-Rice parameter $P$ from the target false-positive rate $\text{FPR}$, and map into $[1, M)$ (remapping $0 \mapsto 1$ so every delta is $\ge 1$):

   $$
   h(\text{id}) = \text{BE}_{64}\!\left(\text{SHA-256}(\text{id})[0..8]\right) \mathbin{\&} \left(2^{63} - 1\right)
   $$

   $$
   P = \text{clamp}\!\left(\left\lceil \log_2(1 / \text{FPR}) \right\rceil,\; 1,\; 32\right),
   \qquad
   M = \min\!\left(N \cdot 2^P,\; 2^{32} - 1\right)
   $$

   $$
   \text{bucket}(h, M) =
   \begin{cases}
   1 & \text{if } h \bmod M = 0, \\
   h \bmod M & \text{otherwise}
   \end{cases}
   \;\in [1, M)
   $$

2. Sort buckets and Golomb-Rice encode deltas using parameter $P$; trim from the tail if needed to fit the BLE byte budget (`estimate_max_elements`).
3. **`RequestSyncPacket`** bundles `SyncTypeFlags`, optional `since_timestamp` cursor, GCS parameters $(P, M, \text{data})$, and optional `fragment_id_filter` for targeted missing-fragment recovery.

---

## Part 3: Protocol State Machines (`bitchat-protocol`)

Every engine in `bitchat-protocol` is purely synchronous and takes an explicit `now_ms: u64` clock.

### 1. `MeshTopologyGraph` & v2 Source Routing

Builds the local topology view from verified `AnnouncementPacket`s and v2 traffic (`crates/bitchat-protocol/src/graph.rs`):

- **Strict Two-Way Confirmed Edges:** An undirected edge is confirmed **iff** both endpoints mutually announce each other and neither claim has expired (`DEFAULT_TOPOLOGY_ENTRY_TTL_MS = 60_000 ms`):

  $$
  \{A, B\} \in E_{\text{confirmed}} \iff (A \ne B) \;\land\; (B \in \text{claims}[A]) \;\land\; (A \in \text{claims}[B])
  $$

  Self-loops are stripped, per-peer neighbors are capped at `MAX_NEIGHBORS_PER_PEER = 10`, and older/equal `packet_timestamp_ms` updates cannot overwrite newer claims.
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
- **Adaptive Flood Throttling (`adaptive_relay_probability`):** Evaluated deterministically against caller-supplied $u \in [0, 1)$ (forwarding iff $u < p(\text{ttl}', n)$):

  $$
  p(\text{ttl}', n) =
  \begin{cases}
  1.00 & \text{if } \text{ttl}' \ge 4 \;\lor\; n \le 10, \\
  0.85 & \text{if } 10 < n \le 30, \\
  0.70 & \text{if } 30 < n \le 50, \\
  0.55 & \text{if } 50 < n \le 100, \\
  0.40 & \text{if } n > 100
  \end{cases}
  $$

- **Timestamp Skew Helper:** Exposes `is_timestamp_within_standard_skew`, enforcing $\lvert t_{\text{pkt}} - t_{\text{now}} \rvert \le 120\,000\text{ ms}$ ($\pm 2\text{ min}$, proven overflow-free in Kani).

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
