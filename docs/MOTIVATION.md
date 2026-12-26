# Motivation & Design Rationale

This document explains why `bitchat-core` was created, the architectural tradeoffs behind its design, and the concrete protocol divergences between `bitchat-ios` and `bitchat-android` that it reconciled.

## Contents

- [Why a Shared Protocol Core?](#why-a-shared-protocol-core)
- [Key Architectural Tradeoffs](#key-architectural-tradeoffs)
- [Reconciled iOS / Android Divergences](#reconciled-ios--android-divergences)
  - [Outer Wire Framing & Limits (`bitchat-wire`)](#outer-wire-framing--limits-bitchat-wire)
  - [Inner Codecs, Cryptography & Protocol State Machines](#inner-codecs-cryptography--protocol-state-machines)

---

## Why a Shared Protocol Core?

BitChat began as two independent native codebases—`bitchat-ios` (Swift) and `bitchat-android` (Kotlin/Java)—implementing the same mesh wire format, Noise sessions, Nostr envelopes, and routing rules in parallel.

As the protocol evolved (v2 framing, explicit source routing, gossip sync / RSR, NIP-17/NIP-44 v2, Noise peer-ID binding, and private file transfers), maintaining two separate implementations introduced recurring failure modes:

- **Silent wire drift:** Small discrepancies in flags, padding buckets, DEFLATE limits, or TLV widths caused packets to fail signature verification or drop silently between iOS and Android peers.
- **Duplicated cryptographic risk:** Security fixes—such as RFC 6479 replay-window edge cases, overflow-safe QR timestamp checks, or pre-exposure peer-ID binding—had to be designed, audited, and tested twice across different crypto libraries (e.g., CryptoKit/Swift vs. Southern Storm Java/BouncyCastle).
- **Incomplete parity testing:** Protocol state machines tightly coupled to BLE callbacks, system clocks, and UI threading were difficult to verify exhaustively or test identically on both platforms.

`bitchat-core` solves this by moving the wire codecs, cryptographic primitives, Nostr envelopes, and protocol state machines into a single pure-Rust library shared by both mobile apps.

---

## Key Architectural Tradeoffs

| Decision | Choice | Rationale |
|---|---|---|
| **Implementation language** | Pure Rust (`crates/bitchat-*`) | Memory safety, zero-cost abstractions, deterministic cross-compilation to Apple and Android targets, mature pure-Rust crypto crates, and direct access to Kani CBMC model checking. |
| **I/O boundary** | Strictly **Sans-I/O** with explicit clocks (`now_ms`) | BLE GATT, Wi-Fi Aware, Nostr WebSockets, Tor (Arti), Keychain/Keystore, and lifecycle scheduling remain native to iOS and Android. Eliminating async runtimes (`tokio`, etc.) keeps the binary compact (`< 5 MiB` host release `cdylib`; `< 10 MiB` per-ABI Android JNI `.so`), avoids thread/battery overhead, fits inside iOS Notification Service Extensions (24 MiB RAM limit), and makes every state machine 100% deterministic. |
| **FFI & distribution** | **UniFFI 0.33** + reproducible vendored native artifacts | Generates idiomatic Swift 6 (`-strict-concurrency=complete`) and Kotlin/JNA wrappers while allowing mobile contributors to build and test `bitchat-ios` and `bitchat-android` without installing a Rust toolchain. Deterministic builds with `PROVENANCE.json` and `SHA256SUMS` preserve supply-chain auditability. |
| **Pure-Rust crypto** | Ban `secp256k1-sys` and `openssl-sys` | Eliminates C symbol collisions with iOS native packages (such as `BitSecp256k1`) and removes fragile C cross-compilation dependencies. |
| **Thin native façades** | Delegate from existing iOS/Android classes | Allows incremental adoption in both apps while preserving existing platform contracts, storage schemas, and UI layers. |

---

## Reconciled iOS / Android Divergences

Auditing the independent `bitchat-ios` (`BitFoundation`) and `bitchat-android` implementations uncovered concrete protocol and cryptographic divergences that `bitchat-core` consolidated into one canonical implementation.

### Outer Wire Framing & Limits (`bitchat-wire`)

| Area | Prior `bitchat-ios` | Prior `bitchat-android` | `bitchat-core` Canonical Resolution |
|---|---|---|---|
| **MessageType registry** | 17 types (`0x01`–`0x2C`) | 9 enum cases + 7 raw bytes (missing `0x2C`) | Single 17-type `MessageType` registry; outer packet preserves raw `u8` for forward compatibility |
| **`isRSR` flag (`0x10`)** | Preserved on decode/relay; cleared in signing preimage | Ignored (silently dropped on relay) | Preserved on `BitchatPacket.is_rsr`, cleared in signing preimage |
| **Wire padding blocks** | 256-byte stride `[256..2048]` (`dataSize <= blockSize`) | Legacy `[256, 512, 1024, 2048]` (`dataSize + 16 <= blockSize`) | Canonical 256-byte stride on encode (compatible with PKCS#7 `unpad`) |
| **Signing preimages** | Legacy `signingBlockSize` + dual verification for iOS 2.0/2.1 wire-padded signatures | Single legacy preimage | Exposes both `encode_packet_for_signing()` and `signing_preimages_for_verification()` |
| **Trailing bytes on decode** | Strict `offset == validCount` before unpad retry | Only checked `raw.size >= expectedSize` | Strict `offset == valid_len` before unpad retry |
| **Media cap & deflate ratio** | `MAX_FRAMED_FILE_BYTES` (~1.18 MiB) + `32×` media deflate ratio | `10_485_760` B (10 MiB) + `32×` media deflate ratio | Canonical strict `DecodeLimits::canonical()` default + explicit `DecodeLimits::android_compat()` profile |
| **DEFLATE decode** | Raw DEFLATE (RFC 1951) | Raw DEFLATE + RFC 1950 zlib fallback + strict EOF | Raw DEFLATE encode; strict exact-size/EOF/no-trailing-bytes decode with RFC 1950 fallback |
| **`shouldCompress` heuristic** | 256 B entropy probe (`100..512`), full `< 231` scan (`>= 512`) | Full `< 0.9 * min(len, 256)` scan | Canonical iOS heuristic; `WirePayloadEncoding` preserves originator bytes verbatim on relay |

### Inner Codecs, Cryptography & Protocol State Machines

| Crate | Key Reconciled Behavior |
|---|---|
| **`bitchat-wire`** | Canonical minimal little-endian `PeerCapabilities`; `unknown_tlvs` preserved for forward compatibility; automatic prerelease `0x09` → canonical `0x20` private-file upgrade; UTF-8 byte-length framing; bounded explicit-clock fragment reassembly. |
| **`bitchat-nostr`** | Unified NIP-44 v2 + legacy `v2:` decryption with anti-downgrade & anti-forgery checks; outbound gift-wrap backdating of up to 48 h (NIP-59), matching iOS; fresh unlinkable random 8-byte sender IDs for recipient-less geohash DMs/acks. |
| **`bitchat-crypto`** | Replaced Android's Southern Storm Java Noise stack with pure-Rust Noise Rev 34; unified 4-byte BE extracted transport nonce & 1024-packet RFC 6479 replay ring; strict `expected_remote_peer_id` verification before transport exposure; overflow-safe `i128` QR timestamp freshness; `.privateFile` size extension. |
| **`bitchat-protocol`** | Unified 6-gate `SOURCE_ROUTING.md` §8 origination policy; strict two-way confirmed neighbor edges; `WirePayloadEncoding` byte preservation on relay; strict RSR type allowlist & sliding/hard lifetimes; monotonic `MessageRouter` outbox states. |
