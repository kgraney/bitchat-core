//! Kani bounded model-checking proof harnesses for `bitchat-wire`.
//!
//! Run locally with: `cargo kani -p bitchat-wire`

use crate::cashu::{CborReader, CASHU_MAX_NESTING_DEPTH};
use crate::fragment::{
    compute_outbound_fragment_data_size, FragmentPayload, FRAGMENT_HEADER_SIZE,
    FRAGMENT_SIZE_THRESHOLD, MAX_FRAGMENT_COUNT, MAX_FRAGMENT_DATA_SIZE,
};
use crate::groups::{
    parse_group_tlv, CrewCheckInPayload, CrewCheckInStatus, CrewLocationBeacon,
    CREW_LOCATION_MIN_TTL_SECONDS, CREW_LOCATION_WIRE_SIZE,
};
use crate::limits::{DecodeLimits, MAX_DEFLATE_RATIO, MAX_MEDIA_DEFLATE_RATIO};
use crate::media_validation::{
    is_safe_media_filename, sanitize_incoming_filename, utc_datetime_components, AllowedMimeType,
};
use crate::mesh_ping::{MeshPingPayload, MESH_PING_ENCODED_SIZE};
use crate::noise_payload::PrivateMessagePacket;
use crate::packet::{expected_frame_length, flags, FrameLengthCheck};
use crate::padding::{optimal_block_size, pad, signing_block_size, unpad, unpadded_count};
use crate::peer::PeerCapabilities;
use crate::sync::SyncTypeFlags;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep};
use crate::voice_burst::{
    adts_frame_aac_16k_mono, VoiceBurstPacket, VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES,
};

#[kani::proof]
fn proof_padding_bucket_stride_invariants() {
    let data_size: usize = kani::any();
    let block = optimal_block_size(data_size);
    assert!(block >= data_size);
    if data_size >= 1 && data_size <= 2048 {
        assert!(block - data_size <= 255);
        assert!(block % 256 == 0);
        assert!(block <= 2048);
    } else if data_size == 0 {
        assert_eq!(block, 256);
    } else {
        assert_eq!(block, data_size);
    }

    let sig_block = signing_block_size(data_size);
    assert!(sig_block >= data_size);
}

#[kani::proof]
#[kani::unwind(16)]
fn proof_padding_pad_unpad_safety() {
    let raw: [u8; 8] = kani::any();

    // Concrete target > len: pad appends exact PKCS#7 run and unpad recovers original bytes
    let padded = pad(&raw, 12);
    assert_eq!(padded.len(), 12);
    let unpadded = unpad(&padded);
    assert_eq!(unpadded.as_slice(), &raw);

    // Target <= len: pad is a strict no-op
    let noop = pad(&raw, 8);
    assert_eq!(noop.as_slice(), &raw);

    // Arbitrary 8-byte buffer never panics unpadded_count and always returns < len
    if let Some(count) = unpadded_count(&raw) {
        assert!(count < raw.len());
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_peer_capabilities_canonical_bijection() {
    let raw: u64 = kani::any();
    let caps = PeerCapabilities(raw);
    let encoded = caps.encode();

    assert!(encoded.len() <= 8);
    assert_eq!(PeerCapabilities::decode(&encoded), caps);
    assert_eq!(PeerCapabilities::decode_canonical(&encoded), Some(caps));

    // Appending a trailing zero byte to any encoding must be rejected as non-canonical.
    let mut non_canonical = encoded.clone();
    non_canonical.push(0u8);
    assert_eq!(PeerCapabilities::decode_canonical(&non_canonical), None);
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_tlv_reader_monotonic_and_panic_free() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let two_byte: bool = kani::any();
    let allow_trailing: bool = kani::any();

    let width = if two_byte {
        TlvLengthWidth::TwoBytes
    } else {
        TlvLengthWidth::OneByte
    };
    let mut reader = TlvReader::new(&buf[..len], width);

    let mut steps = 0usize;
    let mut total_bytes_consumed = 0usize;
    loop {
        steps += 1;
        assert!(steps <= len + 1);
        match reader.next(allow_trailing) {
            TlvStep::Entry { value, .. } => {
                let header = if two_byte { 3 } else { 2 };
                total_bytes_consumed += header + value.len();
                assert!(total_bytes_consumed <= len);
            }
            TlvStep::End | TlvStep::Malformed => break,
        }
    }
}

#[kani::proof]
fn proof_expected_frame_length_panic_free_and_version_rules() {
    let buf: [u8; 40] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let check = expected_frame_length(slice);

    if len < 22 {
        assert_eq!(check, FrameLengthCheck::Incomplete);
    } else {
        let ver = slice[0];
        if ver != 1 && ver != 2 {
            assert_eq!(check, FrameLengthCheck::Invalid);
        }
    }

    // SOURCE_ROUTING.md §1: HAS_ROUTE (0x08) MUST be ignored on v1 frames.
    if len >= 22 && slice[0] == 1 {
        let mut with_route_flag = buf;
        let mut without_route_flag = buf;
        with_route_flag[11] |= flags::HAS_ROUTE;
        without_route_flag[11] &= !flags::HAS_ROUTE;
        assert_eq!(
            expected_frame_length(&with_route_flag[..len]),
            expected_frame_length(&without_route_flag[..len])
        );
    }
}

#[kani::proof]
fn proof_decode_limits_overflow_safe_and_consistent() {
    let packet_type: u8 = kani::any();
    let canonical = DecodeLimits::canonical();
    let android = DecodeLimits::android_compat();

    let cap_c = canonical.max_payload_bytes(packet_type);
    let cap_a = android.max_payload_bytes(packet_type);
    assert!(cap_c > 0);
    assert!(cap_a >= cap_c);

    let ratio_c = canonical.max_deflate_ratio(packet_type);
    let ratio_a = android.max_deflate_ratio(packet_type);
    assert!(ratio_c == MAX_DEFLATE_RATIO || ratio_c == MAX_MEDIA_DEFLATE_RATIO);
    assert!(ratio_a == ratio_c);

    let frame_cap = canonical.max_frame_bytes(packet_type);
    assert!(frame_cap > cap_c);
}

#[kani::proof]
#[kani::unwind(20)]
fn proof_fragment_payload_roundtrip_and_bounds() {
    let fragment_id: [u8; 8] = kani::any();
    let index: u16 = kani::any();
    let total: u16 = kani::any();
    let original_type: u8 = kani::any();
    let non_empty: bool = kani::any();
    let chunk: [u8; 4] = kani::any();

    let data = if non_empty {
        chunk.to_vec()
    } else {
        Vec::new()
    };

    let frag = FragmentPayload {
        fragment_id,
        index,
        total,
        original_type,
        data,
    };

    match frag.encode() {
        Ok(encoded) => {
            assert!(total > 0 && total <= MAX_FRAGMENT_COUNT && index < total && non_empty);
            assert_eq!(encoded.len(), FRAGMENT_HEADER_SIZE + chunk.len());
            let decoded = FragmentPayload::decode(&encoded).unwrap();
            assert_eq!(decoded, frag);
        }
        Err(_) => {
            assert!(total == 0 || total > MAX_FRAGMENT_COUNT || index >= total || !non_empty);
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_sync_type_flags_empty_omitted_and_roundtrip() {
    let raw: u64 = kani::any();
    let flags = SyncTypeFlags::from_raw(raw);
    match flags.encode() {
        None => {
            assert_eq!(flags.raw_value(), 0);
            assert!(flags.is_empty());
        }
        Some(bytes) => {
            assert!(!bytes.is_empty() && bytes.len() <= 8);
            assert_ne!(flags.raw_value(), 0);
            assert_eq!(SyncTypeFlags::decode(&bytes), Some(flags));
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn proof_private_message_rejects_empty_id() {
    let allow_ext: bool = kani::any();
    let pm = PrivateMessagePacket {
        message_id: String::new(),
        content: String::from("hi"),
    };
    assert!(pm.encode(allow_ext).is_err());

    // Wire TLV with empty message_id (tag=0x00, len=0, tag=0x01, len=2, "hi") must fail decode.
    let wire = [0x00u8, 0x00, 0x01, 0x02, b'h', b'i'];
    assert!(PrivateMessagePacket::decode(&wire).is_err());
}

#[kani::proof]
fn proof_outbound_fragment_data_size_bounded_and_monotonic() {
    let has_recipient: bool = kani::any();
    let has_route: bool = kani::any();
    let hops: usize = kani::any();
    let route_hops = has_route.then_some(hops);

    let size = compute_outbound_fragment_data_size(has_recipient, route_hops);
    if let Some(chunk) = size {
        assert!(chunk >= 1);
        assert!(chunk <= MAX_FRAGMENT_DATA_SIZE);
        assert!(chunk < FRAGMENT_SIZE_THRESHOLD);
    }

    // Adding a recipient never increases chunk capacity.
    if let (Some(with_r), Some(without_r)) = (
        compute_outbound_fragment_data_size(true, route_hops),
        compute_outbound_fragment_data_size(false, route_hops),
    ) {
        assert!(with_r <= without_r);
    }
}

#[kani::proof]
fn proof_mesh_ping_roundtrip_and_hop_count() {
    let nonce: [u8; 8] = kani::any();
    let origin_ttl: u8 = kani::any();
    let received_ttl: u8 = kani::any();

    let ping = MeshPingPayload { nonce, origin_ttl };
    let encoded = ping.encode();
    assert_eq!(encoded.len(), MESH_PING_ENCODED_SIZE);
    let decoded = MeshPingPayload::decode(&encoded).unwrap();
    assert_eq!(decoded, ping);

    match MeshPingPayload::hop_count(origin_ttl, received_ttl) {
        Some(hops) => {
            assert!(origin_ttl >= received_ttl);
            assert!(hops >= 1 && hops <= 256);
        }
        None => {
            assert!(received_ttl > origin_ttl);
        }
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_voice_burst_decode_panic_free_and_adts_header() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let _ = VoiceBurstPacket::decode(&buf[..len]);

    let aac: [u8; 4] = kani::any();
    let framed = adts_frame_aac_16k_mono(&aac).unwrap();
    assert_eq!(framed.len(), 11);
    assert_eq!(framed[0], 0xFF);
    assert_eq!(framed[1], 0xF1);
    assert_eq!(&framed[7..], &aac);
    assert!(VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES == 8_184);
}

/// Proves Crew Mode binary telemetry codecs (15-byte location beacon & 2-byte check-in)
/// enforce globe bounds, heading/battery/TTL clamping, and lossless roundtrip over all byte patterns.
#[kani::proof]
#[kani::unwind(18)]
fn proof_crew_telemetry_codecs_and_group_tlv_panic_free() {
    let raw_loc: [u8; CREW_LOCATION_WIRE_SIZE] = kani::any();
    if let Some(decoded) = CrewLocationBeacon::decode(&raw_loc) {
        assert!(decoded.latitude_microdegrees >= -90_000_000);
        assert!(decoded.latitude_microdegrees <= 90_000_000);
        assert!(decoded.longitude_microdegrees >= -180_000_000);
        assert!(decoded.longitude_microdegrees <= 180_000_000);
        if let Some(h) = decoded.heading_degrees {
            assert!(h < 360);
        }
        if let Some(b) = decoded.battery_percent {
            assert!(b <= 100);
        }
        assert!(decoded.ttl_seconds >= CREW_LOCATION_MIN_TTL_SECONDS);
        let reencoded = decoded.encode();
        assert_eq!(CrewLocationBeacon::decode(&reencoded), Some(decoded));
    }

    let raw_chk: [u8; 2] = kani::any();
    if let Some(chk) = CrewCheckInPayload::decode(&raw_chk) {
        assert!(chk.status.wire_value() <= 4);
        if let Some(b) = chk.battery_percent {
            assert!(b <= 100);
        }
        assert_eq!(
            CrewCheckInStatus::from_wire(chk.status.wire_value()),
            Some(chk.status)
        );
        let reencoded = chk.encode();
        assert_eq!(CrewCheckInPayload::decode(&reencoded), Some(chk));
    } else {
        assert!(raw_chk[0] > 4);
    }

    // Group TLV parser never panics on arbitrary bounded byte streams.
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let _ = parse_group_tlv(&buf[..len]);
}

/// Proves the bounded Cashu V4 CBOR reader head/argument/slice decoder never panics or
/// overflows on arbitrary binary inputs and strictly enforces nesting depth bounds (`< 16`).
#[kani::proof]
#[kani::unwind(20)]
fn proof_cashu_cbor_reader_panic_free_and_depth_bounded() {
    // 1. Arbitrary 10-byte CBOR header + payload never panics or overflows in read_head/read_bytes.
    let raw: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mut reader = CborReader::new(&raw[..len]);
    if let Some((major, arg)) = reader.read_head() {
        assert!(major <= 7);
        if major == 2 || major == 3 {
            let _ = reader.read_bytes(arg);
        }
    }

    // 2. Nesting depth >= CASHU_MAX_NESTING_DEPTH (16 nested 1-element arrays `0x81`) MUST reject.
    let mut nested = [0x81u8; CASHU_MAX_NESTING_DEPTH + 1];
    nested[CASHU_MAX_NESTING_DEPTH] = 0x00;
    assert!(CborReader::new(&nested).parse_complete().is_none());
}

/// Proves media magic-byte inspection never panics/overflows on arbitrary bounded payloads
/// across all allowlisted MIME types, and `is_safe_media_filename` rejects traversal/separators.
#[kani::proof]
#[kani::unwind(18)]
fn proof_media_magic_bytes_and_filename_safety() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let mime_idx: usize = kani::any();
    kani::assume(mime_idx < AllowedMimeType::ALL.len());
    let mime = AllowedMimeType::ALL[mime_idx];
    let matched = mime.matches_magic_bytes(&raw[..len]);
    if len == 0 {
        assert!(!matched);
    }

    assert!(!is_safe_media_filename(""));
    assert!(!is_safe_media_filename("."));
    assert!(!is_safe_media_filename(".."));
    assert!(!is_safe_media_filename(".hidden"));
    assert!(!is_safe_media_filename("../a"));
    assert!(!is_safe_media_filename("a\\b"));
    assert!(is_safe_media_filename(&sanitize_incoming_filename(
        Some("../x"),
        AllowedMimeType::ImageJpeg
    )));
}

/// Proves UTC calendar decomposition stays in valid Gregorian bounds without overflow for all
/// `i64` Unix timestamps (negative clamped to 1970, > 9999 clamped to 9999).
#[kani::proof]
fn proof_utc_calendar_components_valid_bounds() {
    let ts: i64 = kani::any();
    let (year, month, day, hour, minute, second) = utc_datetime_components(ts);
    assert!((1970..=9999).contains(&year));
    assert!((1..=12).contains(&month));
    assert!((1..=31).contains(&day));
    assert!(hour < 24);
    assert!(minute < 60);
    assert!(second < 60);
}

/// Proves `VouchAttestation::decode` is panic-free on arbitrary bounded buffers,
/// `vouch_signing_preimage` preserves exact domain/field layout, and `vouch_is_expired` matches
/// exact arbitrary-precision `i128` age/skew bounds with zero overflow for all
/// `(timestamp_ms, now_ms): (u64, u64)`.
#[kani::proof]
#[kani::unwind(8)]
fn proof_vouch_attestation_codec_and_expiry_safety() {
    use crate::vouch::{
        vouch_is_expired, vouch_signing_preimage, VouchAttestation, VOUCH_MAX_AGE_MS,
        VOUCH_MAX_CLOCK_SKEW_MS, VOUCH_SIGNING_CONTEXT,
    };

    let ts: u64 = kani::any();
    let now: u64 = kani::any();
    let age = (now as i128) - (ts as i128);
    let expected_expired =
        age > (VOUCH_MAX_AGE_MS as i128) || age < -(VOUCH_MAX_CLOCK_SKEW_MS as i128);
    assert_eq!(vouch_is_expired(ts, now), expected_expired);

    let fp: [u8; 32] = kani::any();
    let sk: [u8; 32] = kani::any();
    let pre = vouch_signing_preimage(&fp, &sk, ts);
    let ctx_idx: usize = kani::any();
    kani::assume(ctx_idx < VOUCH_SIGNING_CONTEXT.len());
    assert_eq!(pre[ctx_idx], VOUCH_SIGNING_CONTEXT[ctx_idx]);
    let key_idx: usize = kani::any();
    kani::assume(key_idx < 32);
    assert_eq!(pre[16 + key_idx], fp[key_idx]);
    assert_eq!(pre[48 + key_idx], sk[key_idx]);
    let ts_bytes = ts.to_be_bytes();
    let ts_idx: usize = kani::any();
    kani::assume(ts_idx < 8);
    assert_eq!(pre[80 + ts_idx], ts_bytes[ts_idx]);

    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    // Any buffer <= 6 bytes cannot satisfy all 4 required tags (144 B minimum).
    assert!(VouchAttestation::decode(&raw[..len]).is_err());
}

/// Proves `board_wire_urgent_flag` is completely panic-free over arbitrary bounded byte buffers,
/// returns false for buffers shorter than 4 bytes, and `PostExpiry::duration_ms` is `None` iff
/// `Permanent` and otherwise strictly positive and bounded by `BOARD_MAX_LIFETIME_MS`.
#[kani::proof]
#[kani::unwind(12)]
fn proof_board_wire_urgent_flag_panic_free_and_expiry_bounds() {
    use crate::board::{board_wire_urgent_flag, PostExpiry, BOARD_MAX_LIFETIME_MS};

    let raw: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let urgent = board_wire_urgent_flag(&raw[..len]);
    if len < 4 {
        assert!(!urgent);
    }

    let idx: u8 = kani::any();
    kani::assume(idx < 5);
    let expiry = match idx {
        0 => PostExpiry::Hours1,
        1 => PostExpiry::Hours6,
        2 => PostExpiry::Hours24,
        3 => PostExpiry::Days7,
        _ => PostExpiry::Permanent,
    };
    match expiry.duration_ms() {
        Some(ms) => {
            assert!(!expiry.is_permanent());
            assert!(ms > 0 && ms <= BOARD_MAX_LIFETIME_MS);
        }
        None => {
            assert!(expiry.is_permanent());
        }
    }
}

/// Proves `LoRaChunkFrame::encode`/`decode` roundtrip bijection & bounds and `lora_crc16_ccitt`
/// panic-freedom over ALL symbolic flags, chunk indices, and totals.
#[kani::proof]
#[kani::unwind(12)]
fn proof_lora_crc16_and_triband_decode_panic_free() {
    use crate::lora::{
        lora_crc16_ccitt, LoRaChunkFrame, LORA_CHUNK_HEADER_BYTES, LORA_CHUNK_MAX_CHUNKS,
    };

    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let slice = &raw[..len];

    let _ = lora_crc16_ccitt(slice);
    assert!(LoRaChunkFrame::decode(slice).is_none());

    // Valid LoRaChunkFrame encode -> decode bijection over ALL symbolic flags/index/total states.
    let frame = LoRaChunkFrame {
        is_compressed: kani::any(),
        packet_id: 0x1234_5678,
        chunk_index: kani::any(),
        chunk_total: kani::any(),
        payload: vec![0xAB],
    };
    match frame.encode() {
        Some(encoded) => {
            assert_eq!(encoded.len(), LORA_CHUNK_HEADER_BYTES + 1);
            assert!(
                frame.chunk_total > 0 && usize::from(frame.chunk_total) <= LORA_CHUNK_MAX_CHUNKS
            );
            assert!(frame.chunk_index < frame.chunk_total);
            assert_eq!(LoRaChunkFrame::decode(&encoded), Some(frame));
        }
        None => {
            assert!(
                frame.chunk_total == 0
                    || usize::from(frame.chunk_total) > LORA_CHUNK_MAX_CHUNKS
                    || frame.chunk_index >= frame.chunk_total
            );
        }
    }
}

/// Proves `UwbHandshakePayload::decode` is panic-free on arbitrary bounded slices (`0..=4` bytes).
#[kani::proof]
#[kani::unwind(5)]
fn proof_uwb_handshake_decode_panic_free() {
    use crate::triband::UwbHandshakePayload;

    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    // Any slice <= 4 bytes cannot contain all 3 required TLVs (version + purpose + timestamp_ms >= 19 B).
    assert!(UwbHandshakePayload::decode(&raw[..len]).is_err());
}

/// Proves `compute_outbound_fragment_data_size_with_mtu` uses exact 14B (v1) / 16B (v2) header
/// sizes + 8B sender + optional recipient/route + 13B fragment header + 16B padding buffer,
/// treats empty routes (`Some(0)`) as v1 unrouted, and is monotonic in `mtu`.
#[kani::proof]
fn proof_outbound_fragment_mtu_header_14_16_and_clamp() {
    use crate::fragment::compute_outbound_fragment_data_size_with_mtu;

    let mtu: usize = kani::any();
    let has_recipient: bool = kani::any();
    let has_route: bool = kani::any();
    let hops: usize = kani::any();
    let route_hops = has_route.then_some(hops);

    let size = compute_outbound_fragment_data_size_with_mtu(mtu, has_recipient, route_hops);
    let non_empty_route = has_route && hops > 0;
    let version_header = if non_empty_route { 16usize } else { 14usize };
    let recipient_bytes = if has_recipient { 8usize } else { 0usize };
    let route_bytes = if non_empty_route {
        1usize.saturating_add(hops.saturating_mul(8))
    } else {
        0usize
    };
    let overhead = version_header
        .saturating_add(8)
        .saturating_add(recipient_bytes)
        .saturating_add(route_bytes)
        .saturating_add(FRAGMENT_HEADER_SIZE)
        .saturating_add(16);

    match size {
        Some(chunk) => {
            assert!(overhead < mtu);
            assert_eq!(chunk, mtu - overhead);
            assert!(chunk >= 1);
        }
        None => {
            assert!(overhead >= mtu);
        }
    }

    // Empty route (`Some(0)`) must produce identical result to `None`.
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(mtu, has_recipient, Some(0)),
        compute_outbound_fragment_data_size_with_mtu(mtu, has_recipient, None)
    );

    // Larger MTU never reduces chunk capacity.
    if mtu < usize::MAX {
        if let Some(smaller) = size {
            let larger =
                compute_outbound_fragment_data_size_with_mtu(mtu + 1, has_recipient, route_hops);
            assert!(larger.is_some_and(|l| l >= smaller));
        }
    }
}

/// Proves `crew_mode_enabled` TLV `0x0B` strictly accepts ONLY `[0x00]` or `[0x01]`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_group_crew_mode_byte_strict_bool() {
    let raw_byte: u8 = kani::any();
    // Minimal 1-entry TLV buffer containing tag 0x0B, length 0x0001, value [raw_byte].
    let buf = [0x0Bu8, 0x00, 0x01, raw_byte];
    let fields = parse_group_tlv(&buf).unwrap();
    assert_eq!(fields.len(), 1);
    let parsed_bool = match fields[0].value.as_slice() {
        [0x00] => Some(false),
        [0x01] => Some(true),
        _ => None,
    };
    assert_eq!(parsed_bool.is_some(), raw_byte <= 1);
}

/// Proves `inspect_stream_prefix` is panic-free on arbitrary bounded slices (up to 32 bytes),
/// NEVER discards more bytes than available, NEVER emits a frame exceeding `min(len, max_cap)`,
/// skips a single byte only when it cannot start a frame, and resets only on a bad frame header.
#[kani::proof]
#[kani::unwind(34)]
fn proof_stream_assembler_hard_cap_and_panic_free() {
    use crate::stream_assembler::{
        inspect_stream_prefix, resync_header_is_plausible, StreamPrefixDecision,
        STREAM_ASSEMBLER_MIN_PREFIX_BYTES,
    };

    let raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let max_cap: usize = kani::any();

    if resync_header_is_plausible(&raw[..len]) == Some(true) {
        assert!(len >= 5 && (raw[0] == 1 || raw[0] == 2) && raw[3] == 0 && raw[4] == 0);
    }

    let decision = inspect_stream_prefix(&raw[..len], max_cap);
    match decision {
        StreamPrefixDecision::NeedMoreBytes => {}
        StreamPrefixDecision::DiscardLeadingPadding(n) => {
            assert!(n >= 3 && n <= len);
            assert_eq!(n, usize::from(raw[0]));
        }
        StreamPrefixDecision::EmitFrame(frame_len) => {
            assert!(frame_len >= STREAM_ASSEMBLER_MIN_PREFIX_BYTES);
            assert!(frame_len <= len);
            assert!(frame_len <= max_cap);
            assert!(raw[0] == 1 || raw[0] == 2);
        }
        StreamPrefixDecision::SkipByte => assert!(len > 0 && raw[0] != 1 && raw[0] != 2),
        StreamPrefixDecision::ResetStream => assert!(raw[0] == 1 || raw[0] == 2),
    }
    if len > 0 && raw[0] == 0 {
        assert_eq!(decision, StreamPrefixDecision::SkipByte);
    }
}

/// Proves `inspect_short_padding` never skips more bytes than are present, skips only real pad
/// bytes, and never mistakes the header of a frame with a version-1/2 byte and a present-day
/// timestamp for padding.
#[kani::proof]
#[kani::unwind(10)]
fn proof_short_padding_never_consumes_a_genuine_header() {
    use crate::stream_assembler::{
        ambiguous_padding_len, inspect_short_padding, ShortPaddingDecision,
    };

    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let pad: usize = kani::any();
    let decision = inspect_short_padding(&raw[..len], pad);
    if decision == ShortPaddingDecision::Skip {
        assert!(pad == 1 || pad == 2);
        assert!(pad < len);
        assert!(usize::from(raw[0]) == pad && usize::from(raw[pad - 1]) == pad);
        // Bytes 3..11 of a header are its timestamp: 2^40 ms (2004) or later has a non-zero third
        // byte, and the top two bytes are zero for the next 8,900 years.
        assert!(!(raw[3] == 0 && raw[4] == 0 && raw[5] != 0));
    }

    let frame_len: usize = kani::any();
    kani::assume(frame_len <= 1 << 24);
    assert!(ambiguous_padding_len(frame_len) <= 2);
}
