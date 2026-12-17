use std::fs;
use std::path::PathBuf;

use bitchat_wire::{
    compute_packet_id, decode, decode_with_limits, encode, expected_frame_length,
    max_frame_bytes, max_payload_bytes, optimal_block_size, pad, signing_block_size, unpad,
    BitchatPacket, DecodeLimits, FrameLengthCheck, MessageType, WireError, WirePayloadEncoding,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    schema_version: u32,
    binary_protocol: BinaryProtocolSection,
    padding: PaddingSection,
    wire_payload_interop: WirePayloadInteropSection,
}

#[derive(Deserialize)]
struct BinaryProtocolSection {
    frames: Vec<FrameCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrameCase {
    name: String,
    version: u8,
    #[serde(rename = "type")]
    packet_type: u8,
    ttl: u8,
    timestamp_millis: u64,
    #[serde(rename = "senderID")]
    sender_id: String,
    #[serde(rename = "recipientID")]
    recipient_id: Option<String>,
    route: Option<Vec<String>>,
    #[serde(rename = "isRSR")]
    is_rsr: bool,
    payload_hex: String,
    signature_hex: Option<String>,
    unpadded_hex: String,
    padded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaddingSection {
    wire_block_sizes: Vec<SizeEntry>,
    signing_block_sizes: Vec<SizeEntry>,
    pkcs7_samples: Vec<Pkcs7Sample>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SizeEntry {
    input_length: usize,
    target_length: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pkcs7Sample {
    input_hex: String,
    target_length: usize,
    padded_hex: String,
}

#[derive(Deserialize)]
struct WirePayloadInteropSection {
    cases: Vec<WirePayloadInteropCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePayloadInteropCase {
    name: String,
    version: u8,
    #[serde(rename = "type")]
    packet_type: u8,
    ttl: u8,
    #[serde(rename = "relayTTL")]
    relay_ttl: u8,
    #[serde(rename = "relayIsRSR")]
    relay_is_rsr: bool,
    timestamp_millis: u64,
    #[serde(rename = "senderID")]
    sender_id: String,
    #[serde(rename = "recipientID")]
    recipient_id: Option<String>,
    route: Option<Vec<String>>,
    is_compressed_on_wire: bool,
    #[serde(rename = "payloadUTF8")]
    payload_utf8: String,
    wire_frame_hex: String,
    signing_preimage_hex: String,
    signature_hex: String,
    relayed_wire_frame_hex: String,
}

fn load_vectors() -> Vectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/wire-format-test-vectors.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid golden vectors JSON")
}

fn decode_hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("invalid hex '{s}': {e}"))
}

#[test]
fn ios_golden_binary_protocol_frames_match_byte_for_byte() {
    let vectors = load_vectors();
    assert_eq!(vectors.schema_version, 1);

    for entry in vectors.binary_protocol.frames {
        let sender_id = decode_hex(&entry.sender_id);
        let recipient_id = entry.recipient_id.as_deref().map(decode_hex);
        let route = entry
            .route
            .as_ref()
            .map(|hops| hops.iter().map(|h| decode_hex(h)).collect::<Vec<_>>());
        let payload = decode_hex(&entry.payload_hex);
        let signature = entry.signature_hex.as_deref().map(decode_hex);
        let expected_unpadded = decode_hex(&entry.unpadded_hex);
        let expected_padded = decode_hex(&entry.padded_hex);

        let packet = BitchatPacket {
            version: entry.version,
            packet_type: entry.packet_type,
            sender_id: sender_id.clone(),
            recipient_id: recipient_id.clone(),
            timestamp: entry.timestamp_millis,
            payload: payload.clone(),
            signature: signature.clone(),
            ttl: entry.ttl,
            route: route.clone(),
            is_rsr: entry.is_rsr,
            wire_payload: None,
        };

        let unpadded = encode(&packet, false).expect("encode unpadded");
        assert_eq!(unpadded, expected_unpadded, "unpadded mismatch for {}", entry.name);

        let padded = encode(&packet, true).expect("encode padded");
        assert_eq!(padded, expected_padded, "padded mismatch for {}", entry.name);

        assert_eq!(
            expected_frame_length(&expected_unpadded),
            FrameLengthCheck::Length(expected_unpadded.len()),
            "expected_frame_length mismatch for {}",
            entry.name
        );

        for (label, raw) in [("unpadded", &expected_unpadded), ("padded", &expected_padded)] {
            let decoded = decode(raw)
                .unwrap_or_else(|e| panic!("decode {label} failed for {}: {e}", entry.name));
            assert_eq!(decoded.version, entry.version);
            assert_eq!(decoded.packet_type, entry.packet_type);
            assert_eq!(decoded.ttl, entry.ttl);
            assert_eq!(decoded.timestamp, entry.timestamp_millis);
            assert_eq!(decoded.sender_id, sender_id);
            assert_eq!(decoded.recipient_id, recipient_id);
            assert_eq!(decoded.route, route);
            assert_eq!(decoded.is_rsr, entry.is_rsr);
            assert_eq!(decoded.payload, payload);
            assert_eq!(decoded.signature, signature);
        }
    }
}

#[test]
fn ios_golden_padding_tables_and_samples_match() {
    let vectors = load_vectors();

    for entry in vectors.padding.wire_block_sizes {
        assert_eq!(
            optimal_block_size(entry.input_length),
            entry.target_length,
            "wire block size for {}",
            entry.input_length
        );
    }

    for entry in vectors.padding.signing_block_sizes {
        assert_eq!(
            signing_block_size(entry.input_length),
            entry.target_length,
            "signing block size for {}",
            entry.input_length
        );
    }

    for sample in vectors.padding.pkcs7_samples {
        let input = decode_hex(&sample.input_hex);
        let expected = decode_hex(&sample.padded_hex);
        let padded = pad(&input, sample.target_length);
        assert_eq!(padded, expected);
        assert_eq!(unpad(&padded), input);
    }
}

#[test]
fn ios_golden_wire_payload_interop_preserves_signing_and_relay_bytes() {
    let vectors = load_vectors();

    for case in vectors.wire_payload_interop.cases {
        let wire_frame = decode_hex(&case.wire_frame_hex);
        let expected_preimage = decode_hex(&case.signing_preimage_hex);
        let expected_relayed = decode_hex(&case.relayed_wire_frame_hex);
        let expected_sig = decode_hex(&case.signature_hex);

        let mut decoded =
            decode(&wire_frame).unwrap_or_else(|e| panic!("decode {} failed: {e}", case.name));

        assert_eq!(decoded.version, case.version);
        assert_eq!(decoded.packet_type, case.packet_type);
        assert_eq!(decoded.ttl, case.ttl);
        assert_eq!(decoded.timestamp, case.timestamp_millis);
        assert_eq!(decoded.sender_id, decode_hex(&case.sender_id));
        assert_eq!(
            decoded.recipient_id,
            case.recipient_id.as_deref().map(decode_hex)
        );
        assert_eq!(
            decoded.route,
            case.route
                .as_ref()
                .map(|hops| hops.iter().map(|h| decode_hex(h)).collect::<Vec<_>>())
        );
        assert_eq!(decoded.payload, case.payload_utf8.as_bytes());
        assert_eq!(decoded.signature.as_deref(), Some(expected_sig.as_slice()));

        match &decoded.wire_payload {
            Some(WirePayloadEncoding::Compressed(c)) => {
                assert!(case.is_compressed_on_wire, "expected compressed for {}", case.name);
                assert_eq!(decoded.retained_payload_bytes(), decoded.payload.len() + c.len());
            }
            Some(WirePayloadEncoding::Uncompressed) => {
                assert!(!case.is_compressed_on_wire, "expected uncompressed for {}", case.name);
                assert_eq!(decoded.retained_payload_bytes(), decoded.payload.len());
            }
            None => panic!("decoded packet must carry wire_payload"),
        }

        let signing_preimage = decoded.encode_for_signing().expect("signing preimage");
        assert_eq!(
            signing_preimage, expected_preimage,
            "signing preimage mismatch for {}",
            case.name
        );

        let verification_preimages = decoded
            .signing_preimages_for_verification()
            .expect("verification preimages");
        assert_eq!(verification_preimages[0], expected_preimage);

        // Relay mutation: update TTL & is_rsr, re-encode unpadded -> must match exact wire bytes.
        decoded.ttl = case.relay_ttl;
        decoded.is_rsr = case.relay_is_rsr;
        let relayed = encode(&decoded, false).expect("encode relayed");
        assert_eq!(
            relayed, expected_relayed,
            "relayed wire frame mismatch for {}",
            case.name
        );
    }
}

#[test]
fn android_rewrite_wire_contract_vectors_match() {
    // ClientRewriteWireContractTest: v1 packet matches canonical unpadded bytes
    let v1 = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: decode_hex("1011121314151617"),
        recipient_id: None,
        timestamp: 0x0102030405060708,
        payload: decode_hex("aabbcc"),
        signature: None,
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let v1_bytes = encode(&v1, false).expect("encode v1");
    assert_eq!(
        v1_bytes,
        decode_hex("01020701020304050607080000031011121314151617aabbcc")
    );
    let v1_dec = decode(&v1_bytes).expect("decode v1");
    assert_eq!(v1_dec.payload, v1.payload);
    assert_eq!(v1_dec.timestamp, v1.timestamp);

    // ClientRewriteWireContractTest: v2 routed signed packet matches canonical section order
    let sig = vec![0x5a; 64];
    let v2 = BitchatPacket {
        version: 2,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: decode_hex("0102030405060708"),
        recipient_id: Some(decode_hex("1112131415161718")),
        timestamp: 42,
        payload: decode_hex("dead"),
        signature: Some(sig.clone()),
        ttl: 5,
        route: Some(vec![
            decode_hex("2122232425262728"),
            decode_hex("3132333435363738"),
        ]),
        is_rsr: false,
        wire_payload: None,
    };
    let v2_bytes = encode(&v2, false).expect("encode v2");
    let mut expected_v2 = decode_hex(
        "021105000000000000002a0b00000002\
         0102030405060708\
         1112131415161718\
         02\
         2122232425262728\
         3132333435363738\
         dead",
    );
    expected_v2.extend_from_slice(&sig);
    assert_eq!(v2_bytes, expected_v2);
    let v2_dec = decode(&v2_bytes).expect("decode v2");
    assert_eq!(v2_dec.route, v2.route);
    assert_eq!(v2_dec.signature, v2.signature);
}

#[test]
fn android_payload_limits_contract_vectors_match() {
    let announce_4096 = decode_hex(
        "0101070102030405060708040016101112131415161710\
         00edc1010d000000c2a0f74f6d0f0714000000f06e",
    );
    let announce_4097 = decode_hex(
        "0101070102030405060708040016101112131415161710\
         01edc1010d000000c2a0f74f6d0f0714000000706f",
    );
    let zeros_127 = "00".repeat(127);
    let message_131072 = decode_hex(&format!(
        "02020701020304050607080400000093101112131415161700020000edc13101000000c2a0f54fed610da0{zeros_127}6e"
    ));
    let message_131073 = decode_hex(&format!(
        "02020701020304050607080400000093101112131415161700020001edc13101000000c2a0f54fed630ca0{zeros_127}6e"
    ));
    let file_transfer_131073 = decode_hex(&format!(
        "02220701020304050607080400000093101112131415161700020001edc13101000000c2a0f54fed630ca0{zeros_127}6e"
    ));
    let file_transfer_ratio_2065 = decode_hex(
        "022207010203040506070804000000061011121314151617000008110300",
    );

    let p = decode(&announce_4096).expect("4096-byte announce accepted");
    assert_eq!(p.packet_type, MessageType::Announce.as_u8());
    assert_eq!(p.payload, vec![0u8; 4096]);

    assert!(matches!(
        decode(&announce_4097),
        Err(WireError::PayloadTooLarge {
            actual: 4097,
            limit: 4096
        })
    ));

    let msg = decode(&message_131072).expect("128 KiB message accepted");
    assert_eq!(msg.payload, vec![0u8; 131_072]);

    assert!(matches!(
        decode(&message_131073),
        Err(WireError::PayloadTooLarge {
            actual: 131_073,
            limit: 131_072
        })
    ));

    // Canonical strict mode enforces 32x media deflate ratio (matches iOS);
    // ~916.6x zero-filled fileTransfer is rejected.
    assert!(matches!(
        decode(&file_transfer_131073),
        Err(WireError::DecompressionRatioExceeded { max_ratio: 32, .. })
    ));

    // Transitional Android-compat mode accepts up to 1032x on media types.
    let ft = decode_with_limits(&file_transfer_131073, &DecodeLimits::android_compat())
        .expect("android_compat accepts 916x fileTransfer");
    assert_eq!(ft.packet_type, MessageType::FileTransfer.as_u8());
    assert_eq!(ft.payload, vec![0u8; 131_073]);

    // Both modes reject >1032:1 before inflating.
    assert!(matches!(
        decode_with_limits(&file_transfer_ratio_2065, &DecodeLimits::android_compat()),
        Err(WireError::DecompressionRatioExceeded { max_ratio: 1032, .. })
    ));
}

#[test]
fn packet_id_compression_and_edge_cases() {
    let payload = b"compressible mesh payload repeated over and over again! ".repeat(10);
    let pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![1, 2, 3, 4, 5, 6, 7, 8],
        recipient_id: None,
        timestamp: 1_700_000_000_000,
        payload: payload.clone(),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };

    let wire = encode(&pkt, true).expect("encode compressed padded");
    let dec = decode(&wire).expect("decode compressed padded");
    assert_eq!(dec.payload, payload);
    assert!(matches!(
        dec.wire_payload,
        Some(WirePayloadEncoding::Compressed(_))
    ));
    assert_eq!(compute_packet_id(&pkt), compute_packet_id(&dec));
    assert_eq!(compute_packet_id(&pkt).len(), 16);

    // Limits sanity
    assert_eq!(max_payload_bytes(MessageType::AnnounceV2.as_u8()), 4096);
    assert_eq!(max_payload_bytes(MessageType::Fragment.as_u8()), 1280);
    assert!(max_frame_bytes(MessageType::FileTransfer.as_u8()) > 1_180_000);

    // Verify dual signing preimages when signing_block_size != optimal_block_size
    // (unpadded length 241 -> wire block 256, signing block 512 -> 256 vs 512)
    let size_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![1; 8],
        recipient_id: None,
        timestamp: 100,
        // 14 header + 8 sender + 219 payload = 241 unpadded bytes
        // Use high-entropy bytes so it won't compress.
        payload: (0u8..219u8).collect(),
        signature: None,
        ttl: 3,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let preimages = size_pkt
        .signing_preimages_for_verification()
        .expect("preimages");
    // 241 -> signing_block_size = 512 (padding_needed = 271 > 255 -> no-op, stays 241),
    // wire_block_size = 256 (padding_needed = 15 -> padded to 256).
    assert_eq!(preimages.len(), 2);
    assert_eq!(preimages[0].len(), 241);
    assert_eq!(preimages[1].len(), 256);
}
