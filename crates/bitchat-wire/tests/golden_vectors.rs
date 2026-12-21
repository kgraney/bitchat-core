use std::fs;
use std::path::PathBuf;

use bitchat_wire::{
    compute_packet_id, decode, decode_with_limits, encode, expected_frame_length, max_frame_bytes,
    max_payload_bytes, optimal_block_size, pad, public_key_fingerprint_hex, short_peer_id_bytes,
    short_peer_id_hex, signing_block_size, split_frame_into_fragments, unpad, AnnouncementPacket,
    AuthenticatedPeerStatePacket, BitchatPacket, ChatMessagePayload, DecodeLimits, FilePacket,
    FragmentPayload, FrameLengthCheck, MessageType, NoisePayload, NoisePayloadType,
    PeerCapabilities, PrivateMessagePacket, RequestSyncPacket, UnknownTlv, WireError,
    WirePayloadEncoding,
};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    schema_version: u32,
    inputs: InputsSection,
    binary_protocol: BinaryProtocolSection,
    padding: PaddingSection,
    wire_payload_interop: WirePayloadInteropSection,
    #[serde(rename = "peerID")]
    peer_id: PeerIdSection,
    peer_capabilities: PeerCapabilitiesSection,
    announcement_packet: AnnouncementSection,
    authenticated_peer_state_packet: AuthenticatedPeerStateSection,
    private_message_packet: PrivateMessageSection,
    noise_payload: NoisePayloadSection,
    file_packet: FilePacketSection,
    fragmentation: FragmentationSection,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InputsSection {
    signing_seed: String,
    signing_public_key: String,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerIdSection {
    public_key_hex: String,
    fingerprint_hex: String,
    #[serde(rename = "shortPeerID")]
    short_peer_id: String,
    routing_data_hex: String,
}

#[derive(Deserialize)]
struct PeerCapabilitiesSection {
    cases: Vec<PeerCapCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PeerCapCase {
    name: String,
    raw_value: u64,
    encoded_hex: String,
}

#[derive(Deserialize)]
struct AnnouncementSection {
    cases: Vec<AnnouncementCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnnouncementCase {
    name: String,
    nickname: String,
    noise_public_key: String,
    signing_public_key: String,
    direct_neighbors: Option<Vec<String>>,
    capabilities_raw_value: Option<u64>,
    bridge_geohash: Option<String>,
    encoded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticatedPeerStateSection {
    capabilities_raw_value: u64,
    signing_public_key: String,
    encoded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrivateMessageSection {
    #[serde(rename = "messageID")]
    message_id: String,
    content: String,
    encoded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoisePayloadSection {
    cases: Vec<NoisePayloadCase>,
    legacy_private_file_alias_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoisePayloadCase {
    name: String,
    type_byte: u8,
    body_hex: String,
    encoded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilePacketSection {
    file_name: String,
    file_size: u64,
    mime_type: String,
    content_hex: String,
    encoded_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FragmentationSection {
    chunk_size: usize,
    #[serde(rename = "fragmentIDHex")]
    fragment_id_hex: String,
    fragment_payloads_hex: Vec<String>,
    inner_frame_hex: String,
    inner_payload_hex: String,
    original_type: u8,
    #[serde(rename = "senderID")]
    sender_id: String,
    timestamp_millis: u64,
    ttl: u8,
}

fn load_vectors() -> Vectors {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/wire-format-test-vectors.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid golden vectors JSON")
}

fn decode_hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("invalid hex '{s}': {e}"))
}

#[test]
fn ios_golden_signing_key_and_peer_id_match() {
    let vectors = load_vectors();
    assert_eq!(vectors.schema_version, 1);

    let seed: [u8; 32] = decode_hex(&vectors.inputs.signing_seed).try_into().unwrap();
    let signing_key = SigningKey::from_bytes(&seed);
    assert_eq!(
        signing_key.verifying_key().as_bytes().as_slice(),
        decode_hex(&vectors.inputs.signing_public_key).as_slice()
    );

    let pk = decode_hex(&vectors.peer_id.public_key_hex);
    assert_eq!(
        public_key_fingerprint_hex(&pk),
        vectors.peer_id.fingerprint_hex
    );
    assert_eq!(short_peer_id_hex(&pk), vectors.peer_id.short_peer_id);
    assert_eq!(
        short_peer_id_bytes(&pk).as_slice(),
        decode_hex(&vectors.peer_id.routing_data_hex).as_slice()
    );
}

#[test]
fn ios_golden_binary_protocol_frames_match_byte_for_byte() {
    let vectors = load_vectors();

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

        assert_eq!(
            encode(&packet, false).unwrap(),
            expected_unpadded,
            "{}",
            entry.name
        );
        assert_eq!(
            encode(&packet, true).unwrap(),
            expected_padded,
            "{}",
            entry.name
        );
        assert_eq!(
            expected_frame_length(&expected_unpadded),
            FrameLengthCheck::Length(expected_unpadded.len()),
            "{}",
            entry.name
        );

        for raw in [&expected_unpadded, &expected_padded] {
            let decoded = decode(raw).unwrap();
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
fn ios_golden_padding_and_wire_payload_interop_with_real_ed25519_verification() {
    let vectors = load_vectors();
    let seed: [u8; 32] = decode_hex(&vectors.inputs.signing_seed).try_into().unwrap();
    let verifying_key = SigningKey::from_bytes(&seed).verifying_key();

    for entry in vectors.padding.wire_block_sizes {
        assert_eq!(optimal_block_size(entry.input_length), entry.target_length);
    }
    for entry in vectors.padding.signing_block_sizes {
        assert_eq!(signing_block_size(entry.input_length), entry.target_length);
    }
    for sample in vectors.padding.pkcs7_samples {
        let input = decode_hex(&sample.input_hex);
        let expected = decode_hex(&sample.padded_hex);
        assert_eq!(pad(&input, sample.target_length), expected);
        assert_eq!(unpad(&expected), input);
    }

    for case in vectors.wire_payload_interop.cases {
        let wire_frame = decode_hex(&case.wire_frame_hex);
        let expected_preimage = decode_hex(&case.signing_preimage_hex);
        let expected_relayed = decode_hex(&case.relayed_wire_frame_hex);
        let expected_sig = decode_hex(&case.signature_hex);

        let mut decoded = decode(&wire_frame).unwrap();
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
        assert_eq!(
            matches!(
                decoded.wire_payload,
                Some(WirePayloadEncoding::Compressed(_))
            ),
            case.is_compressed_on_wire
        );

        let preimage = decoded.encode_for_signing().unwrap();
        assert_eq!(preimage, expected_preimage, "{}", case.name);

        // Cryptographically verify the golden Ed25519 signature over our preimage!
        let sig_arr: [u8; 64] = expected_sig.try_into().unwrap();
        let sig = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(&preimage, &sig)
            .unwrap_or_else(|e| panic!("Ed25519 verify failed for {}: {e}", case.name));

        // Relay mutation preserves exact compressed/uncompressed wire bytes.
        decoded.ttl = case.relay_ttl;
        decoded.is_rsr = case.relay_is_rsr;
        assert_eq!(
            encode(&decoded, false).unwrap(),
            expected_relayed,
            "{}",
            case.name
        );
    }
}

#[test]
fn ios_golden_slice2_codecs_match_byte_for_byte() {
    let vectors = load_vectors();

    // PeerCapabilities
    for case in vectors.peer_capabilities.cases {
        let caps = PeerCapabilities(case.raw_value);
        let expected = decode_hex(&case.encoded_hex);
        assert_eq!(caps.encode(), expected, "{}", case.name);
        assert_eq!(PeerCapabilities::decode(&expected), caps, "{}", case.name);
        assert_eq!(
            PeerCapabilities::decode_canonical(&expected),
            Some(caps),
            "{}",
            case.name
        );
    }

    // AnnouncementPacket
    for case in vectors.announcement_packet.cases {
        let ann = AnnouncementPacket {
            nickname: case.nickname,
            noise_public_key: decode_hex(&case.noise_public_key),
            signing_public_key: decode_hex(&case.signing_public_key),
            direct_neighbors: case
                .direct_neighbors
                .map(|v| v.into_iter().map(|h| decode_hex(&h)).collect()),
            capabilities: case.capabilities_raw_value.map(PeerCapabilities),
            bridge_geohash: case.bridge_geohash,
            unknown_tlvs: Vec::new(),
        };
        let expected = decode_hex(&case.encoded_hex);
        assert_eq!(ann.encode().unwrap(), expected, "{}", case.name);
        assert_eq!(
            AnnouncementPacket::decode(&expected).unwrap(),
            ann,
            "{}",
            case.name
        );
    }

    // AuthenticatedPeerStatePacket
    let aps = AuthenticatedPeerStatePacket {
        capabilities: PeerCapabilities(
            vectors
                .authenticated_peer_state_packet
                .capabilities_raw_value,
        ),
        signing_public_key: decode_hex(&vectors.authenticated_peer_state_packet.signing_public_key),
    };
    let aps_expected = decode_hex(&vectors.authenticated_peer_state_packet.encoded_hex);
    assert_eq!(aps.encode().unwrap(), aps_expected);
    assert_eq!(
        AuthenticatedPeerStatePacket::decode(&aps_expected).unwrap(),
        aps
    );

    // PrivateMessagePacket
    let pm = PrivateMessagePacket {
        message_id: vectors.private_message_packet.message_id,
        content: vectors.private_message_packet.content,
    };
    let pm_expected = decode_hex(&vectors.private_message_packet.encoded_hex);
    assert_eq!(pm.encode(false).unwrap(), pm_expected);
    assert_eq!(PrivateMessagePacket::decode(&pm_expected).unwrap(), pm);

    // NoisePayload (including legacy 0x09 -> 0x20 alias!)
    for case in vectors.noise_payload.cases {
        let np = NoisePayload {
            payload_type: NoisePayloadType::from_u8(case.type_byte).unwrap(),
            data: decode_hex(&case.body_hex),
        };
        let expected = decode_hex(&case.encoded_hex);
        assert_eq!(np.encode(), expected, "{}", case.name);
        assert_eq!(
            NoisePayload::decode(&expected).unwrap(),
            np,
            "{}",
            case.name
        );
    }
    let legacy = NoisePayload::decode(&decode_hex(
        &vectors.noise_payload.legacy_private_file_alias_hex,
    ))
    .expect("legacy 0x09 alias decodes");
    assert_eq!(legacy.payload_type, NoisePayloadType::PrivateFile);
    assert_eq!(legacy.data, decode_hex("deadbeef"));
    assert_eq!(legacy.encode(), decode_hex("20deadbeef"));

    // FilePacket
    let fp = FilePacket {
        file_name: Some(vectors.file_packet.file_name),
        file_size: Some(vectors.file_packet.file_size),
        mime_type: Some(vectors.file_packet.mime_type),
        content: decode_hex(&vectors.file_packet.content_hex),
    };
    let fp_expected = decode_hex(&vectors.file_packet.encoded_hex);
    assert_eq!(fp.encode().unwrap(), fp_expected);
    assert_eq!(FilePacket::decode(&fp_expected).unwrap(), fp);

    // Fragmentation
    let frag = vectors.fragmentation;
    let inner_pkt = BitchatPacket {
        version: 1,
        packet_type: frag.original_type,
        sender_id: decode_hex(&frag.sender_id),
        recipient_id: None,
        timestamp: frag.timestamp_millis,
        payload: decode_hex(&frag.inner_payload_hex),
        signature: None,
        ttl: frag.ttl,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let inner_frame = encode(&inner_pkt, false).unwrap();
    assert_eq!(inner_frame, decode_hex(&frag.inner_frame_hex));

    let fid: [u8; 8] = decode_hex(&frag.fragment_id_hex).try_into().unwrap();
    let fragments =
        split_frame_into_fragments(&inner_frame, frag.original_type, fid, frag.chunk_size).unwrap();
    assert_eq!(fragments.len(), frag.fragment_payloads_hex.len());
    for (fragment, expected_hex) in fragments.iter().zip(frag.fragment_payloads_hex.iter()) {
        let expected = decode_hex(expected_hex);
        assert_eq!(fragment.encode().unwrap(), expected);
        assert_eq!(FragmentPayload::decode(&expected).unwrap(), *fragment);
    }
}

#[test]
fn android_rewrite_wire_contract_all_vectors_match() {
    // 1. Minimal chat message
    let minimal_chat = ChatMessagePayload {
        id: "id".into(),
        sender: "bob".into(),
        content: "hi".into(),
        timestamp_millis: 0x0102030405060708,
        is_relay: false,
        is_private: false,
        original_sender: None,
        recipient_nickname: None,
        sender_peer_id: None,
        mentions: None,
        channel: None,
        is_encrypted: false,
        encrypted_content: None,
    };
    let minimal_bytes = minimal_chat.encode();
    assert_eq!(
        minimal_bytes,
        decode_hex("00010203040506070802696403626f6200026869")
    );
    assert_eq!(
        ChatMessagePayload::decode(&minimal_bytes).unwrap(),
        minimal_chat
    );

    // 2. Optional fields + UTF-8 byte lengths
    let full_chat = ChatMessagePayload {
        id: "m".into(),
        sender: "é".into(),
        content: "hello".into(),
        timestamp_millis: 42,
        is_relay: true,
        is_private: true,
        original_sender: Some("o".into()),
        recipient_nickname: Some("r".into()),
        sender_peer_id: Some("p".into()),
        mentions: Some(vec!["a".into(), "β".into()]),
        channel: Some("c".into()),
        is_encrypted: false,
        encrypted_content: None,
    };
    let full_bytes = full_chat.encode();
    assert_eq!(
        full_bytes,
        decode_hex("7f000000000000002a016d02c3a9000568656c6c6f016f0172017002016102ceb20163")
    );
    assert_eq!(ChatMessagePayload::decode(&full_bytes).unwrap(), full_chat);

    // 3. Encrypted chat payload hides plaintext placeholder
    let enc_chat = ChatMessagePayload {
        id: "e".into(),
        sender: "alice".into(),
        content: "must-not-be-on-wire".into(),
        timestamp_millis: 1,
        is_relay: false,
        is_private: true,
        original_sender: None,
        recipient_nickname: None,
        sender_peer_id: None,
        mentions: None,
        channel: None,
        is_encrypted: true,
        encrypted_content: Some(decode_hex("000102ff")),
    };
    let enc_bytes = enc_chat.encode();
    assert!(!enc_bytes
        .windows(b"must-not-be-on-wire".len())
        .any(|w| w == b"must-not-be-on-wire"));
    let enc_decoded = ChatMessagePayload::decode(&enc_bytes).unwrap();
    assert_eq!(enc_decoded.content, "");
    assert_eq!(enc_decoded.encrypted_content, Some(decode_hex("000102ff")));
    assert!(enc_decoded.is_encrypted);
    assert!(enc_decoded.is_private);

    // 4. RequestSyncPacket canonical TLV + unknown extension skipping
    let req = RequestSyncPacket {
        p: 19,
        m: 0x01020304,
        data: decode_hex("aabb"),
        types: None,
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let req_wire = decode_hex("0100011302000401020304030002aabb");
    assert_eq!(req.encode().unwrap(), req_wire);
    assert_eq!(RequestSyncPacket::decode(&req_wire).unwrap(), req);

    let mut with_ext = decode_hex("7f0002cafe");
    with_ext.extend_from_slice(&req_wire);
    assert_eq!(RequestSyncPacket::decode(&with_ext).unwrap(), req);

    // 5. IdentityAnnouncement with unknown TLV preservation
    let ann = AnnouncementPacket {
        nickname: "bob".into(),
        noise_public_key: vec![0x11; 32],
        signing_public_key: vec![0x22; 32],
        direct_neighbors: None,
        capabilities: Some(PeerCapabilities::PRIVATE_MEDIA),
        bridge_geohash: None,
        unknown_tlvs: vec![UnknownTlv {
            tag: 0x7f,
            value: decode_hex("cafe"),
        }],
    };
    let mut expected_ann = decode_hex("0103626f620220");
    expected_ann.extend_from_slice(&[0x11; 32]);
    expected_ann.extend_from_slice(&decode_hex("0320"));
    expected_ann.extend_from_slice(&[0x22; 32]);
    expected_ann.extend_from_slice(&decode_hex("050200017f02cafe"));
    assert_eq!(ann.encode().unwrap(), expected_ann);
    assert_eq!(AnnouncementPacket::decode(&expected_ann).unwrap(), ann);

    // 6. FilePacket mixed-width TLV
    let fp = FilePacket {
        file_name: Some("a".into()),
        file_size: Some(2),
        mime_type: Some("m".into()),
        content: decode_hex("dead"),
    };
    let fp_wire = decode_hex("01000161020004000000020300016d0400000002dead");
    assert_eq!(fp.encode().unwrap(), fp_wire);
    assert_eq!(FilePacket::decode(&fp_wire).unwrap(), fp);

    // 7. FragmentPayload 13-byte header
    let frag = FragmentPayload {
        fragment_id: decode_hex("0001020304050607").try_into().unwrap(),
        index: 1,
        total: 3,
        original_type: MessageType::Message.as_u8(),
        data: decode_hex("aabb"),
    };
    let frag_wire = decode_hex("00010203040506070001000302aabb");
    assert_eq!(frag.encode().unwrap(), frag_wire);
    assert_eq!(FragmentPayload::decode(&frag_wire).unwrap(), frag);
    assert!(frag.is_valid());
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
    let file_transfer_ratio_2065 =
        decode_hex("022207010203040506070804000000061011121314151617000008110300");

    assert_eq!(decode(&announce_4096).unwrap().payload, vec![0u8; 4096]);
    assert!(matches!(
        decode(&announce_4097),
        Err(WireError::PayloadTooLarge {
            actual: 4097,
            limit: 4096
        })
    ));
    assert_eq!(decode(&message_131072).unwrap().payload, vec![0u8; 131_072]);
    assert!(matches!(
        decode(&message_131073),
        Err(WireError::PayloadTooLarge {
            actual: 131_073,
            limit: 131_072
        })
    ));
    assert!(matches!(
        decode(&file_transfer_131073),
        Err(WireError::DecompressionRatioExceeded { max_ratio: 32, .. })
    ));
    assert_eq!(
        decode_with_limits(&file_transfer_131073, &DecodeLimits::android_compat())
            .unwrap()
            .payload,
        vec![0u8; 131_073]
    );
    assert!(matches!(
        decode_with_limits(&file_transfer_ratio_2065, &DecodeLimits::android_compat()),
        Err(WireError::DecompressionRatioExceeded {
            max_ratio: 1032,
            ..
        })
    ));
    assert_eq!(max_payload_bytes(MessageType::AnnounceV2.as_u8()), 4096);
    assert!(max_frame_bytes(MessageType::FileTransfer.as_u8()) > 1_180_000);
    assert_eq!(
        compute_packet_id(&decode(&announce_4096).unwrap()).len(),
        16
    );
}
