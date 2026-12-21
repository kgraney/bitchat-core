//! Standalone end-to-end mesh protocol tests exercising `bitchat-wire` across
//! simulated multi-node topologies (Alice <-> Relay <-> Bob) without depending
//! on the iOS or Android apps.

use bitchat_wire::{
    compute_packet_id, decode, encode, gcs_build_filter, gcs_contains_id, gcs_decode_to_sorted_set,
    short_peer_id_bytes, split_frame_into_fragments, AnnouncementPacket,
    AuthenticatedPeerStatePacket, BitchatPacket, ChatMessagePayload, DecodeLimits, FilePacket,
    FragmentPayload, FragmentReassembler, MessageType, NoisePayload, NoisePayloadType,
    PeerCapabilities, PrivateMessagePacket, ReassemblyStatus, RequestSyncPacket, SyncTypeFlags,
    UnknownTlv,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

struct SimulatedPeer {
    nickname: String,
    signing_key: SigningKey,
    noise_pubkey: [u8; 32],
    peer_id: [u8; 8],
    reassembler: FragmentReassembler,
}

impl SimulatedPeer {
    fn new(nickname: &str, seed_byte: u8, noise_byte: u8) -> Self {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let noise_pubkey = [noise_byte; 32];
        let peer_id = short_peer_id_bytes(&noise_pubkey);
        Self {
            nickname: nickname.to_string(),
            signing_key,
            noise_pubkey,
            peer_id,
            reassembler: FragmentReassembler::canonical(),
        }
    }

    fn sign_packet(&self, mut packet: BitchatPacket) -> BitchatPacket {
        let preimage = packet.encode_for_signing().expect("signing preimage");
        let sig = self.signing_key.sign(&preimage);
        packet.signature = Some(sig.to_bytes().to_vec());
        packet
    }

    fn verify_packet(&self, packet: &BitchatPacket, sender_verifying_key: &[u8]) -> bool {
        let Some(sig_bytes) = &packet.signature else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
            return false;
        };
        let Ok(vk_arr): Result<[u8; 32], _> = sender_verifying_key.try_into() else {
            return false;
        };
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&vk_arr) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let Ok(preimages) = packet.signing_preimages_for_verification() else {
            return false;
        };
        preimages.iter().any(|p| vk.verify(p, &sig).is_ok())
    }
}

#[test]
fn e2e_announce_discovery_relay_and_signature_verification() {
    let alice = SimulatedPeer::new("alice", 0x11, 0xa1);
    let relay = SimulatedPeer::new("relay", 0x22, 0xb2);
    let bob = SimulatedPeer::new("bob", 0x33, 0xc3);

    // 1. Alice creates a signed Announce packet with capabilities, neighbors, bridge cell, and a future TLV.
    let announce = AnnouncementPacket {
        nickname: alice.nickname.clone(),
        noise_public_key: alice.noise_pubkey.to_vec(),
        signing_public_key: alice.signing_key.verifying_key().to_bytes().to_vec(),
        direct_neighbors: Some(vec![relay.peer_id.to_vec()]),
        capabilities: Some(
            PeerCapabilities::PRIVATE_MEDIA
                .union(PeerCapabilities::PRIVATE_MEDIA_RECEIPTS)
                .union(PeerCapabilities::BRIDGE),
        ),
        bridge_geohash: Some("u4pru".into()),
        unknown_tlvs: vec![UnknownTlv {
            tag: 0x7e,
            value: vec![0xca, 0xfe],
        }],
    };
    let announce_pkt = alice.sign_packet(BitchatPacket {
        version: 1,
        packet_type: MessageType::Announce.as_u8(),
        sender_id: alice.peer_id.to_vec(),
        recipient_id: None,
        timestamp: 1_764_460_800_000,
        payload: announce.encode().unwrap(),
        signature: None,
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    });
    let on_air_1 = encode(&announce_pkt, true).unwrap();

    // 2. Relay decodes, decrements TTL, toggles is_rsr, and forwards padded wire bytes.
    let mut relay_pkt = decode(&on_air_1).unwrap();
    assert_eq!(relay_pkt.ttl, 7);
    relay_pkt.ttl -= 1;
    relay_pkt.is_rsr = true;
    let on_air_2 = encode(&relay_pkt, true).unwrap();

    // 3. Bob decodes relayed packet, verifies Alice's Ed25519 signature (surviving TTL & is_rsr change!),
    //    and recovers all Announcement fields including the unknown extension TLV.
    let bob_pkt = decode(&on_air_2).unwrap();
    assert_eq!(bob_pkt.ttl, 6);
    assert!(bob_pkt.is_rsr);
    let bob_ann = AnnouncementPacket::decode(&bob_pkt.payload).unwrap();
    assert_eq!(bob_ann, announce);
    assert!(bob.verify_packet(&bob_pkt, &bob_ann.signing_public_key));

    // Packet ID is identical at Alice, Relay, and Bob despite TTL/isRSR/padding changes.
    assert_eq!(
        compute_packet_id(&announce_pkt),
        compute_packet_id(&bob_pkt)
    );
}

#[test]
fn e2e_fragmented_private_file_transfer_over_reordered_duplicating_ble_link() {
    let alice = SimulatedPeer::new("alice", 0x41, 0xd1);
    let mut bob = SimulatedPeer::new("bob", 0x42, 0xd2);

    // 1. Alice prepares a 6 KiB compressible image file wrapped in NoisePayload(PrivateFile).
    let mut image_bytes = Vec::with_capacity(6144);
    for i in 0..6144usize {
        image_bytes.push(((i / 16) ^ (i % 7)) as u8);
    }
    let file_pkt = FilePacket {
        file_name: Some("img_550e8400-e29b-41d4-a716-446655440000.jpg".into()),
        file_size: Some(image_bytes.len() as u64),
        mime_type: Some("image/jpeg".into()),
        content: image_bytes.clone(),
    };
    let noise_inner = NoisePayload {
        payload_type: NoisePayloadType::PrivateFile,
        data: file_pkt.encode().unwrap(),
    };

    // 2. Wrap into a signed v2 routed packet, encode unpadded, then split into 469-byte BLE fragments.
    let outer = alice.sign_packet(BitchatPacket {
        version: 2,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: alice.peer_id.to_vec(),
        recipient_id: Some(bob.peer_id.to_vec()),
        timestamp: 1_764_460_900_000,
        payload: noise_inner.encode(),
        signature: None,
        ttl: 5,
        route: Some(vec![[0x99; 8].to_vec()]),
        is_rsr: false,
        wire_payload: None,
    });
    let full_frame = encode(&outer, false).unwrap();
    let fragment_id = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    let fragments = split_frame_into_fragments(
        &full_frame,
        MessageType::NoiseEncrypted.as_u8(),
        fragment_id,
        469,
    )
    .unwrap();
    assert!(fragments.len() >= 3, "expected multi-fragment transfer");

    // Wrap every fragment as an outer BLE Fragment packet (padded).
    let mut ble_frames: Vec<Vec<u8>> = fragments
        .iter()
        .map(|f| {
            let p = BitchatPacket {
                version: 1,
                packet_type: MessageType::Fragment.as_u8(),
                sender_id: alice.peer_id.to_vec(),
                recipient_id: Some(bob.peer_id.to_vec()),
                timestamp: 1_764_460_900_000,
                payload: f.encode().unwrap(),
                signature: None,
                ttl: 5,
                route: None,
                is_rsr: false,
                wire_payload: None,
            };
            encode(&p, true).unwrap()
        })
        .collect();

    // Simulate link chaos: reverse order + inject a duplicate + inject a stalled foreign stream.
    ble_frames.reverse();
    let dup = ble_frames[0].clone();
    ble_frames.insert(1, dup);

    let stalled = FragmentPayload {
        fragment_id: [0x55; 8],
        index: 0,
        total: 4,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xaa; 50],
    };
    assert!(matches!(
        bob.reassembler.insert(stalled, 1_000).unwrap(),
        ReassemblyStatus::InProgress {
            received: 1,
            total: 4,
            ..
        }
    ));

    // Deliver all BLE frames to Bob; advance clock past stalled stream TTL (30s) during transfer.
    let mut reassembled_bytes = None;
    let mut saw_duplicate = false;
    for (step, raw_ble) in ble_frames.iter().enumerate() {
        let now_ms = 32_000 + (step as u64) * 50;
        let outer_frag_pkt = decode(raw_ble).unwrap();
        assert_eq!(outer_frag_pkt.packet_type, MessageType::Fragment.as_u8());
        let frag_payload = FragmentPayload::decode(&outer_frag_pkt.payload).unwrap();

        match bob.reassembler.insert(frag_payload, now_ms).unwrap() {
            ReassemblyStatus::Duplicate { .. } => saw_duplicate = true,
            ReassemblyStatus::InProgress { .. } => {}
            ReassemblyStatus::Completed {
                original_type,
                frame_bytes,
                ..
            } => {
                assert_eq!(original_type, MessageType::NoiseEncrypted.as_u8());
                reassembled_bytes = Some(frame_bytes);
            }
        }
    }

    assert!(saw_duplicate, "expected duplicate fragment detection");
    assert_eq!(
        bob.reassembler.active_stream_count(),
        0,
        "completed stream removed and stalled stream expired"
    );

    // Decode the reassembled outer frame, verify Alice's signature, and unwrap FilePacket!
    let recovered_outer = decode(&reassembled_bytes.expect("reassembly completed")).unwrap();
    assert!(bob.verify_packet(
        &recovered_outer,
        alice.signing_key.verifying_key().as_bytes()
    ));
    let recovered_noise = NoisePayload::decode(&recovered_outer.payload).unwrap();
    assert_eq!(recovered_noise.payload_type, NoisePayloadType::PrivateFile);
    let recovered_file = FilePacket::decode(&recovered_noise.data).unwrap();
    assert_eq!(recovered_file, file_pkt);
}

#[test]
fn e2e_gossip_sync_diff_and_targeted_fragment_resync() {
    let alice = SimulatedPeer::new("alice", 0x51, 0xe1);
    let bob = SimulatedPeer::new("bob", 0x52, 0xe2);

    // Alice holds 50 public chat packets; Bob holds the first 35.
    let all_packets: Vec<BitchatPacket> = (0u64..50)
        .map(|i| {
            let msg = ChatMessagePayload {
                id: format!("msg-{i:03}"),
                sender: alice.nickname.clone(),
                content: format!("mesh update #{i}"),
                timestamp_millis: 1_764_461_000_000 + i * 1_000,
                is_relay: false,
                is_private: false,
                original_sender: None,
                recipient_nickname: None,
                sender_peer_id: Some(hex::encode(alice.peer_id)),
                mentions: None,
                channel: None,
                is_encrypted: false,
                encrypted_content: None,
            };
            BitchatPacket {
                version: 1,
                packet_type: MessageType::Message.as_u8(),
                sender_id: alice.peer_id.to_vec(),
                recipient_id: None,
                timestamp: msg.timestamp_millis,
                payload: msg.encode(),
                signature: None,
                ttl: 5,
                route: None,
                is_rsr: false,
                wire_payload: None,
            }
        })
        .collect();

    let bob_ids: Vec<[u8; 16]> = all_packets[..35].iter().map(compute_packet_id).collect();
    let bob_id_refs: Vec<&[u8]> = bob_ids.iter().map(|id| id.as_slice()).collect();

    // Bob builds a GCS filter + RequestSyncPacket with SyncTypeFlags + fragment_id_filter.
    let stalled_stream_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
    let filter_params = gcs_build_filter(&bob_id_refs, 512, 0.005);
    assert_eq!(filter_params.included_count, 35);

    let req = RequestSyncPacket {
        p: filter_params.p,
        m: filter_params.m,
        data: filter_params.data,
        types: Some(SyncTypeFlags::MESSAGE.union(SyncTypeFlags::FRAGMENT)),
        since_timestamp: Some(1_764_461_000_000),
        fragment_id_filter: RequestSyncPacket::encode_fragment_id_filter(&[stalled_stream_id]),
    };

    let req_wire = encode(
        &BitchatPacket {
            version: 1,
            packet_type: MessageType::RequestSync.as_u8(),
            sender_id: bob.peer_id.to_vec(),
            recipient_id: Some(alice.peer_id.to_vec()),
            timestamp: 1_764_461_060_000,
            payload: req.encode().unwrap(),
            signature: None,
            ttl: 1,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        true,
    )
    .unwrap();

    // Alice receives RequestSync, decodes GCS filter, and determines which packets Bob is missing.
    let rx_req_pkt = decode(&req_wire).unwrap();
    let rx_req = RequestSyncPacket::decode(&rx_req_pkt.payload).unwrap();
    assert_eq!(
        RequestSyncPacket::decode_fragment_id_filter(rx_req.fragment_id_filter.as_deref().unwrap()),
        vec![stalled_stream_id]
    );
    assert!(rx_req.types.unwrap().contains_type(MessageType::Message));

    let bob_set = gcs_decode_to_sorted_set(rx_req.p, rx_req.m, &rx_req.data);

    // Every packet Bob already has MUST hit the filter (zero false negatives).
    for pkt in &all_packets[..35] {
        let id = compute_packet_id(pkt);
        assert!(gcs_contains_id(&bob_set, rx_req.m, &id));
    }

    // Almost all of the 15 missing packets (indices 35..50) are detected as missing and sent.
    let to_send: Vec<&BitchatPacket> = all_packets
        .iter()
        .filter(|pkt| !gcs_contains_id(&bob_set, rx_req.m, &compute_packet_id(pkt)))
        .collect();
    assert!(
        to_send.len() >= 14,
        "expected at least 14/15 missing packets sent at FPR=0.005, got {}",
        to_send.len()
    );

    // Bob receives and decodes each synced packet back into ChatMessagePayload.
    for pkt in to_send {
        let raw = encode(pkt, true).unwrap();
        let decoded = decode(&raw).unwrap();
        let chat = ChatMessagePayload::decode(&decoded.payload).unwrap();
        assert!(chat.content.starts_with("mesh update #"));
    }
}

#[test]
fn e2e_private_dm_receipt_and_authenticated_peer_state_flow() {
    let alice = SimulatedPeer::new("alice", 0x61, 0xf1);

    // 1. AuthenticatedPeerState inside NoisePayload
    let aps = AuthenticatedPeerStatePacket {
        capabilities: PeerCapabilities::PRIVATE_MEDIA
            .union(PeerCapabilities::PRIVATE_MEDIA_RECEIPTS),
        signing_public_key: alice.signing_key.verifying_key().to_bytes().to_vec(),
    };
    let aps_wire = NoisePayload {
        payload_type: NoisePayloadType::AuthenticatedPeerState,
        data: aps.encode().unwrap(),
    }
    .encode();
    let decoded_aps_env = NoisePayload::decode(&aps_wire).unwrap();
    assert_eq!(
        decoded_aps_env.payload_type,
        NoisePayloadType::AuthenticatedPeerState
    );
    assert_eq!(
        AuthenticatedPeerStatePacket::decode(&decoded_aps_env.data).unwrap(),
        aps
    );

    // 2. PrivateMessage + Delivered + ReadReceipt roundtrip
    let pm = PrivateMessagePacket {
        message_id: "dm-001".into(),
        content: "meet at north gate".into(),
    };
    let pm_env = NoisePayload {
        payload_type: NoisePayloadType::PrivateMessage,
        data: pm.encode(false).unwrap(),
    }
    .encode();
    let rx_pm_env = NoisePayload::decode(&pm_env).unwrap();
    let rx_pm = PrivateMessagePacket::decode(&rx_pm_env.data).unwrap();
    assert_eq!(rx_pm, pm);

    let delivered_env = NoisePayload {
        payload_type: NoisePayloadType::Delivered,
        data: rx_pm.message_id.as_bytes().to_vec(),
    }
    .encode();
    let rx_delivered = NoisePayload::decode(&delivered_env).unwrap();
    assert_eq!(rx_delivered.payload_type, NoisePayloadType::Delivered);
    assert_eq!(rx_delivered.data, b"dm-001");

    // Verify DecodeLimits::canonical() accepts normal private messages
    let frame = encode(
        &BitchatPacket {
            version: 1,
            packet_type: MessageType::NoiseEncrypted.as_u8(),
            sender_id: alice.peer_id.to_vec(),
            recipient_id: Some([0x77; 8].to_vec()),
            timestamp: 1_764_461_100_000,
            payload: pm_env,
            signature: None,
            ttl: 3,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        true,
    )
    .unwrap();
    let decoded_frame =
        bitchat_wire::decode_with_limits(&frame, &DecodeLimits::canonical()).unwrap();
    assert_eq!(
        decoded_frame.packet_type,
        MessageType::NoiseEncrypted.as_u8()
    );
}
