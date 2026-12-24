use bitchat_wire::{
    compute_outbound_fragment_data_size, compute_outbound_fragment_data_size_with_mtu, encode,
    encode_group_roster, encode_group_tlv, plan_outbound_fragments,
    plan_outbound_fragments_with_options, BitchatPacket, FragmentPayload, FragmentReassembler,
    GroupMember, GroupStatePayload, MessageType, BROADCAST_RECIPIENT_ID, FRAGMENT_HEADER_SIZE,
    MAX_FRAGMENT_DATA_SIZE, MIN_FRAGMENT_DATA_SIZE,
};

#[test]
fn outbound_fragment_header_size_14_16_and_custom_mtu_options() {
    // v1 broadcast: 14B header + 8B sender + 13B fragment header + 16B padding = 51B overhead -> 512 - 51 = 461.
    assert_eq!(compute_outbound_fragment_data_size(false, None), Some(461));
    // v1 broadcast at custom MTU 200: 200 - (14 + 8 + 13 + 16) = 149.
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(200, false, None),
        Some(149)
    );
    // v1 directed at custom MTU 200: 200 - (14 + 8 + 8 + 13 + 16) = 141.
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(200, true, None),
        Some(141)
    );
    // v2 routed (1 hop) at custom MTU 200: 200 - (16 + 8 + 8 + 1 + 8 + 13 + 16) = 130.
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(200, true, Some(1)),
        Some(130)
    );
    // Empty route Vec must NOT trigger v2 16-byte header overhead.
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(200, true, Some(0)),
        Some(141)
    );
    // Overhead boundary: MTU == overhead (51) returns None, MTU == 52 returns Some(1).
    let base_overhead = 14 + 8 + FRAGMENT_HEADER_SIZE + 16;
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(base_overhead, false, None),
        None
    );
    assert_eq!(
        compute_outbound_fragment_data_size_with_mtu(base_overhead + 1, false, None),
        Some(1)
    );
    const {
        assert!(MAX_FRAGMENT_DATA_SIZE >= 461);
        assert!(MIN_FRAGMENT_DATA_SIZE == 64);
    }

    // Outbound plan spacing (25ms directed vs 30ms broadcast) & pause-scanning (> 4 fragments).
    let sender = [0x11; 8];
    let payload: Vec<u8> = (0..1_200usize)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(17)) ^ (i >> 3) ^ (i.wrapping_mul(i))) as u8)
        .collect();
    let directed_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(vec![0x22; 8]),
        timestamp: 1_000,
        payload: payload.clone(),
        signature: None,
        ttl: 7,
        route: Some(Vec::new()), // empty route must NOT force v2!
        is_rsr: false,
        wire_payload: None,
    };
    let dir_plan = plan_outbound_fragments_with_options(
        &directed_pkt,
        [0x99; 8],
        220,
        150,
        None,
        false,
        true,
        256,
        None,
    )
    .expect("plan");
    assert_eq!(dir_plan.spacing_ms, 25);
    assert!(dir_plan.fragment_packets.len() > 4);
    assert!(dir_plan.should_pause_scanning);
    assert_eq!(dir_plan.fragment_version, 1);
    assert_eq!(dir_plan.fragment_packets[0].version, 1);

    let bcast_pkt = BitchatPacket {
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        route: None,
        ..directed_pkt.clone()
    };
    let bcast_plan = plan_outbound_fragments_with_options(
        &bcast_pkt, [0x98; 8], 220, 150, None, false, false, 256, None,
    )
    .expect("plan");
    assert_eq!(bcast_plan.spacing_ms, 30);

    // Legacy plan_outbound_fragments also treats empty route as v1.
    let legacy_frags =
        plan_outbound_fragments(&directed_pkt, [0x97; 8], 256, None).expect("legacy plan");
    assert_eq!(legacy_frags[0].version, 1);
}

#[test]
fn fragment_reassembler_tracks_rsr_responders_and_stalled_broadcast_ids() {
    let sender = [0x44; 8];
    let inner = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 5_000,
        payload: vec![0x55; 900],
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let encoded_inner = encode(&inner, false).unwrap();
    let half = encoded_inner.len() / 2;

    let make_outer = |fid: [u8; 8], idx: u16, data: &[u8], is_rsr: bool| BitchatPacket {
        version: 1,
        packet_type: MessageType::Fragment.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 5_000,
        payload: FragmentPayload {
            fragment_id: fid,
            index: idx,
            total: 2,
            original_type: MessageType::Message.as_u8(),
            data: data.to_vec(),
        }
        .encode()
        .unwrap(),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr,
        wire_payload: None,
    };

    let mut reasm = FragmentReassembler::canonical();
    let fid_a = [0x0A; 8];
    let fid_b = [0x0B; 8];
    assert!(reasm
        .insert_packet_with_responder(
            &make_outer(fid_a, 0, &encoded_inner[..half], false),
            None,
            1_000
        )
        .unwrap()
        .is_none());
    assert!(reasm
        .insert_packet_with_responder(
            &make_outer(fid_b, 0, &encoded_inner[..half], false),
            None,
            2_000
        )
        .unwrap()
        .is_none());

    // At t=5000 with stalled_after=2500 and max_count=1: ONLY oldest (fid_a) is returned & stamped!
    let stalled_1 = reasm.stalled_broadcast_fragment_ids(5_000, 2_500, 10_000, 1);
    assert_eq!(stalled_1, vec![fid_a]);
    // Calling again immediately at t=5001: fid_a is in retry cooldown, fid_b was NOT stamped so it IS returned!
    let stalled_2 = reasm.stalled_broadcast_fragment_ids(5_001, 2_500, 10_000, 10);
    assert_eq!(stalled_2, vec![fid_b]);

    // Duplicate chunk 0 arriving WITH is_rsr + responder upgrades chunk 0 metadata; then chunk 1 completes.
    let resp1 = [0xD1; 8];
    let resp2 = [0xD2; 8];
    assert!(reasm
        .insert_packet_with_responder(
            &make_outer(fid_a, 0, &encoded_inner[..half], true),
            Some(resp1),
            6_000,
        )
        .unwrap()
        .is_none());
    let completed = reasm
        .insert_packet_with_responder(
            &make_outer(fid_a, 1, &encoded_inner[half..], true),
            Some(resp2),
            6_500,
        )
        .unwrap()
        .expect("stream A should complete");
    assert!(completed.packet.is_rsr);
    assert_eq!(completed.assembly_started_at_ms, 1_000);
    assert_eq!(completed.rsr_responders, vec![resp1, resp2]);
}

#[test]
fn group_state_strict_crew_bool_duplicate_admins_and_legacy_0x07_rolling_upgrade() {
    let founder_fp_bytes = [0x22; 32];
    let founder_fp = hex::encode(founder_fp_bytes);
    let roster = encode_group_roster(&[GroupMember {
        fingerprint: founder_fp.clone(),
        signing_key: [0x11; 32],
        nickname: "founder".to_string(),
        nostr_pubkey_hex: None,
    }])
    .unwrap();
    let legacy_sig = [0x77; 64];

    // 1) Strict crew_mode_enabled: byte 0x02 must be rejected.
    let bad_crew = encode_group_tlv(&[
        (0x01, &[0x01; 16]),
        (0x02, b"Crew"),
        (0x03, &[0x55; 32]),
        (0x04, &1u32.to_be_bytes()),
        (0x05, &roster),
        (0x06, &founder_fp_bytes),
        (0x0B, &[0x02]),
        (0x0C, &[0x33; 64]),
    ])
    .unwrap();
    assert!(GroupStatePayload::decode(&bad_crew).is_none());

    // 2) Duplicate admin fingerprints in 0x0A must be rejected.
    let mut dup_admins = vec![2u8];
    dup_admins.extend_from_slice(&founder_fp_bytes);
    dup_admins.extend_from_slice(&founder_fp_bytes);
    let bad_admins = encode_group_tlv(&[
        (0x01, &[0x01; 16]),
        (0x02, b"Crew"),
        (0x03, &[0x55; 32]),
        (0x04, &1u32.to_be_bytes()),
        (0x05, &roster),
        (0x06, &founder_fp_bytes),
        (0x0A, &dup_admins),
        (0x0C, &[0x33; 64]),
    ])
    .unwrap();
    assert!(GroupStatePayload::decode(&bad_admins).is_none());

    // 3) Legacy 0x07-only payload (no 0x0C): decodes, preserves ios_legacy_signature,
    //    sets has_signature_v3() == false, and drops unsigned 0x08 memberRouting!
    let mut routing_entry = vec![1u8];
    routing_entry.extend_from_slice(&founder_fp_bytes);
    routing_entry.extend_from_slice(&[0xAA; 32]);
    let legacy_only = encode_group_tlv(&[
        (0x01, &[0x01; 16]),
        (0x02, b"Legacy"),
        (0x03, &[0x55; 32]),
        (0x04, &1u32.to_be_bytes()),
        (0x05, &roster),
        (0x06, &founder_fp_bytes),
        (0x07, &legacy_sig),
        (0x08, &routing_entry),
    ])
    .unwrap();
    let decoded = GroupStatePayload::decode(&legacy_only).expect("legacy 0x07-only should decode");
    assert!(!decoded.has_signature_v3());
    assert_eq!(decoded.ios_legacy_signature, Some(legacy_sig));
    assert!(
        decoded.group.members[0].nostr_pubkey_hex.is_none(),
        "unsigned 0x08 must be stripped when 0x0C is absent"
    );

    // 4) All-zero 0x07 with no 0x0C is rejected.
    let zero_legacy = encode_group_tlv(&[
        (0x01, &[0x01; 16]),
        (0x02, b"Zero"),
        (0x03, &[0x55; 32]),
        (0x04, &1u32.to_be_bytes()),
        (0x05, &roster),
        (0x06, &founder_fp_bytes),
        (0x07, &[0u8; 64]),
    ])
    .unwrap();
    assert!(GroupStatePayload::decode(&zero_legacy).is_none());
}
