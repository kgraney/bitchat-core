use std::collections::HashSet;

use bitchat_wire::{
    cashu_bare_token, cashu_decode_token, cashu_extract_tokens, cashu_wallet_uri,
    cashu_web_redeem_uri, compute_packet_id, decode, encode, expected_frame_length,
    gcs_build_filter, gcs_contains_id, gcs_decode_to_sorted_set, split_frame_into_fragments,
    AnnouncementPacket, BitchatPacket, ChatMessagePayload, FilePacket, FragmentReassembler,
    FrameLengthCheck, MessageType, NoisePayload, NoisePayloadType, PeerCapabilities,
    PrivateMessagePacket, ReassemblyStatus, RequestSyncPacket, SyncTypeFlags,
};
use proptest::prelude::*;

fn arb_peer_id() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 8..=8)
}

fn arb_message_type() -> impl Strategy<Value = MessageType> {
    prop_oneof![
        Just(MessageType::Announce),
        Just(MessageType::Message),
        Just(MessageType::Leave),
        Just(MessageType::NoiseHandshake),
        Just(MessageType::NoiseEncrypted),
        Just(MessageType::Fragment),
        Just(MessageType::RequestSync),
        Just(MessageType::FileTransfer),
        Just(MessageType::BoardPost),
        Just(MessageType::PrekeyBundle),
        Just(MessageType::GroupMessage),
        Just(MessageType::Ping),
        Just(MessageType::Pong),
        Just(MessageType::VoiceFrame),
    ]
}

proptest! {
    /// Chat text is attacker-controlled and `panic = "abort"` in release builds, so no string
    /// may panic a Cashu entry point.
    #[test]
    fn prop_cashu_entry_points_never_panic_on_unicode(
        prefix in prop_oneof![Just(""), Just("cashu:"), Just("CASHU://"), Just("cashuA"), Just("cashuB")],
        text in any::<String>(),
        tail in "[A-Za-z0-9%=é👍+/_-]{0,24}",
    ) {
        for s in [text.clone(), format!("{prefix}{text}{tail}"), format!("{text}{prefix}{tail}")] {
            let _ = cashu_bare_token(&s);
            let _ = cashu_decode_token(&s, false);
            let _ = cashu_decode_token(&s, true);
            let _ = cashu_extract_tokens(&s, 4);
            let _ = cashu_wallet_uri(&s);
            let _ = cashu_web_redeem_uri(&s);
        }
    }

    #[test]
    fn prop_outer_packet_roundtrip_and_frame_length_exact(
        is_v2 in any::<bool>(),
        msg_type in arb_message_type(),
        sender_id in arb_peer_id(),
        recipient_id in prop::option::of(arb_peer_id()),
        timestamp in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..512),
        has_sig in any::<bool>(),
        sig_byte in any::<u8>(),
        ttl in any::<u8>(),
        route_hops in prop::collection::vec(arb_peer_id(), 0..4),
        is_rsr in any::<bool>(),
        padding in any::<bool>(),
    ) {
        let version = if is_v2 { 2 } else { 1 };
        let route = if is_v2 && !route_hops.is_empty() && recipient_id.is_some() {
            Some(route_hops)
        } else {
            None
        };
        let signature = if has_sig { Some(vec![sig_byte; 64]) } else { None };
        let pkt = BitchatPacket {
            version,
            packet_type: msg_type.as_u8(),
            sender_id,
            recipient_id,
            timestamp,
            payload,
            signature,
            ttl,
            route,
            is_rsr,
            wire_payload: None,
        };

        let unpadded = encode(&pkt, false).unwrap();
        prop_assert_eq!(expected_frame_length(&unpadded), FrameLengthCheck::Length(unpadded.len()));

        let wire = encode(&pkt, padding).unwrap();
        let decoded = decode(&wire).unwrap();

        prop_assert_eq!(compute_packet_id(&decoded), compute_packet_id(&pkt));
        prop_assert_eq!(decoded.version, pkt.version);
        prop_assert_eq!(decoded.packet_type, pkt.packet_type);
        prop_assert_eq!(decoded.sender_id, pkt.sender_id);
        prop_assert_eq!(decoded.recipient_id, pkt.recipient_id);
        prop_assert_eq!(decoded.timestamp, pkt.timestamp);
        prop_assert_eq!(decoded.payload, pkt.payload);
        prop_assert_eq!(decoded.signature, pkt.signature);
        prop_assert_eq!(decoded.ttl, pkt.ttl);
        prop_assert_eq!(decoded.route, pkt.route);
        prop_assert_eq!(decoded.is_rsr, pkt.is_rsr);
    }

    #[test]
    fn prop_arbitrary_bytes_never_panic_any_wire_decoder(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = expected_frame_length(&data);
        let _ = decode(&data);
        let _ = AnnouncementPacket::decode(&data);
        let _ = ChatMessagePayload::decode(&data);
        let _ = FilePacket::decode(&data);
        let _ = NoisePayload::decode(&data);
        let _ = PrivateMessagePacket::decode(&data);
        let _ = RequestSyncPacket::decode(&data);
        let _ = PeerCapabilities::decode(&data);
        let _ = PeerCapabilities::decode_canonical(&data);
    }

    #[test]
    fn prop_gcs_filter_has_zero_false_negatives_vs_hashset_oracle(
        raw_ids in prop::collection::vec(prop::array::uniform16(any::<u8>()), 0..80),
        max_bytes in 64usize..512usize,
    ) {
        let id_refs: Vec<&[u8]> = raw_ids.iter().map(|id| id.as_slice()).collect();
        let params = gcs_build_filter(&id_refs, max_bytes, 0.01);

        // Included prefix must NEVER have a false negative (mathematical GCS invariant)
        let decoded = gcs_decode_to_sorted_set(params.p, params.m, &params.data);
        let expected_set: HashSet<[u8; 16]> = raw_ids[..params.included_count].iter().copied().collect();
        for id in &expected_set {
            prop_assert!(gcs_contains_id(&decoded, params.m, id));
        }
        // Filter size must strictly respect `max_bytes`
        prop_assert!(params.data.len() <= max_bytes);

        // RequestSync TLV round-trip preserves GCS filter parameters
        let req = RequestSyncPacket {
            p: params.p,
            m: params.m,
            data: params.data,
            types: Some(SyncTypeFlags::from_raw(0x03)),
            since_timestamp: Some(1_700_000_000_000),
            fragment_id_filter: None,
        };
        let wire = req.encode().unwrap();
        let rx = RequestSyncPacket::decode(&wire).unwrap();
        prop_assert_eq!(rx, req);
    }

    #[test]
    fn prop_fragment_split_and_reassemble_in_any_order_is_exact(
        frame in prop::collection::vec(any::<u8>(), 1..1500),
        fid in prop::array::uniform8(any::<u8>()),
        chunk_size in 32usize..256usize,
        reverse in any::<bool>(),
    ) {
        let mut frags = split_frame_into_fragments(&frame, MessageType::Message.as_u8(), fid, chunk_size).unwrap();
        if reverse {
            frags.reverse();
        }
        let mut reassembler = FragmentReassembler::canonical();
        let mut completed = None;
        for (i, f) in frags.into_iter().enumerate() {
            match reassembler.insert(f, 10_000 + i as u64).unwrap() {
                ReassemblyStatus::Completed { frame_bytes, original_type, .. } => {
                    prop_assert_eq!(original_type, MessageType::Message.as_u8());
                    completed = Some(frame_bytes);
                }
                ReassemblyStatus::InProgress { .. } | ReassemblyStatus::Duplicate { .. } => {}
            }
        }
        prop_assert_eq!(completed.as_deref(), Some(frame.as_slice()));
        prop_assert_eq!(reassembler.active_stream_count(), 0);
    }

    #[test]
    fn prop_private_message_and_noise_payload_roundtrip(
        msg_id in "[a-zA-Z0-9_-]{1,32}",
        content in "[ -~]{0,200}",
    ) {
        let pm = PrivateMessagePacket {
            message_id: msg_id,
            content: content.clone(),
        };
        let pm_wire = pm.encode(false).unwrap();
        prop_assert_eq!(PrivateMessagePacket::decode(&pm_wire).unwrap(), pm);

        let np = NoisePayload {
            payload_type: NoisePayloadType::PrivateMessage,
            data: pm_wire,
        };
        let np_wire = np.encode();
        prop_assert_eq!(NoisePayload::decode(&np_wire).unwrap(), np);

        // Empty message_id must always be rejected on encode
        let empty_pm = PrivateMessagePacket {
            message_id: String::new(),
            content,
        };
        prop_assert!(empty_pm.encode(false).is_err());
        prop_assert!(empty_pm.encode(true).is_err());
    }

    #[test]
    fn prop_sync_type_flags_empty_omits_tlv_0x04(raw in any::<u64>()) {
        let flags = SyncTypeFlags::from_raw(raw);
        let req = RequestSyncPacket {
            p: 7,
            m: 128,
            data: vec![0xaa, 0xbb],
            types: Some(flags),
            since_timestamp: None,
            fragment_id_filter: None,
        };
        let wire = req.encode().unwrap();
        let decoded = RequestSyncPacket::decode(&wire).unwrap();
        if flags.is_empty() {
            // Empty SyncTypeFlags must omit TLV 0x04 so peers default to PUBLIC_MESSAGES
            prop_assert_eq!(decoded.types, None);
        } else {
            prop_assert_eq!(decoded.types, Some(flags));
        }
    }

    #[test]
    fn prop_fragment_reassembler_sender_scoped_isolation_and_byte_budget(
        frame_a in prop::collection::vec(any::<u8>(), 64..512),
        frame_b in prop::collection::vec(any::<u8>(), 64..512),
        fid in prop::array::uniform8(any::<u8>()),
        sender_a in prop::array::uniform8(any::<u8>()),
        sender_b in prop::array::uniform8(any::<u8>()),
    ) {
        prop_assume!(sender_a != sender_b);
        let frags_a = split_frame_into_fragments(&frame_a, MessageType::Message.as_u8(), fid, 48).unwrap();
        let frags_b = split_frame_into_fragments(&frame_b, MessageType::Message.as_u8(), fid, 48).unwrap();

        let mut reassembler = FragmentReassembler::canonical();
        let mut done_a = None;
        let mut done_b = None;
        let max_len = frags_a.len().max(frags_b.len());
        for i in 0..max_len {
            if let Some(fa) = frags_a.get(i) {
                if let ReassemblyStatus::Completed { frame_bytes, .. } =
                    reassembler.insert_scoped(sender_a, fa.clone(), false, false, 10_000 + i as u64).unwrap()
                {
                    done_a = Some(frame_bytes);
                }
            }
            if let Some(fb) = frags_b.get(i) {
                if let ReassemblyStatus::Completed { frame_bytes, .. } =
                    reassembler.insert_scoped(sender_b, fb.clone(), false, false, 10_000 + i as u64).unwrap()
                {
                    done_b = Some(frame_bytes);
                }
            }
            prop_assert!(reassembler.total_buffered_bytes() <= FragmentReassembler::DEFAULT_MAX_TOTAL_BUFFERED_BYTES);
        }
        prop_assert_eq!(done_a.as_deref(), Some(frame_a.as_slice()));
        prop_assert_eq!(done_b.as_deref(), Some(frame_b.as_slice()));
        prop_assert_eq!(reassembler.active_stream_count(), 0);
        prop_assert_eq!(reassembler.total_buffered_bytes(), 0);
    }
}
