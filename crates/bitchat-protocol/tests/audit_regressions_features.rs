//! Regression tests for Step 4 correctness & security audit fixes in `bitchat-protocol`
//! (vouch, device linking, group registry/delivery, Cashu wallet, prekeys, live voice, board,
//! triband UWB/LoRa, and courier).

use std::collections::{BTreeMap, HashMap};

use bitchat_protocol::groups_delivery::GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS;
use bitchat_protocol::{
    cashu_compute_input_fee, cashu_parse_keysets_response, cashu_select_minimal_cover_with_fees,
    cashu_validated_mint_base_url, BoardIngestResult, BoardStore, CashuKeysetInfo,
    CashuMintCodecError, CashuWalletSnapshot, CashuWalletState, CourierDepositOutcome,
    CourierDepositorTier, CourierStore, DeviceLinkingState, GroupKeyDeliveryTracker, GroupRegistry,
    GroupRegistryRecord, GroupRegistrySnapshot, GroupUpsertOutcome, LiveVoiceReassembler,
    LiveVoiceScope, LoRaRelayEngine, LocalPrekeyStore, StoredCashuProof, StoredProofStatus,
    UwbProximitySession, UwbVerificationState, VouchBatchEntry, VouchStore, BOARD_MAX_TOMBSTONES,
    BOARD_MAX_TOMBSTONES_PER_AUTHOR, DEVICE_LINK_OFFER_LIFETIME_MS,
    LIVE_VOICE_MAX_BUFFERED_PACKETS, PREKEY_SNAPSHOT_MAX_RECORDS,
};
use bitchat_wire::GROUP_MAX_GROUPS;
use bitchat_wire::{
    encode as encode_packet, lora_encode_raw_payload, BitchatGroup, BitchatPacket, BoardPostPacket,
    BoardTombstonePacket, BoardWire, CashuProof, CourierEnvelope, GroupMember, LoRaRadioProtocol,
    LoRaRegionPreset, MessageType, VoiceBurstCodec, VoiceBurstKind, VoiceBurstPacket,
    BROADCAST_RECIPIENT_ID, VOUCH_MAX_VOUCHERS_PER_VOUCHEE,
};

fn fp(seed: u8) -> String {
    format!("{seed:064x}")
}

#[test]
fn h4_vouch_revocation_clears_key_binding_and_never_evicts_live_vouchers() {
    let mut store = VouchStore::new();
    let mallory = fp(1);
    let carol = fp(2);
    let bob = fp(3);
    let bad_sk = [0x99u8; 32];
    let real_sk = [0x22u8; 32];
    let t0 = 10_000_000_000u64;

    // 1. Compromised voucher Mallory vouches for Bob with a bogus signing key, then gets revoked.
    store.set_verified(&mallory, true);
    let out1 = store.record_verified_vouches(
        &mallory,
        &[VouchBatchEntry {
            vouchee_fingerprint: bob.clone(),
            vouchee_signing_key: bad_sk,
            timestamp_ms: t0,
        }],
        t0,
    );
    assert_eq!(out1.accepted_count, 1);
    assert_eq!(store.authenticated_signing_key(&bob), Some(bad_sk));

    store.set_verified(&mallory, false);
    assert_eq!(store.authenticated_signing_key(&bob), None);

    // Honest voucher Carol can now vouch for Bob with Bob's real signing key!
    store.set_verified(&carol, true);
    let out2 = store.record_verified_vouches(
        &carol,
        &[VouchBatchEntry {
            vouchee_fingerprint: bob.clone(),
            vouchee_signing_key: real_sk,
            timestamp_ms: t0 + 1_000,
        }],
        t0 + 1_000,
    );
    assert_eq!(out2.accepted_count, 1);
    assert_eq!(out2.newly_bound_signing_keys, vec![(bob.clone(), real_sk)]);
    assert_eq!(store.authenticated_signing_key(&bob), Some(real_sk));

    // 2. Eight revoked vouchers with newer timestamps must NEVER evict a live verified voucher.
    let dave = fp(4);
    let dave_sk = [0x44u8; 32];
    let live_voucher = fp(50);
    store.set_verified(&live_voucher, true);
    assert_eq!(
        store
            .record_verified_vouches(
                &live_voucher,
                &[VouchBatchEntry {
                    vouchee_fingerprint: dave.clone(),
                    vouchee_signing_key: dave_sk,
                    timestamp_ms: t0,
                }],
                t0,
            )
            .accepted_count,
        1
    );

    // Add 8 vouchers with later timestamps and revoke each one immediately.
    for i in 60u8..(60 + VOUCH_MAX_VOUCHERS_PER_VOUCHEE as u8) {
        let v = fp(i);
        store.set_verified(&v, true);
        store.record_verified_vouches(
            &v,
            &[VouchBatchEntry {
                vouchee_fingerprint: dave.clone(),
                vouchee_signing_key: dave_sk,
                timestamp_ms: t0 + u64::from(i) * 1_000,
            }],
            t0 + u64::from(i) * 1_000,
        );
        store.set_verified(&v, false);
    }

    // Live voucher must still be retained!
    let valid = store.valid_vouchers(&dave, t0 + 100_000);
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].voucher_fingerprint, live_voucher);
}

#[test]
fn h5_device_linking_confirm_link_offer_rejects_expired_offer() {
    let mut state = DeviceLinkingState::new();
    let t0 = 1_000_000u64;
    state.register_pending_offer("offer-1".into(), "iOS", t0);

    // After lifetime expires, confirm_link_offer must prune and return None.
    let expired_at = t0 + DEVICE_LINK_OFFER_LIFETIME_MS + 1;
    assert!(state
        .confirm_link_offer("offer-1", Some("Mac".into()), None, expired_at)
        .is_none());
    assert!(!state.has_linked_devices());
}

#[test]
fn h13_and_m23_group_registry_protects_verified_routes_and_continues_past_cap() {
    let mut reg = GroupRegistry::new();
    let gid = [0x11u8; 16];
    let alice_fp = fp(1);
    let bob_fp = fp(2);
    let alice_sk = [0xA1u8; 32];
    let bob_sk = [0xB2u8; 32];
    let alice_nostr = fp(0xAA);
    let attacker_nostr = fp(0xEE);

    let make_group = |epoch: u32, alice_pk: Option<String>, bob_pk: Option<String>| BitchatGroup {
        group_id: gid,
        name: "Crew".into(),
        creator_fingerprint: alice_fp.clone(),
        admin_fingerprints: vec![alice_fp.clone()],
        members: vec![
            GroupMember {
                fingerprint: alice_fp.clone(),
                signing_key: alice_sk,
                nickname: "Alice".into(),
                nostr_pubkey_hex: alice_pk,
            },
            GroupMember {
                fingerprint: bob_fp.clone(),
                signing_key: bob_sk,
                nickname: "Bob".into(),
                nostr_pubkey_hex: bob_pk,
            },
        ],
        epoch,
        crew_mode_enabled: false,
    };

    assert_eq!(
        reg.upsert(make_group(1, None, None), [1u8; 32], false, 1_000),
        GroupUpsertOutcome::Inserted
    );
    assert!(reg.record_verified_member_nostr_pubkey(&gid, &alice_fp, alice_sk, &alice_nostr));

    // Unverified roster state at epoch 2 tries to overwrite Alice's verified route with attacker's
    // pubkey AND claim Alice's verified pubkey on Bob (uppercase)!
    assert_eq!(
        reg.upsert(
            make_group(
                2,
                Some(attacker_nostr.clone()),
                Some(alice_nostr.to_ascii_uppercase()),
            ),
            [2u8; 32],
            false,
            2_000,
        ),
        GroupUpsertOutcome::Updated
    );
    let rec = reg.record_by_group_id(&gid).unwrap();
    let alice = rec
        .group
        .members
        .iter()
        .find(|m| m.fingerprint == alice_fp)
        .unwrap();
    let bob = rec
        .group
        .members
        .iter()
        .find(|m| m.fingerprint == bob_fp)
        .unwrap();
    assert_eq!(
        alice.nostr_pubkey_hex.as_deref(),
        Some(alice_nostr.as_str())
    );
    assert_eq!(bob.nostr_pubkey_hex, None);

    // update_member_nostr_pubkeys must also reject assigning Alice's verified pubkey to Bob.
    let changed =
        reg.update_member_nostr_pubkeys(&gid, &[(bob_fp.clone(), alice_nostr.clone())], true);
    assert_eq!(changed, 0);

    // M-23: restore_from_backup_snapshot at 64-group cap must `continue` (not `break`) so
    // an already-live group appearing AFTER unseen groups still gets upgraded!
    for i in 1..GROUP_MAX_GROUPS {
        let mut g = make_group(1, None, None);
        g.group_id = [i as u8 + 0x20; 16];
        assert_eq!(
            reg.upsert(g, [3u8; 32], false, 3_000),
            GroupUpsertOutcome::Inserted
        );
    }
    assert_eq!(reg.len(), GROUP_MAX_GROUPS);

    let mut unseen = make_group(1, None, None);
    unseen.group_id = [0xFF; 16];
    let upgraded_live = make_group(5, None, None);
    let snap = GroupRegistrySnapshot {
        records: vec![
            GroupRegistryRecord {
                group: unseen,
                key: [9u8; 32],
                is_unsolicited: false,
                is_unseen: false,
                pending: HashMap::new(),
                verified_routes: HashMap::new(),
                added_at_ms: 4_000,
            },
            GroupRegistryRecord {
                group: upgraded_live,
                key: [5u8; 32],
                is_unsolicited: false,
                is_unseen: false,
                pending: HashMap::new(),
                verified_routes: HashMap::new(),
                added_at_ms: 4_000,
            },
        ],
        departed_epochs: vec![],
    };
    let restored = reg.restore_from_backup_snapshot(snap);
    assert_eq!(restored, 1);
    assert_eq!(reg.record_by_group_id(&gid).unwrap().group.epoch, 5);
}

#[test]
fn h14_key_sync_replay_of_future_skewed_request_is_rejected() {
    let mut tracker = GroupKeyDeliveryTracker::new();
    let now = 10_000_000u64;
    let future_ts = now + 86_400_000;

    // First sight of future-skewed request is answered once (clamped).
    assert!(tracker.may_answer_key_sync("g".into(), "f".into(), future_ts, now));

    // Replaying the exact same future-skewed request at now, now+1, now+60s, AND after wall clock
    // catches up must ALL be rejected!
    assert!(!tracker.may_answer_key_sync("g".into(), "f".into(), future_ts, now));
    assert!(!tracker.may_answer_key_sync("g".into(), "f".into(), future_ts, now + 1));
    assert!(!tracker.may_answer_key_sync("g".into(), "f".into(), future_ts, now + 60_001));
    assert!(!tracker.may_answer_key_sync(
        "g".into(),
        "f".into(),
        future_ts,
        future_ts - GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS + 10,
    ));

    // Legitimate clock-corrected peer sending a fresh request past skew_cap still works!
    let corrected = now + GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS + 1;
    assert!(tracker.may_answer_key_sync("g".into(), "f".into(), corrected, corrected));
}

#[test]
fn h15_h16_m17_cashu_onion_dedup_fees_and_coin_selection() {
    // H-15: trailing-dot .onion. blocked when Tor disabled, accepted when enabled; bare .onion rejected.
    assert_eq!(
        cashu_validated_mint_base_url("https://abcdef.onion.", false),
        Err(CashuMintCodecError::InvalidMintUrl)
    );
    assert_eq!(
        cashu_validated_mint_base_url("http://abcdef.onion.", false),
        Err(CashuMintCodecError::InvalidMintUrl)
    );
    assert!(cashu_validated_mint_base_url("http://abcdef.onion.", true).is_ok());
    assert_eq!(
        cashu_validated_mint_base_url("https://.onion", true),
        Err(CashuMintCodecError::InvalidMintUrl)
    );
    assert_eq!(
        cashu_validated_mint_base_url("https://mint.example.com:0", false),
        Err(CashuMintCodecError::InvalidMintUrl)
    );

    // M-17e: negative / overflowing / non-u64 input_fee_ppk rejected instead of coercing to 0.
    assert_eq!(
        cashu_parse_keysets_response(
            r#"{"keysets":[{"id":"0011223344556677","unit":"sat","active":true,"input_fee_ppk":-10}]}"#
        ),
        Err(CashuMintCodecError::FeeOutOfRange)
    );
    assert_eq!(
        cashu_parse_keysets_response(
            r#"{"keysets":[{"id":"0011223344556677","unit":"sat","active":true,"input_fee_ppk":99999999999999999999999}]}"#
        ),
        Err(CashuMintCodecError::FeeOutOfRange)
    );
    assert_eq!(
        cashu_parse_keysets_response(
            r#"{"keysets":[{"id":"0011223344556677","unit":"sat","active":true,"input_fee_ppk":"100"}]}"#
        ),
        Err(CashuMintCodecError::MalformedJson)
    );

    // M-17d: case-insensitive keyset ID fee lookup & canonicalized cached_keysets mint URL keys.
    let fee_map = HashMap::from([("00aabbccddeeff00".to_string(), 1000u64)]);
    assert_eq!(
        cashu_compute_input_fee(&["00AABBCCDDEEFF00".to_string()], &fee_map),
        1
    );

    let mut snap = CashuWalletSnapshot::default();
    snap.cached_keysets.insert(
        "https://MINT.EXAMPLE.COM:443/".into(),
        vec![CashuKeysetInfo {
            id: "00AABBCCDDEEFF00".into(),
            unit: "sat".into(),
            active: true,
            input_fee_ppk: 2000,
            final_expiry: None,
            keys: BTreeMap::new(),
        }],
    );
    // H-16: host-chosen UUID proof ID already Spent in snapshot must block re-insertion!
    snap.proofs.push(StoredCashuProof {
        id: "host-uuid-1234".into(),
        mint_url: "https://mint.example.com".into(),
        unit: "sat".into(),
        proof: CashuProof {
            id: "00AABBCCDDEEFF00".into(),
            amount: 100,
            secret: "secret-1".into(),
            c: "02".repeat(33),
            dleq: None,
        },
        status: StoredProofStatus::Spent,
        received_at_secs: 1_000,
        transaction_id: None,
        offline_dleq_verified: false,
    });
    let mut wallet = CashuWalletState::from_snapshot(snap);
    assert_eq!(
        wallet
            .fee_ppk_map_for_mint("https://mint.example.com")
            .get("00aabbccddeeff00"),
        Some(&2000)
    );

    let reinsert = StoredCashuProof {
        id: String::new(),
        mint_url: "https://MINT.EXAMPLE.COM/".into(),
        unit: "sat".into(),
        proof: CashuProof {
            id: "00aabbccddeeff00".into(),
            amount: 100,
            secret: "secret-1".into(),
            c: "02".repeat(33),
            dleq: None,
        },
        status: StoredProofStatus::Unspent,
        received_at_secs: 2_000,
        transaction_id: None,
        offline_dleq_verified: false,
    };
    assert!(!wallet.insert_proof(reinsert));
    assert_eq!(wallet.spendable_balance("sat", None), 0);

    // M-17c: coin selection excludes net-non-positive proofs (`fee >= amount`) and succeeds.
    let picked = cashu_select_minimal_cover_with_fees(&[(10, 15_000), (6, 0), (6, 0)], 12);
    assert_eq!(picked, Some(vec![1, 2]));
}

#[test]
fn h17_local_prekey_store_caps_records_at_256_and_round_trips() {
    let mut store = LocalPrekeyStore::new();
    let mut seq = 1u32;
    let gen_pair = |seq: &mut u32| -> Option<([u8; 32], [u8; 32])> {
        let mut sk = [0u8; 32];
        sk[..4].copy_from_slice(&seq.to_le_bytes());
        let mut pk = [0x55u8; 32];
        pk[..4].copy_from_slice(&seq.to_le_bytes());
        *seq += 1;
        Some((sk, pk))
    };

    let mut now = 1_000_000u64;
    for _ in 0..70 {
        store.replenish_if_needed(now, || gen_pair(&mut seq));
        let ids: Vec<u32> = store
            .current_bundle_prekeys()
            .iter()
            .map(|e| e.id)
            .collect();
        for id in ids.into_iter().take(5) {
            now += 10;
            store.mark_consumed(id, now);
        }
    }
    store.replenish_if_needed(now, || gen_pair(&mut seq));

    assert!(store.record_count() <= PREKEY_SNAPSHOT_MAX_RECORDS);
    let json = store.export_snapshot_json().expect("export must succeed");
    let imported = LocalPrekeyStore::import_snapshot_json(&json, |sk| {
        let mut pk = [0x55u8; 32];
        pk[..4].copy_from_slice(&sk[..4]);
        Some(pk)
    })
    .expect("exported snapshot must always re-import cleanly");
    assert_eq!(imported.record_count(), store.record_count());
}

#[test]
fn h18_live_voice_reassembler_accepts_missing_next_sequence_at_buffer_cap() {
    let mut reassembler = LiveVoiceReassembler::new();
    let burst_id = [0x44u8; 8];
    let make_pkt = |seq: u16, kind: VoiceBurstKind| {
        VoiceBurstPacket {
            burst_id,
            sequence: seq,
            group_id: None,
            kind,
        }
        .encode()
        .unwrap()
    };

    let start = make_pkt(
        0,
        VoiceBurstKind::Start {
            codec: VoiceBurstCodec::AacLc16kMono,
        },
    );
    assert!(
        reassembler
            .ingest_packet(
                "peer1",
                "alice",
                LiveVoiceScope::PublicMesh,
                &start,
                1_000,
                "fb0",
                None,
                false,
                1_000,
            )
            .accepted
    );

    // Fill the reorder buffer completely with out-of-order packets 2..=(1 + MAX_BUFFERED), leaving
    // sequence 1 missing.
    for seq in 2..=(1 + LIVE_VOICE_MAX_BUFFERED_PACKETS as u16) {
        let frame_pkt = make_pkt(
            seq,
            VoiceBurstKind::Frames {
                frames: vec![vec![0xAA; 8]],
            },
        );
        let ts = 1_000 + u64::from(seq);
        let res = reassembler.ingest_packet(
            "peer1",
            "alice",
            LiveVoiceScope::PublicMesh,
            &frame_pkt,
            ts,
            "fb",
            None,
            false,
            ts,
        );
        assert!(res.accepted, "packet {seq} should buffer");
    }

    // Now the exact missing packet (seq == 1 == next_sequence) arrives at full buffer: MUST succeed
    // and drain all buffered packets!
    let missing_pkt = make_pkt(
        1,
        VoiceBurstKind::Frames {
            frames: vec![vec![0xBB; 8]],
        },
    );
    let res = reassembler.ingest_packet(
        "peer1",
        "alice",
        LiveVoiceScope::PublicMesh,
        &missing_pkt,
        1_200,
        "fb1",
        None,
        false,
        1_200,
    );
    assert!(
        res.accepted,
        "exact next_sequence packet must bypass full reorder buffer cap"
    );
    assert!(!res.actions.is_empty());
}

#[test]
fn h19_board_store_caps_non_orphan_tombstones_and_preserves_is_orphan() {
    let mut store = BoardStore::new();
    let now = 1_760_000_000_000u64;
    let author = [0x10u8; 32];

    for i in 0..50u8 {
        let post_id = [i; 16];
        let post = BoardPostPacket {
            post_id,
            geohash: "9q8yy".into(),
            content: format!("post {i}"),
            author_signing_key: author,
            author_nickname: "spammer".into(),
            created_at_ms: now + u64::from(i),
            expires_at_ms: now + 86_400_000,
            flags: 0,
            signature: [0x11; 64],
        };
        let post_payload = BoardWire::Post(post).encode().unwrap();
        let post_pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::BoardPost.as_u8(),
            sender_id: [0x10; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: now + u64::from(i),
            payload: post_payload,
            signature: None,
            ttl: 6,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let post_raw = encode_packet(&post_pkt, false).unwrap();
        let wire_post = BoardWire::decode(&post_pkt.payload).unwrap();
        assert_eq!(
            store
                .ingest_verified(wire_post, post_pkt, post_raw, now + u64::from(i))
                .0,
            BoardIngestResult::Accepted
        );

        let tomb = BoardTombstonePacket {
            post_id,
            author_signing_key: author,
            deleted_at_ms: now + u64::from(i),
            signature: [0x22; 64],
        };
        let tomb_payload = BoardWire::Tombstone(tomb).encode().unwrap();
        let tomb_pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::BoardPost.as_u8(),
            sender_id: [0x10; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: now + u64::from(i),
            payload: tomb_payload,
            signature: None,
            ttl: 6,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let tomb_raw = encode_packet(&tomb_pkt, false).unwrap();
        let wire_tomb = BoardWire::decode(&tomb_pkt.payload).unwrap();
        assert_eq!(
            store
                .ingest_verified(wire_tomb, tomb_pkt, tomb_raw, now + u64::from(i))
                .0,
            BoardIngestResult::Accepted
        );
    }
    assert!(store.tombstone_count() <= BOARD_MAX_TOMBSTONES_PER_AUTHOR);
    assert!(store.tombstone_count() <= BOARD_MAX_TOMBSTONES);

    let mut store2 = BoardStore::new();
    let orphan_tomb = BoardTombstonePacket {
        post_id: [0xFE; 16],
        author_signing_key: [0x20; 32],
        deleted_at_ms: now,
        signature: [0x33; 64],
    };
    let payload = BoardWire::Tombstone(orphan_tomb).encode().unwrap();
    let pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::BoardPost.as_u8(),
        sender_id: [0x20; 8].to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: now,
        payload,
        signature: None,
        ttl: 6,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let raw = encode_packet(&pkt, false).unwrap();
    let wire = BoardWire::decode(&pkt.payload).unwrap();
    store2.ingest_verified(wire, pkt, raw, now);
    let exported = store2.export_persisted(now);
    assert_eq!(exported.len(), 1);
    assert!(exported[0].is_orphan);

    let mut restored = BoardStore::new();
    assert_eq!(restored.restore_persisted(&exported, now, |_| true), 1);
    let reexported = restored.export_persisted(now);
    assert_eq!(reexported.len(), 1);
    assert!(reexported[0].is_orphan);
}

#[test]
fn h20_and_m23_lora_admission_uwb_nonce_and_courier_handover() {
    // H-20: LoRa ingest_air_chunk rejects disallowed types (Announce, Fragment) and ttl == 0.
    let mut lora = LoRaRelayEngine::new(LoRaRegionPreset::LongFast, LoRaRadioProtocol::RnodeKiss);
    let make_air = |msg_type: MessageType, ttl: u8, pkt_id: u32| -> Vec<u8> {
        let pkt = BitchatPacket {
            version: 1,
            packet_type: msg_type.as_u8(),
            sender_id: vec![1; 8],
            recipient_id: None,
            timestamp: 1_750_000_000_000,
            payload: b"test".to_vec(),
            signature: None,
            ttl,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let raw = encode_packet(&pkt, false).unwrap();
        let frames = lora_encode_raw_payload(&raw, 200, Some(pkt_id)).unwrap();
        frames[0].encode().unwrap()
    };
    assert!(lora
        .ingest_air_chunk(&make_air(MessageType::Announce, 5, 100), 1_000)
        .is_none());
    assert!(lora
        .ingest_air_chunk(&make_air(MessageType::Fragment, 5, 101), 1_001)
        .is_none());
    assert!(lora
        .ingest_air_chunk(&make_air(MessageType::Message, 0, 102), 1_002)
        .is_none());
    assert!(lora
        .ingest_air_chunk(&make_air(MessageType::Message, 5, 103), 1_003)
        .is_some());

    // M-23 (UWB): begin_verification retires superseded nonce; on_token_exchanged rejects replay & state regression.
    let mut uwb = UwbProximitySession::new();
    let n1 = [0x11; 16];
    let n2 = [0x22; 16];
    uwb.begin_verification("p1".into(), "fp1".into(), n1);
    uwb.begin_verification("p1".into(), "fp1".into(), n2);
    assert!(!uwb.accepts_reply_nonce("p1", &n1));
    assert!(uwb.accepts_reply_nonce("p1", &n2));
    assert!(uwb.on_token_exchanged("p1", "123 456".into()));
    assert!(!uwb.accepts_reply_nonce("p1", &n2));
    assert!(!uwb.on_token_exchanged("p1", "999 999".into()));
    uwb.record_distance_sample("p1", 0.2, 1_000);
    uwb.record_distance_sample("p1", 0.2, 1_500);
    uwb.record_distance_sample("p1", 0.2, 2_000);
    assert!(matches!(
        uwb.state(),
        UwbVerificationState::ReadyToConfirm { .. }
    ));
    assert!(!uwb.on_token_exchanged("p1", "000 000".into()));
    assert!(matches!(
        uwb.state(),
        UwbVerificationState::ReadyToConfirm { .. }
    ));

    // M-23 (Courier): already-handed-over v2 prekey envelope must NOT have copies replenished!
    let mut courier = CourierStore::new();
    let dep = [0x55u8; 32];
    let env = CourierEnvelope {
        recipient_tag: [0x66; 16],
        ciphertext: vec![0x77; 48],
        expiry_ms: 10_000_000,
        copies: 2,
        prekey_id: Some(7),
    };
    assert_eq!(
        courier.deposit(env.clone(), dep, CourierDepositorTier::Verified, 1_000),
        CourierDepositOutcome::Accepted
    );
    let hash = courier.entries()[0].ciphertext_hash;
    assert!(courier.commit_direct_handover(&hash, Some([0x88; 32]), true, 2_000));
    assert_eq!(courier.entries()[0].envelope.copies, 1);

    let mut bigger = env;
    bigger.copies = 4;
    assert_eq!(
        courier.deposit(bigger, dep, CourierDepositorTier::Verified, 3_000),
        CourierDepositOutcome::DuplicateUpdated
    );
    assert_eq!(courier.entries()[0].envelope.copies, 1);
}

#[test]
fn low_severity_protocol_edge_cases_l10_and_l11() {
    use bitchat_protocol::{
        ExpiringIdSet, ExtendedDeliveryStatus, GroupInboxBuffer, PrivateDeliveryAlias,
        PrivateDeliveryAttemptTracker, TransportKind, GROUP_INBOX_MAX_WAITING_BYTES,
    };

    // L-10c: ExpiringIdSet stays bounded across thousands of refreshes of the same ID.
    let mut expiring = ExpiringIdSet::new(4, 1_000);
    for t in 0..200u64 {
        expiring.insert("hot-id".into(), t * 10);
    }
    assert_eq!(expiring.len(), 1);
    assert!(expiring.contains("hot-id", 1_990 + 500));

    // L-10d: GroupInboxBuffer::enqueue_awaiting_key does not schedule phantom retry on rejected payload.
    let mut inbox = GroupInboxBuffer::new();
    let oversized = vec![0xAA; GROUP_INBOX_MAX_WAITING_BYTES + 1];
    assert!(inbox
        .enqueue_awaiting_key("group:deadbeef".into(), 2, oversized, 1_000)
        .is_none());
    assert!(inbox.pop_due_key_retries(100_000).due.is_empty());

    // L-11a: PrivateDeliveryAttemptTracker ranks WifiAware with BleMesh, rejects reached == 0
    // as Delivered, and refuses status downgrades after Delivered / PartiallyDelivered.
    let mut tracker = PrivateDeliveryAttemptTracker::new();
    tracker.begin_attempt(
        "conv-wifi".into(),
        "msg-wifi".into(),
        vec![
            PrivateDeliveryAlias {
                alias_id: "nostr".into(),
                transport: TransportKind::Nostr,
                is_connected: true,
                is_secure: true,
                last_activity_ms: 500,
            },
            PrivateDeliveryAlias {
                alias_id: "wifi".into(),
                transport: TransportKind::WifiAware,
                is_connected: true,
                is_secure: true,
                last_activity_ms: 100,
            },
        ],
    );
    assert_eq!(
        tracker
            .next_alias_to_try("conv-wifi", "msg-wifi")
            .unwrap()
            .alias_id,
        "wifi"
    );
    // reached == 0 must not claim Delivered.
    assert_eq!(
        tracker.record_delivered("conv-wifi", "msg-wifi", 0, 1),
        Some(ExtendedDeliveryStatus::Sending)
    );
    // Partial delivery cannot be downgraded to Failed or Sending.
    assert_eq!(
        tracker.record_delivered("conv-wifi", "msg-wifi", 1, 2),
        Some(ExtendedDeliveryStatus::PartiallyDelivered {
            reached: 1,
            total: 2
        })
    );
    assert_eq!(
        tracker
            .next_alias_to_try("conv-wifi", "msg-wifi")
            .unwrap()
            .alias_id,
        "nostr"
    );
    assert_eq!(
        tracker.status("conv-wifi", "msg-wifi"),
        Some(ExtendedDeliveryStatus::PartiallyDelivered {
            reached: 1,
            total: 2
        })
    );
    assert_eq!(
        tracker.record_alias_failure("conv-wifi", "msg-wifi", "nostr", "timeout"),
        ExtendedDeliveryStatus::PartiallyDelivered {
            reached: 1,
            total: 2
        }
    );
    // Full delivery cannot be downgraded back to PartiallyDelivered or Failed.
    assert_eq!(
        tracker.record_delivered("conv-wifi", "msg-wifi", 2, 2),
        Some(ExtendedDeliveryStatus::Delivered)
    );
    assert_eq!(
        tracker.record_delivered("conv-wifi", "msg-wifi", 1, 2),
        Some(ExtendedDeliveryStatus::Delivered)
    );
    assert_eq!(
        tracker.record_alias_failure("conv-wifi", "msg-wifi", "wifi", "late err"),
        ExtendedDeliveryStatus::Delivered
    );
}
