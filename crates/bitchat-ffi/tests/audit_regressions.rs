//! Regression tests for Step 6 correctness & security audit fixes in `bitchat-ffi`.

use bitchat_core::board::BoardStore;
use bitchat_core::cashu_wallet::cashu_wallet_op_json;
use bitchat_core::crypto::{crypto_classify_noise_decrypt_failure, NoiseDecryptFailureAction};
use bitchat_core::favorites::{
    nostr_evaluate_inbound_favorite_control, nostr_evaluate_route_exchange_inbound,
    FavoriteControlAdmissionFfi, FavoriteControlAdmissionInputFfi, FavoriteControlTransportFfi,
    NostrRouteExchangeAdmissionFfi,
};
use bitchat_core::groups::{group_should_include_nostr_binding, CrewTelemetry};
use bitchat_core::identity_backup::{identity_device_link_op_json, DeviceLinkingState};
use bitchat_core::ios_parity::{BleTransportPolicyEngine, CourierPrekeyCoordinator};
use bitchat_core::push::push_op_json;
use bitchat_core::social::{social_and_history_op_json, HistoryPolicyState, HomeFeedSession};
use bitchat_core::triband::triband_op_json;
use serde_json::{json, Value};

#[test]
fn h31_favorites_fail_closed_on_malformed_optional_keys() {
    let bad_key = vec![0xAA; 16]; // != 32 bytes!
    let input = FavoriteControlAdmissionInputFfi {
        content: "[FAVORITED]".into(),
        transport: FavoriteControlTransportFfi::BleMesh {
            sender_noise_public_key: vec![0x22; 32],
        },
        local_noise_public_key: vec![0x11; 32],
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: Some(bad_key.clone()),
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    };
    assert!(matches!(
        nostr_evaluate_inbound_favorite_control(input),
        FavoriteControlAdmissionFfi::Reject { .. }
    ));

    let input2 = FavoriteControlAdmissionInputFfi {
        content: "[FAVORITED]".into(),
        transport: FavoriteControlTransportFfi::BleMesh {
            sender_noise_public_key: vec![0x22; 32],
        },
        local_noise_public_key: vec![0x11; 32],
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: Some(bad_key.clone()),
        authenticated_noise_signing_key: None,
    };
    assert!(matches!(
        nostr_evaluate_inbound_favorite_control(input2),
        FavoriteControlAdmissionFfi::Reject { .. }
    ));

    assert_eq!(
        nostr_evaluate_route_exchange_inbound(
            "payload".into(),
            vec![0x22; 32],
            vec![0x11; 32],
            true,
            true,
            false,
            Some(bad_key),
        ),
        NostrRouteExchangeAdmissionFfi::Reject
    );
}

#[test]
fn h32_and_l12_explicit_integer_timestamps_and_unknown_device_link_op() {
    // Missing or float timestamps must fail closed instead of defaulting to epoch 0!
    let sec: Value = serde_json::from_str(
        &identity_device_link_op_json("generate_secret".into(), "{}".into()).unwrap(),
    )
    .unwrap();
    let pairing = sec["pairing_secret"].as_str().unwrap();

    // Missing expires_at_epoch or float expires_at_epoch fails in seal_v2
    assert!(identity_device_link_op_json(
        "seal_v2".into(),
        json!({"envelope_json": "{}", "pairing_secret": pairing}).to_string()
    )
    .is_err());
    assert!(identity_device_link_op_json(
        "seal_v2".into(),
        json!({"envelope_json": "{}", "pairing_secret": pairing, "expires_at_epoch": 1750000000.0})
            .to_string()
    )
    .is_err());

    let sealed: Value = serde_json::from_str(
        &identity_device_link_op_json(
            "seal_v2".into(),
            json!({"envelope_json": "{}", "pairing_secret": pairing, "expires_at_epoch": 100})
                .to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    let url = sealed["link_url"].as_str().unwrap();

    // Missing or float now_epoch must NOT default to 0 and bypass link expiry!
    assert!(identity_device_link_op_json(
        "open_v2".into(),
        json!({"link_url": url, "pairing_secret": pairing}).to_string()
    )
    .is_err());
    assert!(identity_device_link_op_json(
        "open_v2".into(),
        json!({"link_url": url, "pairing_secret": pairing, "now_epoch": 1750000000.0}).to_string()
    )
    .is_err());

    // DeviceLinkingState rejects unknown/typoed ops (e.g. typoed panic wipe!) and accepts "status".
    let linking = DeviceLinkingState::new();
    let bad_op: Value =
        serde_json::from_str(&linking.command_json(json!({"op": "reset_for_panik"}).to_string()))
            .unwrap();
    assert_eq!(bad_op["ok"], Value::Bool(false));
    let status_op: Value =
        serde_json::from_str(&linking.command_json(json!({"op": "status"}).to_string())).unwrap();
    assert_eq!(status_op["ok"], Value::Bool(true));

    // BoardStore, HomeFeedSession, push_op_json, and social_and_history_op_json reject missing timestamps.
    let board = BoardStore::new();
    let b_res: Value =
        serde_json::from_str(&board.command_json(json!({"op": "active_posts"}).to_string()))
            .unwrap();
    assert_eq!(b_res["ok"], Value::Bool(false));

    let home = HomeFeedSession::new();
    let h_res: Value =
        serde_json::from_str(&home.command_json(json!({"op": "rebuild_items"}).to_string()))
            .unwrap();
    assert_eq!(h_res["ok"], Value::Bool(false));

    assert!(push_op_json(
        "blinded_wake_tag".into(),
        json!({"nostr_privkey_hex": "11".repeat(32)}).to_string()
    )
    .is_err());
    assert!(social_and_history_op_json(
        "reconcile_history_snapshots".into(),
        json!({"live_json": "{\"version\":1}"}).to_string()
    )
    .is_err());
}

#[test]
fn h33_crypto_classify_noise_decrypt_failure_handles_all_variants() {
    // CryptographicFailure when not awaiting completion -> ClearSessionAndRehandshake (NOT DropOnly!)
    assert_eq!(
        crypto_classify_noise_decrypt_failure("CryptographicFailure".into(), false, false, true),
        NoiseDecryptFailureAction::ClearSessionAndRehandshake
    );
    // InvalidKeyLength / InvalidSignature / HandshakeFailed while awaiting responder completion -> DropOnly (NOT Defer!)
    for kind in [
        "InvalidKeyLength",
        "InvalidSignature",
        "HandshakeFailed",
        "CryptographicFailure",
    ] {
        assert_eq!(
            crypto_classify_noise_decrypt_failure(kind.into(), true, false, true),
            NoiseDecryptFailureAction::DropOnly,
            "{kind} must map to DropOnly while awaiting responder completion"
        );
    }
}

#[test]
fn h34_history_policy_record_deleted_does_not_wipe_older_messages() {
    let hp = HistoryPolicyState::new();
    let res: Value = serde_json::from_str(
        &hp.command_json(
            json!({
                "op": "record_deleted",
                "peer_id": "peer-a",
                "message_id": "msg-2",
                "deleted_at_secs": 2_000
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(res["ok"], Value::Bool(true));

    // Deleted msg-2 is deleted; older msg-1 MUST NOT be marked deleted!
    let check_m2: Value = serde_json::from_str(
        &hp.command_json(
            json!({
                "op": "is_deleted",
                "peer_id": "peer-a",
                "message_id": "msg-2",
                "timestamp_secs": 2_000
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(check_m2["deleted"], Value::Bool(true));

    let check_m1: Value = serde_json::from_str(
        &hp.command_json(
            json!({
                "op": "is_deleted",
                "peer_id": "peer-a",
                "message_id": "msg-1",
                "timestamp_secs": 1_000
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(check_m1["deleted"], Value::Bool(false));

    // Explicit clear_thread sets the thread-wide cutoff as intended!
    let cleared: Value = serde_json::from_str(
        &hp.command_json(
            json!({
                "op": "clear_thread",
                "peer_id": "peer-a",
                "deleted_at_secs": 1_500
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(cleared["ok"], Value::Bool(true));
    let check_m1_after: Value = serde_json::from_str(
        &hp.command_json(
            json!({
                "op": "is_deleted",
                "peer_id": "peer-a",
                "message_id": "msg-1",
                "timestamp_secs": 1_000
            })
            .to_string(),
        ),
    )
    .unwrap();
    assert_eq!(check_m1_after["deleted"], Value::Bool(true));
}

#[test]
fn h35_m10_m25_l12_ios_parity_triband_cashu_and_groups() {
    // H-35: bridge_preflight_inbound rejects missing kind and wrapped (1<<32)+1401!
    let eng = CourierPrekeyCoordinator::new();
    assert!(eng
        .command_json(
            "bridge_preflight_inbound".into(),
            json!({"event_id": "aa", "content_b64": "", "now_ms": 1_000}).to_string()
        )
        .is_err());
    assert!(eng
        .command_json(
            "bridge_preflight_inbound".into(),
            json!({"event_id": "aa", "kind": (1u64 << 32) + 1401, "content_b64": "", "now_ms": 1_000})
                .to_string()
        )
        .is_err());

    // M-25: malformed recipient_link_key_hex fails closed instead of coercing to None!
    assert!(eng
        .command_json(
            "courier_plan_direct_handover".into(),
            json!({"candidate_tags_hex": [], "recipient_link_key_hex": "not-valid-hex", "now_ms": 1_000})
                .to_string()
        )
        .is_err());

    // L-12: out-of-range prekey_id fails instead of silently downgrading to v1!
    assert!(eng
        .command_json(
            "courier_deposit".into(),
            json!({
                "recipient_tag_hex": "11".repeat(16),
                "expiry_ms": 10_000,
                "ciphertext_hex": "22".repeat(48),
                "copies": 2,
                "prekey_id": (u32::MAX as u64) + 1,
                "depositor_key_hex": "33".repeat(32),
                "tier": "verified",
                "now_ms": 1_000
            })
            .to_string()
        )
        .is_err());

    // M-25: BleTransportPolicyEngine rejects invalid hex in relay_schedule and returns full items in relay_drain_due!
    let ble = BleTransportPolicyEngine::new();
    assert!(ble
        .command_json(
            "relay_schedule".into(),
            json!({"id": "bad", "payload_hex": "zzzz", "now_ms": 1_000}).to_string()
        )
        .is_err());
    ble.command_json(
        "relay_schedule".into(),
        json!({"id": "r1", "priority": "high", "due_at_ms": 1_010, "payload_hex": "deadbeef", "now_ms": 1_000})
            .to_string(),
    )
    .unwrap();
    let drained: Value = serde_json::from_str(
        &ble.command_json(
            "relay_drain_due".into(),
            json!({"now_ms": 1_020}).to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(drained["ids"], json!(["r1"]));
    assert_eq!(drained["items"][0]["id"], "r1");
    assert_eq!(drained["items"][0]["payload_hex"], "deadbeef");

    // M-10: Cashu http_status rejects 65936 (would truncate to 400!), triband rejects out-of-range u8/u32.
    assert!(cashu_wallet_op_json(
        "is_definitive_rejection".into(),
        json!({"http_status": 65536 + 400, "detail": "err"}).to_string()
    )
    .is_err());
    assert!(triband_op_json(
        "lora_kiss_encode".into(),
        json!({"payload_hex": "aa", "command": 256}).to_string()
    )
    .is_err());

    // M-25: empty CrewTelemetry (location: None, check_in: None) includes Nostr binding!
    assert!(group_should_include_nostr_binding(Some(CrewTelemetry {
        location: None,
        check_in: None,
    })));
}
