//! Group inbox, group backup and wallet state must survive reloads, expiry and odd input.

use bitchat_protocol::*;
use bitchat_wire::CashuProof;

fn stored(mint: &str, keyset: &str, secret: &str, amount: u64) -> StoredCashuProof {
    StoredCashuProof {
        id: String::new(),
        mint_url: mint.into(),
        unit: "sat".into(),
        proof: CashuProof {
            id: keyset.into(),
            amount,
            secret: secret.into(),
            c: format!("02{}", "11".repeat(32)),
            dleq: None,
        },
        status: StoredProofStatus::Unspent,
        received_at_secs: 1,
        transaction_id: None,
        offline_dleq_verified: true,
    }
}

#[test]
fn pipe_in_mint_path_survives_reload() {
    let mint = "https://mint.example/a/|B";
    let mut w = CashuWalletState::new();
    assert!(w.insert_proof(stored(mint, "00ad268c4d1f5826", "s1", 8)));
    let id = w.snapshot().proofs[0].id.clone();
    w.record_pending_swap(PendingSwapIntent {
        id: "swap".into(),
        origin: CashuSwapOrigin::OnlineSplit,
        mint_url: mint.into(),
        unit: "sat".into(),
        keyset_id: "00ad268c4d1f5826".into(),
        input_proof_ids: vec![id],
        output_secrets: vec![],
        created_at_secs: 1,
        recovery_attempts: 0,
        next_recovery_after_secs: None,
    });
    assert_eq!(w.spendable_balance("sat", None), 0);
    let r = CashuWalletState::from_json(&w.to_json().unwrap()).unwrap();
    assert_eq!(r.spendable_balance("sat", None), 0);
}

#[test]
fn fee_lookup_ignores_keyset_case() {
    let mint = "https://mint.example";
    let mut w = CashuWalletState::new();
    w.upsert_keysets(
        mint,
        vec![CashuKeysetInfo {
            id: "00ad268c4d1f5826".into(),
            unit: "sat".into(),
            active: true,
            input_fee_ppk: 1000,
            final_expiry: None,
            keys: Default::default(),
        }],
    );
    w.insert_proof(stored(mint, "00AD268C4D1F5826", "a", 8));
    w.insert_proof(stored(mint, "00AD268C4D1F5826", "b", 4));
    // 8 + 4 = 12 minus fee 2 leaves 10, so 11 cannot be sent.
    assert_eq!(w.select_mint_for_send(11, "sat"), None);
}

#[test]
fn onion_mints_need_tor() {
    for url in ["https://abcdef.onion", "http://abcdef.onion"] {
        assert!(cashu_validated_mint_base_url(url, false).is_err());
        assert!(cashu_validated_mint_base_url(url, true).is_ok());
    }
    // A mint on the user's own network stays allowed.
    assert!(cashu_validated_mint_base_url("https://192.168.1.1", false).is_ok());
}

#[test]
fn new_message_gets_key_retry_before_it_expires() {
    let mut inbox = GroupInboxBuffer::new();
    let mut t = 0u64;
    let mut n = 0u8;
    // Messages for a missing epoch keep arriving for 11 minutes.
    while t < 660_000 {
        inbox.enqueue_awaiting_key("g".into(), 5, vec![n], t);
        n += 1;
        t += 10_000;
        inbox.pop_due_key_retries(t);
    }
    // Two quiet minutes: every waiting message expired.
    t += 120_000;
    let next = inbox
        .enqueue_awaiting_key("g".into(), 5, vec![255], t)
        .unwrap();
    assert!(
        next <= t + GROUP_INBOX_WAIT_MS,
        "next retry {} s after the message, which expires after 60 s",
        (next - t) / 1000
    );
}

#[test]
fn refused_message_does_not_evict_another() {
    let mut inbox = GroupInboxBuffer::new();
    for g in 0..2u8 {
        for i in 0..31u8 {
            let mut p = vec![g; 65536];
            p[1] = i;
            inbox.enqueue_awaiting_key(format!("big{g}"), 5, p, 0);
        }
    }
    for i in 0..32u8 {
        inbox.enqueue_awaiting_key("small".into(), 5, vec![i, 1], 0);
    }
    inbox.enqueue_awaiting_key("small".into(), 5, vec![7u8; 65536], 0);
    inbox.enqueue_awaiting_key("small".into(), 5, vec![8u8; 65536], 0);
    inbox.enqueue_awaiting_key("small".into(), 5, vec![9u8; 65536], 0);
    let plan = inbox.on_state_accepted("small", 5, 1);
    assert_eq!(plan.ready_payloads.len(), 32);
}

#[test]
fn backup_restore_keeps_pending_invites() {
    use bitchat_wire::{BitchatGroup, GroupMember};
    let (a, b) = ("aa".repeat(32), "bb".repeat(32));
    let m = |f: &String, k: u8| GroupMember {
        fingerprint: f.clone(),
        signing_key: [k; 32],
        nickname: "n".into(),
        nostr_pubkey_hex: None,
    };
    let g = BitchatGroup {
        group_id: [1; 16],
        name: "G".into(),
        epoch: 2,
        members: vec![m(&a, 0xaa), m(&b, 0xbb)],
        creator_fingerprint: a.clone(),
        admin_fingerprints: vec![a.clone()],
        crew_mode_enabled: false,
    };
    let mut reg = GroupRegistry::new();
    reg.upsert(g, [5; 32], false, 1_000);
    let backup = reg.export_snapshot();
    assert!(reg.record_pending_key_deliveries(
        &[1; 16],
        &[(b.clone(), PendingKeyDeliveryKind::Invite)],
        2
    ));
    reg.restore_from_backup_snapshot(backup);
    assert!(
        reg.record_by_group_id(&[1; 16])
            .unwrap()
            .pending
            .contains_key(&b),
        "pending invite lost"
    );
}

#[test]
fn coin_selection_does_not_truncate_large_amounts() {
    // Would only fail where `usize` is 32 bits, such as armv7.
    assert_eq!(cashu_select_exact_subset(&[100], (1 << 32) + 100), None);
}
