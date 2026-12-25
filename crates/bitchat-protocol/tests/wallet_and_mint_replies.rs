//! Mint reply parsing, fees, and what the wallet keeps across a save and load.

use std::collections::{BTreeMap, HashMap};

use bitchat_protocol::{
    cashu_compute_input_fee, cashu_encode_checkstate_request_body,
    cashu_encode_restore_request_body, cashu_encode_swap_request_body, cashu_fee_from_total_ppk,
    cashu_parse_keysets_response, cashu_parse_restore_response, cashu_parse_swap_response,
    cashu_swap_recovery_backoff_secs, CashuKeysetInfo, CashuMintCodecError, CashuSwapOrigin,
    CashuTxDirection, CashuTxState, CashuWalletState, CashuWalletTransaction, PendingSwapIntent,
    PendingSwapOutput, StoredCashuProof, StoredProofStatus,
};
use bitchat_wire::{CashuBlindedMessage, CashuProof};

const MINT: &str = "https://mint.example.com";

fn proof(secret: &str, amount: u64, status: StoredProofStatus) -> StoredCashuProof {
    StoredCashuProof {
        id: String::new(),
        mint_url: MINT.into(),
        unit: "sat".into(),
        proof: CashuProof {
            id: "00ab".into(),
            amount,
            secret: secret.into(),
            c: "02aa".into(),
            dleq: None,
        },
        status,
        received_at_secs: 5,
        transaction_id: Some("t1".into()),
        offline_dleq_verified: true,
    }
}

fn blinded() -> CashuBlindedMessage {
    CashuBlindedMessage {
        amount: 4,
        id: "00ab".into(),
        b_: "02bb".into(),
    }
}

fn keyset(id: &str, fee: u64, keys: &[(u64, &str)]) -> CashuKeysetInfo {
    CashuKeysetInfo {
        id: id.into(),
        unit: "sat".into(),
        active: true,
        input_fee_ppk: fee,
        final_expiry: None,
        keys: keys.iter().map(|(a, k)| (*a, k.to_string())).collect(),
    }
}

fn intent(id: &str) -> PendingSwapIntent {
    PendingSwapIntent {
        id: id.into(),
        origin: CashuSwapOrigin::Claim,
        mint_url: MINT.into(),
        unit: "sat".into(),
        keyset_id: "00ab".into(),
        input_proof_ids: vec!["custom".into()],
        output_secrets: vec![PendingSwapOutput {
            amount: 4,
            secret: "s".into(),
            blinding_factor_hex: "01".into(),
            blinded_message: blinded(),
        }],
        created_at_secs: 1,
        recovery_attempts: 0,
        next_recovery_after_secs: None,
    }
}

fn tx(id: &str, direction: CashuTxDirection, state: CashuTxState) -> CashuWalletTransaction {
    CashuWalletTransaction {
        id: id.into(),
        direction,
        state,
        amount: 3,
        unit: "sat".into(),
        mint_url: MINT.into(),
        peer_label: Some("ann".into()),
        memo: Some("lunch".into()),
        token_string: Some("token".into()),
        timestamp_secs: 7,
        proof_ids: vec!["custom".into()],
    }
}

#[test]
fn keyset_lists_are_checked_field_by_field() {
    let one = |fields: &str| cashu_parse_keysets_response(&format!("{{\"keysets\":[{fields}]}}"));
    let ok = one(
        r#"{"id":" 00ab ","unit":"SAT","active":true,"input_fee_ppk":100,"final_expiry":9},
           {"id":"00cd","unit":"sat","active":false}"#,
    )
    .unwrap();
    assert_eq!((ok[0].id.as_str(), ok[0].unit.as_str()), ("00ab", "sat"));
    assert_eq!((ok[0].input_fee_ppk, ok[0].final_expiry), (100, Some(9)));
    assert_eq!((ok[1].active, ok[1].input_fee_ppk), (false, 0));
    use CashuMintCodecError as E;
    assert_eq!(cashu_parse_keysets_response("{"), Err(E::MalformedJson));
    assert_eq!(cashu_parse_keysets_response("{}"), Err(E::MalformedJson));
    assert_eq!(one("5"), Err(E::MalformedJson));
    for missing in [
        r#"{"unit":"sat","active":true}"#,
        r#"{"id":"a","active":true}"#,
        r#"{"id":"a","unit":"sat"}"#,
        r#"{"id":" ","unit":"sat","active":true}"#,
    ] {
        assert_eq!(one(missing), Err(E::MissingField), "{missing}");
    }
    assert_eq!(
        one(r#"{"id":"a","unit":"sat","active":true,"input_fee_ppk":1000001}"#),
        Err(E::FeeOutOfRange)
    );
}

#[test]
fn restore_and_swap_replies_must_match_what_was_sent() {
    let out = r#"{"amount":4,"id":"00ab","B_":"02bb"}"#;
    let sig = r#"{"amount":4,"id":"00ab","C_":"02cc"}"#;
    let reply = |o: &str, s: &str| {
        cashu_parse_restore_response(&format!("{{\"outputs\":[{o}],\"signatures\":[{s}]}}"))
    };
    let (outputs, signatures) = reply(out, sig).unwrap();
    assert_eq!(outputs, vec![blinded()]);
    assert_eq!(signatures[0].c_, "02cc");
    for bad in [reply(out, ""), reply("{}", sig), reply(out, "{}")] {
        assert_eq!(bad, Err(CashuMintCodecError::MalformedJson));
    }
    for bad in ["{", "{}", r#"{"outputs":[]}"#] {
        assert!(cashu_parse_restore_response(bad).is_err());
    }
    let sigs = cashu_parse_swap_response(&format!("{{\"signatures\":[{sig}]}}")).unwrap();
    assert_eq!(sigs.len(), 1);
    assert!(cashu_parse_swap_response("{\"signatures\":[1]}").is_err());

    let restore = cashu_encode_restore_request_body(&[blinded()]).unwrap();
    assert_eq!(restore, format!("{{\"outputs\":[{out}]}}"));
    let check = cashu_encode_checkstate_request_body(&["02aa".into()]).unwrap();
    assert_eq!(check, r#"{"Ys":["02aa"]}"#);
    let swap =
        cashu_encode_swap_request_body(&[proof("s", 4, StoredProofStatus::Unspent).proof], &[])
            .unwrap();
    assert!(swap.contains(r#""secret":"s""#) && !swap.contains("dleq"));
}

#[test]
fn fees_round_up_and_recovery_waits_grow_to_a_day() {
    let fees = HashMap::from([("a".to_string(), 100), ("b".to_string(), u64::MAX)]);
    let ids = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(cashu_compute_input_fee(&ids(&["a", "a", "zz"]), &fees), 1);
    assert_eq!(cashu_compute_input_fee(&ids(&["zz"]), &fees), 0);
    // A mint cannot charge more than the cap for one input.
    assert_eq!(cashu_compute_input_fee(&ids(&["b"]), &fees), 1_000);
    assert_eq!(cashu_fee_from_total_ppk(u128::MAX), u64::MAX);
    assert_eq!(
        cashu_fee_from_total_ppk(u128::from(u64::MAX) + 1),
        u64::MAX / 1_000 + 1
    );
    let waits: Vec<u64> = [0, 1, 2, 3, 11, 12, 13, u32::MAX]
        .into_iter()
        .map(cashu_swap_recovery_backoff_secs)
        .collect();
    assert_eq!(
        waits,
        vec![60, 60, 120, 240, 61_440, 86_400, 86_400, 86_400]
    );
}

#[test]
fn a_saved_wallet_loads_back_the_same() {
    let mut w = CashuWalletState::new();
    w.trust_mint(MINT);
    for (secret, status) in [
        ("a", StoredProofStatus::Unspent),
        ("b", StoredProofStatus::PendingClaim),
        ("c", StoredProofStatus::PendingSend),
        ("d", StoredProofStatus::Spent),
    ] {
        assert!(w.insert_proof(proof(secret, 4, status)));
    }
    for (id, direction, state) in [
        ("t1", CashuTxDirection::Received, CashuTxState::Confirmed),
        ("t2", CashuTxDirection::Sent, CashuTxState::PendingRecipient),
        ("t3", CashuTxDirection::Reclaimed, CashuTxState::Failed),
        (
            "t4",
            CashuTxDirection::Received,
            CashuTxState::PendingOffline,
        ),
    ] {
        w.record_transaction(tx(id, direction, state));
    }
    w.upsert_keysets(MINT, vec![keyset("00ab", 100, &[(1, "02aa"), (2, "02bb")])]);
    for (id, origin) in [
        ("s1", CashuSwapOrigin::Claim),
        ("s2", CashuSwapOrigin::OnlineSplit),
        ("s3", CashuSwapOrigin::Reclaim),
    ] {
        let mut i = intent(id);
        i.origin = origin;
        w.record_pending_swap(i);
    }
    assert_eq!(w.record_swap_recovery_failure("s1", 100), Some(160));
    assert_eq!(w.record_swap_recovery_failure("s1", 200), Some(320));
    assert_eq!(w.record_swap_recovery_failure("none", 200), None);
    let json = w.to_json().unwrap();
    let loaded = CashuWalletState::from_json(&json).unwrap();
    assert_eq!(loaded.snapshot(), w.snapshot());
    assert!(loaded.is_mint_trusted(MINT));
    assert!(w.complete_pending_swap("s1") && !w.complete_pending_swap("s1"));
    w.wipe();
    assert!(w.snapshot().proofs.is_empty());
}

#[test]
fn a_damaged_wallet_file_is_refused_rather_than_half_read() {
    assert!(CashuWalletState::from_json("{}").is_ok());
    for bad in [
        "{",
        "[]",
        r#"{"proofs":[1]}"#,
        r#"{"proofs":[{"status":"unspent","mint_url":"m"}]}"#,
        r#"{"proofs":[{"proof":{"id":"a","amount":1,"secret":"s","C":"c"},"mint_url":"m"}]}"#,
        r#"{"proofs":[{"proof":{"id":"a","amount":1,"secret":"s","C":"c"},"status":"spent"}]}"#,
        r#"{"transactions":[{"direction":"up"}]}"#,
        r#"{"transactions":[{"direction":"sent","state":"?"}]}"#,
        r#"{"transactions":[{"direction":"sent","state":"failed"}]}"#,
        r#"{"transactions":[{"direction":"sent","state":"failed","id":"t"}]}"#,
        r#"{"pending_swaps":[{"origin":"?"}]}"#,
        r#"{"pending_swaps":[{"origin":"claim"}]}"#,
        r#"{"pending_swaps":[{"origin":"claim","output_secrets":[{}]}]}"#,
    ] {
        assert!(CashuWalletState::from_json(bad).is_err(), "{bad}");
    }
    let sparse = r#"{
        "transactions":[{"direction":"sent","state":"failed","id":"t","amount":1}],
        "pending_swaps":[{"origin":"claim","id":"s"}],
        "cached_keysets":{"m":[1,{"id":"a"},{"id":"a","unit":"sat","keys":{"x":"y","1":"02"}}]}
    }"#;
    let w = CashuWalletState::from_json(sparse).unwrap();
    assert_eq!(w.snapshot().transactions[0].unit, "sat");
    assert_eq!(w.snapshot().cached_keysets["m"][0].keys.len(), 1);
}

#[test]
fn a_keyset_update_keeps_keys_the_mint_left_out() {
    let mut w = CashuWalletState::new();
    let mut first = keyset("00ab", 100, &[(1, "02aa")]);
    first.final_expiry = Some(9);
    w.upsert_keysets("https://MINT.example.com/", vec![first]);
    let mut second = keyset("00ab", 200, &[]);
    second.active = false;
    w.upsert_keysets(MINT, vec![second, keyset("00cd", 0, &[])]);
    let sets = &w.snapshot().cached_keysets[MINT];
    assert_eq!(sets.len(), 2);
    assert_eq!((sets[0].active, sets[0].input_fee_ppk), (false, 200));
    assert_eq!(sets[0].final_expiry, Some(9));
    assert_eq!(sets[0].keys, BTreeMap::from([(1, "02aa".to_string())]));
    assert_eq!(w.fee_ppk_map_for_mint(MINT)["00ab"], 200);
    assert!(w
        .fee_ppk_map_for_mint("https://other.example.com")
        .is_empty());
}

#[test]
fn old_history_is_trimmed_but_money_still_owed_back_is_not() {
    let mut w = CashuWalletState::new();
    let mut owed = tx(
        "owed",
        CashuTxDirection::Sent,
        CashuTxState::PendingRecipient,
    );
    owed.timestamp_secs = 0;
    w.record_transaction(owed);
    for i in 0..300 {
        let mut t = tx(
            &format!("t{i}"),
            CashuTxDirection::Received,
            CashuTxState::Confirmed,
        );
        t.timestamp_secs = 10 + i;
        w.record_transaction(t);
    }
    let kept = &w.snapshot().transactions;
    assert_eq!(kept.len(), 250);
    assert_eq!(kept[0].id, "t299");
    assert!(kept.iter().any(|t| t.id == "owed"));
    w.scrub_transaction_metadata_for_stealth();
    assert!(w.snapshot().transactions.is_empty());
    for i in 0..2_005 {
        w.record_claimed_input_id(format!("p{i}"));
    }
    w.record_claimed_input_id("p2004".into());
    let claimed = &w.snapshot().claimed_input_proof_ids;
    assert_eq!((claimed.len(), claimed[0].as_str()), (2_000, "p5"));
    assert!(
        w.untrusted_mint_urls_in(&[MINT.into(), format!("{MINT}/")])
            .len()
            == 1
    );
    w.trust_mint(MINT);
    assert!(w.untrust_mint(MINT) && !w.untrust_mint(MINT));
}
