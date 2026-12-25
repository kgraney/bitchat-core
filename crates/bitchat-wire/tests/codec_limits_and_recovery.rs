//! Our own tokens must decode, and junk or idle transfers must not cost good data.

use bitchat_wire::*;

fn frag(id: u8, index: u16, total: u16, n: usize) -> FragmentPayload {
    FragmentPayload {
        fragment_id: [id; 8],
        index,
        total,
        original_type: 0x22,
        data: vec![id; n],
    }
}

#[test]
fn idle_streams_make_room_for_an_active_one() {
    let mut r = FragmentReassembler::android_compat();
    // Stranger: abandoned streams fill the 4 MiB budget. Never completed.
    let mut now = 1_000u64;
    let mut filled = 0;
    'o: for s in 1..=20u8 {
        for i in 0..200u16 {
            if r.insert_scoped([s; 8], frag(s, i, 2000, 1200), true, false, now)
                .is_err()
            {
                break 'o;
            }
            filled += 1;
        }
    }
    assert!(filled > 3000, "filled {filled}");
    // Every one of those streams is now idle well past the 5 s idle rule.
    now += 10_000;
    let mut failed_at = None;
    for i in 0..400u16 {
        if let Err(e) = r.insert_scoped(
            [0xee; 8],
            frag(0xee, i, 400, 1200),
            true,
            false,
            now + u64::from(i),
        ) {
            failed_at = Some((i, format!("{e:?}")));
            break;
        }
    }
    assert_eq!(
        failed_at, None,
        "honest transfer rejected while only idle streams hold the budget"
    );
}

fn token(n: usize, dleq: bool) -> CashuToken {
    CashuToken {
        mint_url: "https://mint.example.com".into(),
        unit: "sat".into(),
        memo: None,
        proofs: (0..n)
            .map(|i| CashuProof {
                id: "009a1f293253e41e".into(),
                amount: 1,
                secret: format!("{i:064x}"),
                c: format!("02{:064x}", i + 1),
                dleq: dleq.then(|| CashuDleq {
                    e: "11".repeat(32),
                    s: "22".repeat(32),
                    r: Some("33".repeat(32)),
                }),
            })
            .collect(),
    }
}

#[test]
fn cashu_v4_roundtrip_at_proof_cap() {
    let s = cashu_encode_v4_token(&token(256, true)).unwrap();
    assert!(
        cashu_decode_full_tokens(&s).is_ok(),
        "own V4 token of {} chars rejected",
        s.len()
    );
}

#[test]
fn cashu_v3_roundtrip_at_proof_cap() {
    let s = cashu_encode_v3_token(&token(256, false)).unwrap();
    assert!(
        cashu_decode_full_tokens(&s).is_ok(),
        "own V3 token of {} chars rejected",
        s.len()
    );
}

#[test]
fn private_media_id_full_and_short_ids_converge() {
    let (a, b) = ([0x11u8; 32], [0x22u8; 32]);
    let f = "voice_0011223344556677.m4a";
    assert_eq!(
        private_media_stable_id(&hex::encode(a), &hex::encode(b), f),
        private_media_stable_id(&short_peer_id_hex(&a), &short_peer_id_hex(&b), f)
    );
}

#[test]
fn resync_skips_an_invalid_header_in_junk() {
    let good = encode(
        &BitchatPacket {
            version: 1,
            packet_type: 2,
            sender_id: vec![0x11; 8],
            recipient_id: None,
            timestamp: 10_000,
            payload: b"hi".to_vec(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        false,
    )
    .unwrap();
    // junk, then a "header" with the compressed flag and payload length 0
    let mut buf = vec![0x00, 1, 0x22, 7];
    buf.extend_from_slice(&[0; 8]);
    buf.push(0x04);
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&good);
    let mut a = NotificationStreamAssembler::new();
    assert_eq!(a.append_chunk(&buf, 1), vec![good]);
}
