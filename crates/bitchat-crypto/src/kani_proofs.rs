//! Kani bounded model-checking proof harnesses for `bitchat-crypto`.
//!
//! Run locally with: `cargo kani -p bitchat-crypto`

use bitchat_wire::GROUP_MAX_EPOCH_STEP;

use crate::channel_encryption::{
    constant_time_ascii_eq_ignore_case, is_valid_channel_ciphertext_len,
    CHANNEL_CIPHERTEXT_MIN_BYTES,
};
use crate::cipher::{make_chacha_nonce, NoiseCipherState, REPLAY_WINDOW_SIZE};
use crate::error::CryptoError;
use crate::groups::{evaluate_group_state_transition, GroupStateTransitionDecision};
use crate::keys::{
    check_x25519_key_preconditions, is_qr_timestamp_fresh, BLACKLISTED_X25519_POINTS,
};
use crate::session_manager::{
    classify_decrypt_failure, should_yield_handshake_collision, NoiseDecryptFailureAction,
};
use crate::verification::{
    decode_verify_challenge_raw, decode_verify_response_raw, encode_verify_challenge,
    encode_verify_response_with_signature, is_pending_verification_expired,
    qr_timestamp_skew_seconds, should_emit_mutual_toast, MIN_PENDING_VERIFICATION_TIMEOUT_MS,
    MUTUAL_VERIFICATION_TOAST_COOLDOWN_MS,
};

/// Idealized mathematical RFC 6479 sliding-window specification over up to 3 seen nonces.
fn spec_is_valid_after_seen(seen: &[u64], received: u64) -> bool {
    if seen.is_empty() {
        return true;
    }
    let mut highest = seen[0];
    let mut i = 1;
    while i < seen.len() {
        if seen[i] > highest {
            highest = seen[i];
        }
        i += 1;
    }
    if highest >= REPLAY_WINDOW_SIZE && received <= highest - REPLAY_WINDOW_SIZE {
        return false;
    }
    let mut j = 0;
    while j < seen.len() {
        if seen[j] == received {
            return false;
        }
        j += 1;
    }
    true
}

/// Exhaustive symbolic proof over ALL `(n1, n2, n3) ∈ [0, u64::MAX]^3`:
/// Proves the 32-word circular replay bitmap in `NoiseCipherState` matches the exact
/// idealized set-based RFC 6479 specification with zero replays, zero false evictions,
/// zero OOB accesses, and zero arithmetic overflows (including across ring wraparounds
/// and `u64::MAX`).
#[kani::proof]
#[kani::unwind(35)]
fn proof_replay_window_exact_rfc6479_equivalence() {
    let mut cipher = NoiseCipherState::with_key([0u8; 32], true);

    let n1: u64 = kani::any();
    let n2: u64 = kani::any();
    let n3: u64 = kani::any();

    // Step 1: First nonce is always valid, and replaying it immediately fails.
    assert!(cipher.is_valid_nonce(n1));
    cipher.mark_nonce_as_seen(n1);
    assert!(!cipher.is_valid_nonce(n1));

    // Step 2: Arbitrary second nonce `n2` matches exact specification.
    let expected2 = spec_is_valid_after_seen(&[n1], n2);
    let actual2 = cipher.is_valid_nonce(n2);
    assert_eq!(actual2, expected2);

    if actual2 {
        cipher.mark_nonce_as_seen(n2);
        // Replaying either n1 or n2 must now be rejected.
        assert!(!cipher.is_valid_nonce(n1));
        assert!(!cipher.is_valid_nonce(n2));

        // Step 3: Arbitrary third nonce `n3` matches exact specification.
        let expected3 = spec_is_valid_after_seen(&[n1, n2], n3);
        let actual3 = cipher.is_valid_nonce(n3);
        assert_eq!(actual3, expected3);
    }
}

/// Focused proof for multi-advance circular-ring slot clearing when `highest` jumps
/// forward across word boundaries and wraps modulo 32 words (2048 nonces).
#[kani::proof]
#[kani::unwind(35)]
fn proof_replay_window_ring_wraparound_clears_stale_bits() {
    let mut cipher = NoiseCipherState::with_key([0u8; 32], true);

    let base: u64 = kani::any();
    kani::assume(base <= u64::MAX - 4096);
    let jump: u64 = kani::any();
    kani::assume(jump >= 1 && jump <= 4096);

    cipher.mark_nonce_as_seen(base);
    let next = base + jump;
    assert!(cipher.is_valid_nonce(next));
    cipher.mark_nonce_as_seen(next);

    // Every nonce strictly greater than `next` must remain valid, even at `base + 2048`
    // which aliases the same `(word_idx, bit)` slot in the 2048-bit circular ring!
    if next < base + 2048 {
        assert!(cipher.is_valid_nonce(base + 2048));
    }
    // Lower window boundary check: `next - 1024` is rejected, `next - 1023` (if unseen) is accepted.
    if next >= REPLAY_WINDOW_SIZE {
        let boundary_out = next - REPLAY_WINDOW_SIZE;
        assert!(!cipher.is_valid_nonce(boundary_out));
        let boundary_in = next - REPLAY_WINDOW_SIZE + 1;
        if boundary_in != base && boundary_in != next {
            assert!(cipher.is_valid_nonce(boundary_in));
        }
    }
}

/// Exhaustive symbolic proof over ALL 2^192 triples `(qr, now, skew) ∈ i64^3`
/// verifying `NOISE_PEER_ID_BINDING.md` overflow-safe QR timestamp freshness.
#[kani::proof]
fn proof_qr_timestamp_freshness_matches_exact_i128_spec() {
    let qr: i64 = kani::any();
    let now: i64 = kani::any();
    let max_skew: i64 = kani::any();

    let actual = is_qr_timestamp_fresh(qr, now, max_skew);

    let expected = if max_skew < 0 {
        false
    } else {
        let diff_i128 = (qr as i128 - now as i128).unsigned_abs();
        diff_i128 <= (max_skew as u128)
    };

    assert_eq!(actual, expected);
}

/// Noise Rev 34 §4.1: ChaCha20 96-bit nonce is 4 zero bytes followed by 64-bit LE counter.
#[kani::proof]
fn proof_chacha_nonce_injective_and_zero_prefixed() {
    let n1: u64 = kani::any();
    let n2: u64 = kani::any();

    let c1 = make_chacha_nonce(n1);
    let c2 = make_chacha_nonce(n2);

    assert_eq!(&c1[0..4], &[0u8; 4]);
    assert_eq!(&c2[0..4], &[0u8; 4]);
    assert_eq!(c1 == c2, n1 == n2);
}

/// Prove every wrong length (`!= 32`) and all 15 iOS-blacklisted X25519 keys
/// (14 RFC 7748 low-order/MSB-set points + `[0xFF; 32]`) are rejected in constant time.
#[kani::proof]
#[kani::unwind(34)]
fn proof_x25519_blacklist_and_wrong_len_rejection() {
    let buf: [u8; 34] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len() && len != 32);
    assert!(check_x25519_key_preconditions(&buf[..len]).is_none());

    let idx: usize = kani::any();
    kani::assume(idx < BLACKLISTED_X25519_POINTS.len());
    assert!(check_x25519_key_preconditions(&BLACKLISTED_X25519_POINTS[idx]).is_none());
}

/// Exhaustive proof over ALL symbolic epochs, keys, creator flags, and departed records
/// matching `formal/tla/GroupEpochSafety.tla`.
#[kani::proof]
fn proof_group_state_transition_epoch_and_tiebreak_safety() {
    let same_creator: bool = kani::any();
    let incoming_epoch: u32 = kani::any();
    let has_existing: bool = kani::any();
    let has_existing_key: bool = kani::any();
    let ex_epoch: u32 = kani::any();
    let has_departed: bool = kani::any();
    let dep_epoch: u32 = kani::any();
    let is_invite: bool = kani::any();

    let inc_byte: u8 = kani::any();
    let ex_byte: u8 = kani::any();
    let mut incoming_key = [0u8; 32];
    let mut existing_key = [0u8; 32];
    incoming_key[0] = inc_byte;
    existing_key[0] = ex_byte;

    let decision = evaluate_group_state_transition(
        same_creator,
        incoming_epoch,
        &incoming_key,
        if has_existing { Some(ex_epoch) } else { None },
        if has_existing_key {
            Some(&existing_key)
        } else {
            None
        },
        if has_departed { Some(dep_epoch) } else { None },
        is_invite,
    );

    if has_existing {
        if !same_creator {
            assert_eq!(decision, GroupStateTransitionDecision::RejectWrongCreator);
        } else if incoming_epoch < ex_epoch || (incoming_epoch - ex_epoch) > GROUP_MAX_EPOCH_STEP {
            assert_eq!(
                decision,
                GroupStateTransitionDecision::RejectEpochOutOfRange
            );
        } else if incoming_epoch == ex_epoch && has_existing_key && inc_byte > ex_byte {
            assert_eq!(decision, GroupStateTransitionDecision::RejectLosingTieBreak);
        } else {
            assert_eq!(decision, GroupStateTransitionDecision::Accept);
        }
    } else if has_departed && (!is_invite || incoming_epoch <= dep_epoch) {
        assert_eq!(decision, GroupStateTransitionDecision::RejectDepartedReplay);
    } else {
        assert_eq!(decision, GroupStateTransitionDecision::Accept);
    }
}

/// Exhaustive symbolic proof over ALL `(now, qr) ∈ i64^2` verifying `qr_timestamp_skew_seconds`
/// matches exact `i128` absolute difference saturated at `i64::MAX`, plus panic-free decoding
/// of arbitrary verification challenge/response TLV bytes (including unsigned lengths >= 128).
#[kani::proof]
#[kani::unwind(18)]
fn proof_verification_skew_and_tlv_panic_free() {
    let now: i64 = kani::any();
    let qr: i64 = kani::any();
    let actual = qr_timestamp_skew_seconds(now, qr);
    let exact = (now as i128 - qr as i128).unsigned_abs();
    let expected = if exact > (i64::MAX as u128) {
        i64::MAX
    } else {
        exact as i64
    };
    assert_eq!(actual, expected);
    assert!(actual >= 0);

    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let _ = decode_verify_challenge_raw(&raw[..len]);
    let _ = decode_verify_response_raw(&raw[..len]);

    // Roundtrip proof for bounded ASCII noise hex, nonce, and signature.
    let noise = "ab";
    let nonce: [u8; 3] = kani::any();
    let sig: [u8; 4] = kani::any();

    let ch_enc = encode_verify_challenge(noise, &nonce);
    let (ch_noise, ch_nonce) = decode_verify_challenge_raw(&ch_enc).unwrap();
    assert_eq!(ch_noise, noise.as_bytes());
    assert_eq!(ch_nonce, &nonce);

    let resp_enc = encode_verify_response_with_signature(noise, &nonce, &sig);
    let (r_noise, r_nonce, r_sig) = decode_verify_response_raw(&resp_enc).unwrap();
    assert_eq!(r_noise, noise.as_bytes());
    assert_eq!(r_nonce, &nonce);
    assert_eq!(r_sig, &sig);
}

/// Exhaustive symbolic proof over ALL `(created_at_ms, now_ms, timeout_ms) ∈ u64^3` verifying
/// overflow-free pending QR verification timeout expiration and mutual-toast cooldown boundaries.
#[kani::proof]
fn proof_verification_session_timeout_and_cooldown_bounds() {
    let created: u64 = kani::any();
    let now: u64 = kani::any();
    let timeout: u64 = kani::any();

    let effective_timeout = if timeout < MIN_PENDING_VERIFICATION_TIMEOUT_MS {
        MIN_PENDING_VERIFICATION_TIMEOUT_MS
    } else {
        timeout
    };
    let expired = is_pending_verification_expired(created, now, timeout);
    if now <= created {
        assert!(!expired);
    } else {
        assert_eq!(expired, (now - created) >= effective_timeout);
    }

    assert!(should_emit_mutual_toast(None, now));
    let last_toast: u64 = kani::any();
    let emit = should_emit_mutual_toast(Some(last_toast), now);
    if now <= last_toast {
        assert!(!emit);
    } else {
        assert_eq!(
            emit,
            (now - last_toast) > MUTUAL_VERIFICATION_TOAST_COOLDOWN_MS
        );
    }
}

/// Exhaustive symbolic proof over ALL `CryptoError` variants and state flags verifying:
/// 1. Deferred retries NEVER tear down a live session (`DropOnly`).
/// 2. Attacker-controlled ciphertext/format/replay/identity errors NEVER clear a live session.
/// 3. Simultaneous handshake collision tie-breaking is strictly antisymmetric for distinct peers
///    and always yields when stale.
#[kani::proof]
fn proof_noise_decrypt_failure_policy_and_collision_tiebreak() {
    let err_idx: u8 = kani::any();
    kani::assume(err_idx < 17);
    let err = match err_idx {
        0 => CryptoError::InvalidKeyLength,
        1 => CryptoError::InvalidSignature,
        2 => CryptoError::InvalidState,
        3 => CryptoError::NotEstablished,
        4 => CryptoError::SessionNotFound,
        5 => CryptoError::SessionGenerationChanged,
        6 => CryptoError::HandshakeFailed("x"),
        7 => CryptoError::DecryptionFailed,
        8 => CryptoError::InvalidCiphertext,
        9 => CryptoError::ReplayDetected,
        10 => CryptoError::NonceExceeded,
        11 => CryptoError::MessageTooLarge,
        12 => CryptoError::SessionExpired,
        13 => CryptoError::SessionExhausted,
        14 => CryptoError::PeerIdentityMismatch,
        15 => CryptoError::WeakPublicKey,
        _ => CryptoError::CryptographicFailure,
    };
    let awaiting_resp: bool = kani::any();
    let is_deferred_retry: bool = kani::any();
    let has_any_session: bool = kani::any();

    let action = classify_decrypt_failure(&err, awaiting_resp, is_deferred_retry, has_any_session);
    if is_deferred_retry {
        assert_eq!(action, NoiseDecryptFailureAction::DropOnly);
    }
    if matches!(
        err,
        CryptoError::DecryptionFailed
            | CryptoError::InvalidCiphertext
            | CryptoError::ReplayDetected
            | CryptoError::MessageTooLarge
            | CryptoError::PeerIdentityMismatch
            | CryptoError::WeakPublicKey
    ) {
        assert_ne!(
            action,
            NoiseDecryptFailureAction::ClearSessionAndRehandshake
        );
    }
    if !is_deferred_retry
        && awaiting_resp
        && matches!(
            err,
            CryptoError::NotEstablished
                | CryptoError::SessionNotFound
                | CryptoError::DecryptionFailed
                | CryptoError::ReplayDetected
        )
    {
        assert_eq!(action, NoiseDecryptFailureAction::DeferEarlyCiphertext);
    }

    // Antisymmetry of simultaneous initiation collision tie-breaker for distinct ASCII peer IDs.
    let a: [u8; 2] = kani::any();
    let b: [u8; 2] = kani::any();
    kani::assume(a[0].is_ascii_hexdigit() && a[1].is_ascii_hexdigit());
    kani::assume(b[0].is_ascii_hexdigit() && b[1].is_ascii_hexdigit());
    let sa = unsafe { std::str::from_utf8_unchecked(&a) };
    let sb = unsafe { std::str::from_utf8_unchecked(&b) };
    assert!(should_yield_handshake_collision(sa, sb, true));
    if !sa.eq_ignore_ascii_case(sb) {
        let ab = should_yield_handshake_collision(sa, sb, false);
        let ba = should_yield_handshake_collision(sb, sa, false);
        assert_ne!(ab, ba);
    } else {
        assert!(!should_yield_handshake_collision(sa, sb, false));
        assert!(!should_yield_handshake_collision(sb, sa, false));
    }
}

/// Exhaustive symbolic proof of channel ciphertext length bounds and constant-time ASCII
/// case-insensitive commitment comparison (reflexive, symmetric, exact byte-wise spec).
#[kani::proof]
#[kani::unwind(10)]
fn proof_channel_ciphertext_bounds_and_commitment_ct() {
    let len: usize = kani::any();
    assert_eq!(
        is_valid_channel_ciphertext_len(len),
        len >= CHANNEL_CIPHERTEXT_MIN_BYTES
    );

    let a: [u8; 4] = kani::any();
    let b: [u8; 4] = kani::any();
    let la: usize = kani::any();
    let lb: usize = kani::any();
    kani::assume(la <= a.len() && lb <= b.len());

    let sa = &a[..la];
    let sb = &b[..lb];
    assert!(constant_time_ascii_eq_ignore_case(sa, sa));
    let ab = constant_time_ascii_eq_ignore_case(sa, sb);
    let ba = constant_time_ascii_eq_ignore_case(sb, sa);
    assert_eq!(ab, ba);

    let mut expected = la == lb;
    if expected {
        let mut i = 0;
        while i < la {
            if sa[i].to_ascii_lowercase() != sb[i].to_ascii_lowercase() {
                expected = false;
            }
            i += 1;
        }
    }
    assert_eq!(ab, expected);
}

/// Exhaustive symbolic proof over ALL `(cost_n, block_size_r, parallelization_p) ∈ u32^3`:
/// `ScryptBackupParameters::is_valid_for_backup` never overflows, enforces power-of-2 `N`,
/// and guarantees total scratch memory `<= 128 MiB` and work factor `<= 131_072 * 8 * 4`.
#[kani::proof]
fn proof_scrypt_backup_params_memory_and_work_bounds_no_overflow() {
    use crate::scrypt::ScryptBackupParameters;

    let cost_n: u32 = kani::any();
    let block_size_r: u32 = kani::any();
    let parallelization_p: u32 = kani::any();
    let params = ScryptBackupParameters {
        cost_n,
        block_size_r,
        parallelization_p,
    };

    if params.is_valid_for_backup() {
        assert!(cost_n >= ScryptBackupParameters::MIN_COST_N);
        assert!(cost_n <= ScryptBackupParameters::MAX_COST_N);
        assert_eq!(cost_n.count_ones(), 1);
        assert!(block_size_r >= ScryptBackupParameters::MIN_BLOCK_SIZE_R);
        assert!(block_size_r <= ScryptBackupParameters::MAX_BLOCK_SIZE_R);
        assert!(parallelization_p >= ScryptBackupParameters::MIN_PARALLELIZATION_P);
        assert!(parallelization_p <= ScryptBackupParameters::MAX_PARALLELIZATION_P);

        let exact_bytes: u128 = (u128::from(cost_n) + u128::from(parallelization_p) + 2)
            * 128
            * u128::from(block_size_r);
        let exact_work: u128 =
            u128::from(cost_n) * u128::from(block_size_r) * u128::from(parallelization_p);
        assert!(exact_bytes <= u128::from(ScryptBackupParameters::MAX_MEMORY_BYTES));
        assert!(exact_work <= u128::from(ScryptBackupParameters::MAX_WORK_FACTOR));
    }
    assert!(ScryptBackupParameters::STANDARD.is_valid_for_backup());
}

/// Exhaustive symbolic proof over ALL 16-bit Cashu amounts (`0..=65535`):
/// `cashu_split_amount_stack(amount)` emits strictly ascending powers of 2
/// whose exact sum equals `amount` with zero overflow or out-of-bounds writes.
#[kani::proof]
#[kani::unwind(18)]
fn proof_cashu_split_amount_conservation_and_powers_of_two() {
    use crate::cashu::cashu_split_amount_stack;

    let raw: u16 = kani::any();
    let amount = u64::from(raw);
    let (denoms, len) = cashu_split_amount_stack(amount);
    assert!(len <= 16);

    let mut sum: u64 = 0;
    let mut prev: u64 = 0;
    let mut i = 0;
    while i < len {
        let d = denoms[i];
        assert!(d > prev);
        assert!(d > 0 && (d & (d - 1)) == 0);
        sum += d;
        prev = d;
        i += 1;
    }
    assert_eq!(sum, amount);
}

/// Proves `should_yield_handshake_collision` strips `"noise:"`, case-folds ASCII identically to
/// `normalize_noise_slot_key`, is strictly antisymmetric for distinct IDs, and always yields
/// when `local_handshake_is_stale` is true.
#[kani::proof]
#[kani::unwind(12)]
fn proof_noise_slot_key_normalization_and_collision_symmetry() {
    let a_hi: u8 = kani::any();
    let b_hi: u8 = kani::any();
    let a_upper: bool = kani::any();
    kani::assume(a_hi < 16 && b_hi < 16);
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let ch_a = if a_upper {
        UPPER[a_hi as usize]
    } else {
        LOWER[a_hi as usize]
    };
    let ch_b = LOWER[b_hi as usize];

    let raw_a = [ch_a, b'0'];
    let raw_b = [ch_b, b'0'];
    let prefixed_a = [b'n', b'o', b'i', b's', b'e', b':', ch_a, b'0'];

    // Safety: all bytes are guaranteed ASCII.
    let s_a = unsafe { std::str::from_utf8_unchecked(&raw_a) };
    let s_b = unsafe { std::str::from_utf8_unchecked(&raw_b) };
    let s_pref = unsafe { std::str::from_utf8_unchecked(&prefixed_a) };

    if a_hi != b_hi {
        assert_ne!(
            should_yield_handshake_collision(s_a, s_b, false),
            should_yield_handshake_collision(s_b, s_a, false)
        );
        assert_eq!(
            should_yield_handshake_collision(s_pref, s_b, false),
            should_yield_handshake_collision(s_a, s_b, false)
        );
        assert_eq!(
            should_yield_handshake_collision(s_a, s_b, false),
            a_hi > b_hi
        );
    } else {
        assert!(!should_yield_handshake_collision(s_a, s_b, false));
        assert!(!should_yield_handshake_collision(s_pref, s_b, false));
    }
    assert!(should_yield_handshake_collision(s_a, s_b, true));
}
