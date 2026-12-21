//! Kani bounded model-checking proof harnesses for `bitchat-nostr`.
//!
//! Run locally with: `cargo kani -p bitchat-nostr`

use crate::nip44::{calc_padded_length, pad, unpad};
use crate::pow::calculate_difficulty;

/// Exhaustive proof over ALL valid NIP-44 v2 plaintext lengths `1..=65535`:
/// verifies exact compliance with the NIP-44 v2 padding specification and monotonicity.
#[kani::proof]
fn proof_nip44_calc_padded_length_spec() {
    let len: usize = kani::any();

    if len == 0 || len > 65_535 {
        assert!(calc_padded_length(len).is_err());
        return;
    }

    let padded = calc_padded_length(len).unwrap();
    assert!(padded >= 32);
    assert!(padded >= len);
    assert!(padded <= 65_536);

    if len <= 32 {
        assert_eq!(padded, 32);
    } else {
        let next_pow = (len - 1).next_power_of_two();
        // Exact NIP-44 v2 spec: next_power = 2^(floor(log2(unpadded_len - 1)) + 1)
        let expected_next_pow = if (len - 1).is_power_of_two() {
            (len - 1) * 2
        } else {
            next_pow
        };
        let chunk = if expected_next_pow <= 256 {
            32
        } else {
            expected_next_pow / 8
        };
        assert!(padded % chunk == 0);
        assert!(padded - len < chunk);
    }

    // Monotonicity: larger plaintext never gets a smaller padded length.
    if len < 65_535 {
        let padded_next = calc_padded_length(len + 1).unwrap();
        assert!(padded_next >= padded);
    }
}

#[kani::proof]
#[kani::unwind(38)]
fn proof_nip44_pad_unpad_roundtrip_and_nonzero_pad_rejection() {
    let msg: [u8; 4] = kani::any();

    let padded = pad(&msg).unwrap();
    assert_eq!(padded.len(), 34);
    let unpadded = unpad(&padded).unwrap();
    assert_eq!(unpadded.as_slice(), &msg);

    // Flipping any padding byte to non-zero MUST fail unpad.
    let mut tampered = padded;
    let flip_idx: usize = kani::any();
    kani::assume(flip_idx >= 2 + msg.len() && flip_idx < tampered.len());
    tampered[flip_idx] = 1;
    assert!(unpad(&tampered).is_err());
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_nip13_calculate_difficulty_bounds() {
    let raw: [u8; 8] = kani::any();
    let mut i = 0;
    while i < raw.len() {
        kani::assume(raw[i] < 128);
        i += 1;
    }
    let s = std::str::from_utf8(&raw).unwrap();
    let diff = calculate_difficulty(s);
    assert!(diff <= (raw.len() as u32) * 4);
}
