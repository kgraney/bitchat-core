/// Privacy-preserving PKCS#7-style block padding to normalize outer wire frame sizes.
pub const WIRE_BLOCK_SIZES: [usize; 8] = [256, 512, 768, 1024, 1280, 1536, 1792, 2048];

/// Legacy power-of-two block sizes used for Ed25519 signing preimages to remain
/// compatible with iOS 1.x, iOS 2.2+, and Android signers/verifiers.
pub const SIGNING_BLOCK_SIZES: [usize; 4] = [256, 512, 1024, 2048];

/// Optimal wire block size for an unpadded frame of `data_size` bytes.
///
/// The 256-byte stride guarantees `block_size - data_size` is always in `0..=255`
/// for all frames `<= 2048` bytes, so every frame hits an exact bucket boundary
/// with single-byte PKCS#7 padding.
pub const fn optimal_block_size(data_size: usize) -> usize {
    let mut i = 0;
    while i < WIRE_BLOCK_SIZES.len() {
        let block_size = WIRE_BLOCK_SIZES[i];
        if data_size <= block_size {
            return block_size;
        }
        i += 1;
    }
    data_size
}

/// Block size for the Ed25519 signing preimage (legacy rule).
pub const fn signing_block_size(data_size: usize) -> usize {
    let total_size = data_size.saturating_add(16);
    let mut i = 0;
    while i < SIGNING_BLOCK_SIZES.len() {
        let block_size = SIGNING_BLOCK_SIZES[i];
        if total_size <= block_size {
            return block_size;
        }
        i += 1;
    }
    data_size
}

/// Append PKCS#7-style padding in place to reach `target_size`.
///
/// No-ops if `data.len() >= target_size` or `target_size - data.len() > 255`.
pub fn pad_in_place(data: &mut Vec<u8>, target_size: usize) {
    let old_len = data.len();
    if old_len >= target_size {
        return;
    }
    let padding_needed = target_size - old_len;
    if padding_needed == 0 || padding_needed > 255 {
        return;
    }
    data.resize(target_size, padding_needed as u8);
}

/// Return a PKCS#7-padded copy of `data` at `target_size`.
pub fn pad(data: &[u8], target_size: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    pad_in_place(&mut out, target_size);
    out
}

/// Compute the unpadded length when valid PKCS#7 padding is present, or `None`
/// if `data` does not end in a valid PKCS#7 pad run.
pub fn unpadded_count(data: &[u8]) -> Option<usize> {
    let len = data.len();
    if len == 0 {
        return None;
    }
    let last = data[len - 1];
    let pad_len = last as usize;
    if pad_len == 0 || pad_len > len {
        return None;
    }
    let start = len - pad_len;
    if data[start..].iter().all(|&b| b == last) {
        Some(start)
    } else {
        None
    }
}

/// Remove valid PKCS#7 padding from `data`, returning `data` unchanged if invalid.
pub fn unpad(data: &[u8]) -> Vec<u8> {
    match unpadded_count(data) {
        Some(start) => data[..start].to_vec(),
        None => data.to_vec(),
    }
}
