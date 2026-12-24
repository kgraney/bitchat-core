//! Pure-Rust RFC 7914 `scrypt` key derivation function with explicit zeroization
//! and DoS-hardened parameter bounds matching iOS `ScryptKDF.swift` and `IdentityRecoveryKit.swift`.

use zeroize::Zeroize;

use crate::channel_encryption::pbkdf2_hmac_sha256;

/// Production and backup DoS-bounding parameters for `scrypt` (RFC 7914).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptBackupParameters {
    pub cost_n: u32,
    pub block_size_r: u32,
    pub parallelization_p: u32,
}

impl ScryptBackupParameters {
    /// Default production parameters: `N = 32,768 (2^15), r = 8, p = 1` (~32 MiB).
    pub const STANDARD: Self = Self {
        cost_n: 32_768,
        block_size_r: 8,
        parallelization_p: 1,
    };

    pub const MIN_COST_N: u32 = 1_024;
    pub const MAX_COST_N: u32 = 131_072;
    pub const MIN_BLOCK_SIZE_R: u32 = 8;
    pub const MAX_BLOCK_SIZE_R: u32 = 32;
    pub const MIN_PARALLELIZATION_P: u32 = 1;
    pub const MAX_PARALLELIZATION_P: u32 = 16;
    pub const MAX_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
    pub const MAX_WORK_FACTOR: u64 = 131_072 * 8 * 4;

    /// Returns `true` iff `(N, r, p)` satisfies all BitChat backup bounds:
    /// - `N ∈ [1024, 131072]` and power of 2
    /// - `r ∈ [8, 32]`, `p ∈ [1, 16]`
    /// - scratch memory `(N + p + 2) * 128 * r <= 128 MiB`
    /// - work factor `N * r * p <= 131_072 * 8 * 4`
    pub const fn is_valid_for_backup(self) -> bool {
        if self.cost_n < Self::MIN_COST_N
            || self.cost_n > Self::MAX_COST_N
            || (self.cost_n & (self.cost_n - 1)) != 0
            || self.block_size_r < Self::MIN_BLOCK_SIZE_R
            || self.block_size_r > Self::MAX_BLOCK_SIZE_R
            || self.parallelization_p < Self::MIN_PARALLELIZATION_P
            || self.parallelization_p > Self::MAX_PARALLELIZATION_P
        {
            return false;
        }
        let block_bytes = (self.block_size_r as u64) * 128;
        let Some(v_bytes) = (self.cost_n as u64).checked_mul(block_bytes) else {
            return false;
        };
        let Some(b_bytes) = (self.parallelization_p as u64).checked_mul(block_bytes) else {
            return false;
        };
        let Some(xy_bytes) = block_bytes.checked_mul(2) else {
            return false;
        };
        let Some(vb_bytes) = v_bytes.checked_add(b_bytes) else {
            return false;
        };
        let Some(total_bytes) = vb_bytes.checked_add(xy_bytes) else {
            return false;
        };
        let Some(nr) = (self.cost_n as u64).checked_mul(self.block_size_r as u64) else {
            return false;
        };
        let Some(work) = nr.checked_mul(self.parallelization_p as u64) else {
            return false;
        };
        total_bytes <= Self::MAX_MEMORY_BYTES && work <= Self::MAX_WORK_FACTOR
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScryptError {
    #[error("invalid scrypt parameters")]
    InvalidParameters,
    #[error("invalid scrypt output length")]
    InvalidOutputLength,
}

/// RFC 7914 `scrypt(P, S, N, r, p, dkLen)` writing into `output`.
///
/// Enforces RFC 7914 validity (`N > 1` power of 2, `r >= 1`, `p >= 1`, `r * p < 2^30`,
/// scratch memory `<= 128 MiB`, and `1 <= output.len() <= 256`).
pub fn scrypt_derive_key(
    password: &[u8],
    salt: &[u8],
    cost_n: u32,
    block_size_r: u32,
    parallelization_p: u32,
    output: &mut [u8],
) -> Result<(), ScryptError> {
    if output.is_empty() || output.len() > 256 {
        return Err(ScryptError::InvalidOutputLength);
    }
    if cost_n < 2 || (cost_n & (cost_n - 1)) != 0 || block_size_r == 0 || parallelization_p == 0 {
        return Err(ScryptError::InvalidParameters);
    }
    let rp = (block_size_r as u64)
        .checked_mul(parallelization_p as u64)
        .ok_or(ScryptError::InvalidParameters)?;
    if rp >= (1u64 << 30) {
        return Err(ScryptError::InvalidParameters);
    }
    let block_bytes = (block_size_r as u64)
        .checked_mul(128)
        .ok_or(ScryptError::InvalidParameters)?;
    let v_bytes = (cost_n as u64)
        .checked_mul(block_bytes)
        .ok_or(ScryptError::InvalidParameters)?;
    let b_bytes = (parallelization_p as u64)
        .checked_mul(block_bytes)
        .ok_or(ScryptError::InvalidParameters)?;
    let xy_bytes = block_bytes
        .checked_mul(2)
        .ok_or(ScryptError::InvalidParameters)?;
    let total_bytes = v_bytes
        .checked_add(b_bytes)
        .and_then(|s| s.checked_add(xy_bytes))
        .ok_or(ScryptError::InvalidParameters)?;
    if total_bytes > ScryptBackupParameters::MAX_MEMORY_BYTES {
        return Err(ScryptError::InvalidParameters);
    }

    let r = block_size_r as usize;
    let p = parallelization_p as usize;
    let n = cost_n as usize;
    let mf_len = 128 * r;
    let mf_words = 32 * r;

    let mut b_buf = vec![0u8; p * mf_len];
    pbkdf2_hmac_sha256(password, salt, 1, &mut b_buf);

    let mut v_buf = vec![0u32; n * mf_words];
    let mut xy_buf = vec![0u32; 2 * mf_words];

    for block_idx in 0..p {
        let start = block_idx * mf_len;
        let slice = &mut b_buf[start..start + mf_len];
        ro_mix(slice, r, n, &mut v_buf, &mut xy_buf);
    }

    pbkdf2_hmac_sha256(password, &b_buf, 1, output);

    b_buf.zeroize();
    v_buf.zeroize();
    xy_buf.zeroize();
    Ok(())
}

/// RFC 7914 §3: Salsa20/8 Core over 16 little-endian 32-bit words.
#[inline]
fn salsa20_8_core(b: &mut [u32; 16]) {
    let mut x = *b;
    for _ in 0..4 {
        // Column rounds
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        // Row rounds
        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
    for i in 0..16 {
        b[i] = b[i].wrapping_add(x[i]);
    }
    x.zeroize();
}

/// RFC 7914 §4: `scryptBlockMix` reading `input` (`32 * r` words) into `output` (`32 * r` words).
#[inline]
fn block_mix(input: &[u32], output: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    let last_offset = (2 * r - 1) * 16;
    x.copy_from_slice(&input[last_offset..last_offset + 16]);

    for i in 0..(2 * r) {
        let in_off = i * 16;
        for k in 0..16 {
            x[k] ^= input[in_off + k];
        }
        salsa20_8_core(&mut x);
        let out_block = if (i & 1) == 0 { i / 2 } else { r + i / 2 };
        let out_off = out_block * 16;
        output[out_off..out_off + 16].copy_from_slice(&x);
    }
    x.zeroize();
}

/// RFC 7914 §5: `scryptROMix` in-place over `block` (`128 * r` bytes).
fn ro_mix(block: &mut [u8], r: usize, n: usize, v: &mut [u32], xy: &mut [u32]) {
    let words = 32 * r;
    let (x, y) = xy.split_at_mut(words);

    for (dst, chunk) in x.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *dst = u32::from_le_bytes(*chunk);
    }

    for i in 0..n {
        let v_off = i * words;
        v[v_off..v_off + words].copy_from_slice(x);
        block_mix(x, y, r);
        x.copy_from_slice(y);
    }

    let mask = n - 1;
    let j_word_idx = (2 * r - 1) * 16;
    for _ in 0..n {
        let j = (x[j_word_idx] as usize) & mask;
        let v_off = j * words;
        for k in 0..words {
            x[k] ^= v[v_off + k];
        }
        block_mix(x, y, r);
        x.copy_from_slice(y);
    }

    for (src, chunk) in x.iter().zip(block.as_chunks_mut::<4>().0.iter_mut()) {
        *chunk = src.to_le_bytes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7914_official_test_vectors_match_byte_for_byte() {
        // RFC 7914 §12 Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        let mut out1 = [0u8; 64];
        scrypt_derive_key(b"", b"", 16, 1, 1, &mut out1).unwrap();
        assert_eq!(
            hex::encode(out1),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        // RFC 7914 §12 Vector 2: P="password", S="NaCl", N=1024, r=8, p=16, dkLen=64
        let mut out2 = [0u8; 64];
        scrypt_derive_key(b"password", b"NaCl", 1024, 8, 16, &mut out2).unwrap();
        assert_eq!(
            hex::encode(out2),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
             2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );

        // RFC 7914 §12 Vector 3: P="pleaseletmein", S="SodiumChloride", N=16384, r=8, p=1, dkLen=64
        let mut out3 = [0u8; 64];
        scrypt_derive_key(b"pleaseletmein", b"SodiumChloride", 16_384, 8, 1, &mut out3).unwrap();
        assert_eq!(
            hex::encode(out3),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2\
             d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn backup_parameter_bounds_reject_weak_non_pow2_and_dos_configs() {
        assert!(ScryptBackupParameters::STANDARD.is_valid_for_backup());
        assert!(ScryptBackupParameters {
            cost_n: 1_024,
            block_size_r: 8,
            parallelization_p: 1,
        }
        .is_valid_for_backup());
        // Too weak N
        assert!(!ScryptBackupParameters {
            cost_n: 512,
            block_size_r: 8,
            parallelization_p: 1,
        }
        .is_valid_for_backup());
        // Non-power-of-2 N
        assert!(!ScryptBackupParameters {
            cost_n: 3_000,
            block_size_r: 8,
            parallelization_p: 1,
        }
        .is_valid_for_backup());
        // Exceeds 128 MiB cap (N=131072, r=8 -> 128 MiB for V alone + B + XY > 128 MiB)
        assert!(!ScryptBackupParameters {
            cost_n: 131_072,
            block_size_r: 8,
            parallelization_p: 1,
        }
        .is_valid_for_backup());
        // Exceeds work factor
        assert!(!ScryptBackupParameters {
            cost_n: 65_536,
            block_size_r: 16,
            parallelization_p: 8,
        }
        .is_valid_for_backup());

        let mut out = [0u8; 32];
        assert_eq!(
            scrypt_derive_key(b"pw", b"salt", 0, 8, 1, &mut out),
            Err(ScryptError::InvalidParameters)
        );
        assert_eq!(
            scrypt_derive_key(b"pw", b"salt", 12, 8, 1, &mut out),
            Err(ScryptError::InvalidParameters)
        );
        assert_eq!(
            scrypt_derive_key(b"pw", b"salt", 16, 1, 1, &mut []),
            Err(ScryptError::InvalidOutputLength)
        );
    }
}
