use crate::error::NostrError;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const MAX_HRP_LEN: usize = 83;

/// Strict BIP-173 Bech32 encoding supporting Nostr extended payloads (no 90-char Bitcoin cap).
pub fn encode(hrp: &str, data: &[u8]) -> Result<String, NostrError> {
    if hrp.is_empty() || hrp.len() > MAX_HRP_LEN {
        return Err(NostrError::InvalidBech32("HRP length must be 1..=83"));
    }
    let mut hrp_lower = Vec::with_capacity(hrp.len());
    for &b in hrp.as_bytes() {
        if !(33..=126).contains(&b) {
            return Err(NostrError::InvalidBech32(
                "HRP contains invalid ASCII character",
            ));
        }
        hrp_lower.push(b.to_ascii_lowercase());
    }

    let values = convert_bits_8_to_5(data);
    let checksum = create_checksum(&hrp_lower, &values);

    let mut out = String::with_capacity(hrp_lower.len() + 1 + values.len() + 6);
    for &b in &hrp_lower {
        out.push(b as char);
    }
    out.push('1');
    for &v in &values {
        out.push(CHARSET[v as usize] as char);
    }
    for &c in &checksum {
        out.push(CHARSET[c as usize] as char);
    }
    Ok(out)
}

/// Strict BIP-173 Bech32 decoding with canonical zero-padding validation:
/// - Rejects empty or >83-char HRPs
/// - Rejects mixed case
/// - Rejects invalid checksums
/// - Rejects nonzero discarded trailing bits and residual whole 5-bit symbols
/// - Permits Nostr extended payloads beyond Bitcoin's 90-char limit
pub fn decode(input: &str) -> Result<(String, Vec<u8>), NostrError> {
    let bytes = input.as_bytes();
    let mut has_lower = false;
    let mut has_upper = false;
    for &b in bytes {
        if !(33..=126).contains(&b) {
            return Err(NostrError::InvalidBech32(
                "character outside printable ASCII",
            ));
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(NostrError::InvalidBech32("mixed case"));
    }

    let Some(sep) = bytes.iter().rposition(|&b| b == b'1') else {
        return Err(NostrError::InvalidBech32("missing separator"));
    };
    if sep == 0 || sep > MAX_HRP_LEN {
        return Err(NostrError::InvalidBech32("HRP length must be 1..=83"));
    }
    let data_part = &bytes[sep + 1..];
    if data_part.len() < 6 {
        return Err(NostrError::InvalidBech32("data part shorter than checksum"));
    }

    let hrp_lower: Vec<u8> = bytes[..sep]
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let mut values = Vec::with_capacity(data_part.len());
    for &b in data_part {
        let lc = b.to_ascii_lowercase();
        let Some(idx) = decode_char(lc) else {
            return Err(NostrError::InvalidBech32("invalid bech32 data character"));
        };
        values.push(idx);
    }

    if !verify_checksum(&hrp_lower, &values) {
        return Err(NostrError::InvalidBech32("invalid checksum"));
    }

    let payload_5bit = &values[..values.len() - 6];
    let decoded_bytes = convert_bits_5_to_8_strict(payload_5bit)?;
    let hrp = String::from_utf8(hrp_lower).map_err(|_| NostrError::InvalidUtf8)?;
    Ok((hrp, decoded_bytes))
}

pub fn encode_npub(pubkey_32: &[u8]) -> Result<String, NostrError> {
    if pubkey_32.len() != 32 {
        return Err(NostrError::InvalidPublicKey);
    }
    encode("npub", pubkey_32)
}

pub fn decode_npub(npub: &str) -> Result<[u8; 32], NostrError> {
    let (hrp, bytes) = decode(npub)?;
    if hrp != "npub" || bytes.len() != 32 {
        return Err(NostrError::InvalidPublicKey);
    }
    bytes.try_into().map_err(|_| NostrError::InvalidPublicKey)
}

pub fn encode_nsec(privkey_32: &[u8]) -> Result<String, NostrError> {
    if privkey_32.len() != 32 {
        return Err(NostrError::InvalidPrivateKey);
    }
    encode("nsec", privkey_32)
}

pub fn decode_nsec(nsec: &str) -> Result<[u8; 32], NostrError> {
    let (hrp, bytes) = decode(nsec)?;
    if hrp != "nsec" || bytes.len() != 32 {
        return Err(NostrError::InvalidPrivateKey);
    }
    bytes.try_into().map_err(|_| NostrError::InvalidPrivateKey)
}

fn decode_char(b: u8) -> Option<u8> {
    CHARSET.iter().position(|&c| c == b).map(|i| i as u8)
}

fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    for &b in data {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 0x1F) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 0x1F) as u8);
    }
    out
}

fn convert_bits_5_to_8_strict(data: &[u8]) -> Result<Vec<u8>, NostrError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((data.len() * 5) / 8);
    for &v in data {
        if v >= 32 {
            return Err(NostrError::InvalidBech32("5-bit value out of range"));
        }
        acc = (acc << 5) | (v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    // Strict BIP-173 canonical padding:
    // - At most 4 leftover zero bits (bits >= 5 implies a superfluous whole 5-bit symbol!)
    // - Leftover bits must all be zero.
    if bits >= 5 {
        return Err(NostrError::InvalidBech32(
            "residual whole 5-bit padding symbol",
        ));
    }
    let mask = (1u32 << bits) - 1;
    if (acc & mask) != 0 {
        return Err(NostrError::InvalidBech32("nonzero discarded padding bits"));
    }
    Ok(out)
}

fn polymod_step(chk: &mut u32, v: u8) {
    let top = *chk >> 25;
    *chk = ((*chk & 0x01ff_ffff) << 5) ^ (v as u32);
    if (top & 1) != 0 {
        *chk ^= 0x3b6a_57b2;
    }
    if (top & 2) != 0 {
        *chk ^= 0x2650_8e6d;
    }
    if (top & 4) != 0 {
        *chk ^= 0x1ea1_19fa;
    }
    if (top & 8) != 0 {
        *chk ^= 0x3d42_33dd;
    }
    if (top & 16) != 0 {
        *chk ^= 0x2a14_62b3;
    }
}

fn hrp_polymod(hrp: &[u8]) -> u32 {
    let mut chk = 1u32;
    for &b in hrp {
        polymod_step(&mut chk, b >> 5);
    }
    polymod_step(&mut chk, 0);
    for &b in hrp {
        polymod_step(&mut chk, b & 31);
    }
    chk
}

fn create_checksum(hrp: &[u8], values: &[u8]) -> [u8; 6] {
    let mut chk = hrp_polymod(hrp);
    for &v in values {
        polymod_step(&mut chk, v);
    }
    for _ in 0..6 {
        polymod_step(&mut chk, 0);
    }
    let polymod = chk ^ 1;
    [
        ((polymod >> 25) & 31) as u8,
        ((polymod >> 20) & 31) as u8,
        ((polymod >> 15) & 31) as u8,
        ((polymod >> 10) & 31) as u8,
        ((polymod >> 5) & 31) as u8,
        (polymod & 31) as u8,
    ]
}

fn verify_checksum(hrp: &[u8], values: &[u8]) -> bool {
    let mut chk = hrp_polymod(hrp);
    for &v in values {
        polymod_step(&mut chk, v);
    }
    chk == 1
}
