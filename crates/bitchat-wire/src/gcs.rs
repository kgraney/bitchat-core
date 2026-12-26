use sha2::{Digest, Sha256};

/// Maximum Golomb-Rice parameter `P` accepted from the wire (FPR ~= 1 / 2^P).
pub const GCS_MAX_P: u8 = 32;

/// Output of building a Golomb-Coded Set filter for gossip sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcsFilterParams {
    pub p: u8,
    pub m: u32,
    pub data: Vec<u8>,
    /// Number of leading input IDs represented in `data` (may be `< ids.len()`
    /// if the byte budget required trimming the tail).
    pub included_count: usize,
}

/// Derive Golomb-Rice parameter `P` from target false-positive rate (~1 / 2^P).
pub fn derive_p(target_fpr: f64) -> u8 {
    // Match IEEE minNum / Swift `max(0.000001, min(0.25, targetFpr))`: NaN -> 0.25 -> P = 2.
    let f = if target_fpr.is_nan() {
        0.25
    } else {
        target_fpr.clamp(0.000_001, 0.25)
    };
    let p = (1.0 / f).log2().ceil() as u8;
    p.clamp(1, GCS_MAX_P)
}

/// Estimate max elements that fit in `size_bytes` bytes (approx `P + 2` bits/element).
pub fn estimate_max_elements(size_bytes: usize, p: u8) -> usize {
    let bits = (size_bytes.saturating_mul(8)).max(8);
    let per = ((p as usize) + 2).max(3);
    (bits / per).max(1)
}

/// Hash a packet ID into a 63-bit non-negative integer matching iOS & Android (`SHA-256[0..8]` BE `& 0x7fff...`).
pub fn hash64(id: &[u8]) -> u64 {
    let digest = Sha256::digest(id);
    let raw = u64::from_be_bytes(digest[0..8].try_into().unwrap());
    raw & 0x7fff_ffff_ffff_ffff
}

/// Map a 64-bit hash into `[1, m)` (remapping `0 -> 1` so all deltas are `>= 1`).
pub const fn bucket_for_hash64(h: u64, m: u32) -> u64 {
    let modulo = if m == 0 { 1 } else { m as u64 };
    if modulo <= 1 {
        return 0;
    }
    let r = h % modulo;
    if r == 0 {
        1
    } else {
        r
    }
}

/// Map a packet ID directly into its GCS bucket `[1, m)`.
pub fn bucket(id: &[u8], m: u32) -> u64 {
    bucket_for_hash64(hash64(id), m)
}

fn hash_range(count: usize, p: u8) -> u32 {
    if count == 0 {
        return 1;
    }
    if p >= 64 {
        return u32::MAX;
    }
    let multiplier = 1u64 << (p as u32);
    match (count as u64).checked_mul(multiplier) {
        None => u32::MAX,
        Some(0) => 1,
        Some(prod) if prod > u32::MAX as u64 => u32::MAX,
        Some(prod) => prod as u32,
    }
}

/// Build a Golomb-Coded Set filter over `ids` (in priority order), trimming from
/// the tail if needed so the encoded bitstream fits within `max_bytes`.
pub fn build_filter(ids: &[&[u8]], max_bytes: usize, target_fpr: f64) -> GcsFilterParams {
    let p = derive_p(target_fpr);
    if ids.is_empty() {
        return GcsFilterParams {
            p,
            m: 1,
            data: Vec::new(),
            included_count: 0,
        };
    }

    let cap = estimate_max_elements(max_bytes, p);
    let initial_count = ids.len().min(cap);
    let m = hash_range(initial_count, p).max(1);

    let all_mapped: Vec<u64> = ids[..initial_count]
        .iter()
        .map(|id| bucket_for_hash64(hash64(id), m))
        .collect();

    let mut count = initial_count;
    loop {
        let mut scratch = all_mapped[..count].to_vec();
        crate::compact_sort_unstable_by(&mut scratch, u64::cmp);
        let normalized = normalize_sorted(&scratch, m as u64);
        let encoded = if normalized.is_empty() {
            Vec::new()
        } else {
            encode_sorted(&normalized, p)
        };

        if encoded.len() <= max_bytes {
            let included = if encoded.is_empty() { 0 } else { count };
            return GcsFilterParams {
                p,
                m,
                data: encoded,
                included_count: included,
            };
        }

        if count <= 1 {
            return GcsFilterParams {
                p,
                m,
                data: Vec::new(),
                included_count: 0,
            };
        }
        count = ((count * 9) / 10).max(1);
    }
}

fn normalize_sorted(sorted: &[u64], modulo: u64) -> Vec<u64> {
    if modulo <= 1 || sorted.is_empty() {
        return Vec::new();
    }
    let max_val = modulo - 1;
    let mut out = Vec::with_capacity(sorted.len());
    let mut last = 0u64;
    for &raw in sorted {
        let v = raw.min(max_val);
        if v > last {
            out.push(v);
            last = v;
        }
    }
    out
}

fn encode_sorted(sorted: &[u64], p: u8) -> Vec<u8> {
    let mut writer = BitWriter::new();
    let p_u32 = p as u32;
    let rem_mask: u64 = if p >= 64 {
        u64::MAX
    } else {
        (1u64 << p_u32) - 1
    };

    let mut prev = 0u64;
    for &v in sorted {
        let delta = v - prev;
        prev = v;
        let x_minus_1 = delta - 1;
        let q = x_minus_1 >> p_u32;
        let r = x_minus_1 & rem_mask;
        writer.write_ones(q);
        writer.write_bit(0);
        writer.write_bits(r, p as usize);
    }
    writer.finish()
}

/// Decode a GCS Golomb-Rice bitstream back into sorted bucket values in `[1, m)`.
///
/// Out-of-range parameters (`p == 0 || p > 32 || m <= 1 || data.is_empty()`) return an empty Vec.
pub fn decode_to_sorted_set(p: u8, m: u32, data: &[u8]) -> Vec<u64> {
    if p == 0 || p > GCS_MAX_P || m <= 1 || data.is_empty() {
        return Vec::new();
    }

    let mut reader = BitReader::new(data);
    let mut values = Vec::new();
    let mut running = 0u64;
    let limit = m as u64;
    let p_usize = p as usize;
    let p_u32 = p as u32;

    loop {
        // Read unary quotient q: count 1-bits until terminating 0-bit.
        let mut q = 0u64;
        loop {
            match reader.read_bit() {
                Some(1) => {
                    q = q.saturating_add(1);
                }
                Some(0) => break,
                _ => return values,
            }
        }

        // Read p-bit remainder r.
        let Some(r) = reader.read_bits(p_usize) else {
            return values;
        };

        let max_q = u64::MAX >> p_u32;
        if q > max_q {
            break;
        }
        let shifted = q << p_u32;
        let Some(delta) = shifted.checked_add(r).and_then(|v| v.checked_add(1)) else {
            break;
        };
        let Some(next) = running.checked_add(delta) else {
            break;
        };
        running = next;
        if running >= limit {
            break;
        }
        values.push(running);
    }

    values
}

/// Binary search membership check against a decoded sorted GCS value set.
pub fn contains(sorted_values: &[u64], candidate: u64) -> bool {
    sorted_values.binary_search(&candidate).is_ok()
}

/// Convenience check: whether `id` hits the decoded sorted GCS value set under modulus `m`.
pub fn contains_id(sorted_values: &[u64], m: u32, id: &[u8]) -> bool {
    if m <= 1 {
        return false;
    }
    contains(sorted_values, bucket(id, m))
}

struct BitWriter {
    out: Vec<u8>,
    cur: u8,
    bits_in_cur: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            cur: 0,
            bits_in_cur: 0,
        }
    }

    fn write_bit(&mut self, bit: u8) {
        self.cur = (self.cur << 1) | (bit & 1);
        self.bits_in_cur += 1;
        if self.bits_in_cur == 8 {
            self.out.push(self.cur);
            self.cur = 0;
            self.bits_in_cur = 0;
        }
    }

    fn write_ones(&mut self, count: u64) {
        for _ in 0..count {
            self.write_bit(1);
        }
    }

    fn write_bits(&mut self, value: u64, count: usize) {
        for i in (0..count).rev() {
            self.write_bit(((value >> i) & 1) as u8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_in_cur > 0 {
            self.out.push(self.cur << (8 - self.bits_in_cur));
        }
        self.out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_idx: usize,
    bit_offset: u8, // 0..8, MSB-first
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_idx: 0,
            bit_offset: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u8> {
        if self.byte_idx >= self.data.len() {
            return None;
        }
        let bit = (self.data[self.byte_idx] >> (7 - self.bit_offset)) & 1;
        self.bit_offset += 1;
        if self.bit_offset == 8 {
            self.bit_offset = 0;
            self.byte_idx += 1;
        }
        Some(bit)
    }

    fn read_bits(&mut self, count: usize) -> Option<u64> {
        let mut acc = 0u64;
        for _ in 0..count {
            let bit = self.read_bit()?;
            acc = (acc << 1) | (bit as u64);
        }
        Some(acc)
    }
}
