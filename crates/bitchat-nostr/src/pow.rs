use crate::error::NostrError;
use crate::event::NostrEvent;

/// Count leading zero bits in a 64-char hexadecimal NIP-01 event ID per NIP-13.
/// Returns `0` for malformed, non-64-char, or non-hex inputs (never exceeds 256).
pub fn calculate_difficulty(event_id_hex: &str) -> u32 {
    let bytes = event_id_hex.as_bytes();
    if bytes.len() != 64 {
        return 0;
    }
    // Validate EVERY byte is ASCII hex so malformed tails (e.g. "0000...zz") return 0.
    for &b in bytes {
        if !b.is_ascii_hexdigit() {
            return 0;
        }
    }
    let mut bits = 0u32;
    for &b in bytes {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return 0,
        };
        if nibble == 0 {
            bits += 4;
        } else {
            bits += nibble.leading_zeros() - 4;
            break;
        }
    }
    bits
}

/// Return true if the event includes a `["nonce", ...]` tag.
pub fn has_nonce(event: &NostrEvent) -> bool {
    event
        .tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == "nonce" && !t[1].is_empty())
}

/// Return the committed target difficulty (`1..=256`) from the first `["nonce", value, target]` tag.
/// Matches iOS: inspects only the first `nonce` tag with at least 3 elements; if its 3rd element
/// is not an integer in `1..=256`, returns `None` rather than falling through to later tags.
pub fn get_committed_difficulty(event: &NostrEvent) -> Option<u32> {
    let nonce_tag = event
        .tags
        .iter()
        .find(|t| t.len() >= 3 && t[0] == "nonce")?;
    if nonce_tag[1].is_empty() {
        return None;
    }
    let target = nonce_tag[2].parse::<u32>().ok()?;
    if (1..=256).contains(&target) {
        Some(target)
    } else {
        None
    }
}

/// Validate that an event satisfies `minimum_difficulty` per NIP-13:
/// - `minimum_difficulty == 0` always passes
/// - Otherwise requires a committed `["nonce", value, target]` tag with `target in 1..=256`,
///   `committed >= minimum_difficulty`, AND actual leading zero bits `>= committed`
///   (matching iOS `NostrProtocol.validatedPoWDifficulty`).
pub fn validate_difficulty(event: &NostrEvent, minimum_difficulty: u32) -> bool {
    if minimum_difficulty == 0 {
        return true;
    }
    let Some(committed) = get_committed_difficulty(event) else {
        return false;
    };
    if committed < minimum_difficulty {
        return false;
    }
    calculate_difficulty(&event.id) >= committed
}

/// Deterministic NIP-13 iteration budget for a target `difficulty` (matching Android
/// `NostrProtocol.createGeohashTextNote`):
/// `clamp(max(5 * 2^difficulty, 2_000_000), 2_000_000, i32::MAX)` (with `difficulty >= 30 => i32::MAX`).
pub const fn pow_iteration_budget(difficulty: u32) -> u64 {
    const MIN_BUDGET: u64 = 2_000_000;
    const MAX_BUDGET: u64 = i32::MAX as u64;
    if difficulty >= 30 {
        return MAX_BUDGET;
    }
    let scaled = (1u64 << difficulty).saturating_mul(5);
    if scaled < MIN_BUDGET {
        MIN_BUDGET
    } else if scaled > MAX_BUDGET {
        MAX_BUDGET
    } else {
        scaled
    }
}

/// Mine a Nostr event synchronously up to `max_iterations` to achieve `target_difficulty`
/// leading zero bits, updating or appending `["nonce", "<n>", "<target_difficulty>"]`.
pub fn mine_event(
    event: &NostrEvent,
    target_difficulty: u32,
    start_nonce: u64,
    max_iterations: u64,
) -> Result<Option<NostrEvent>, NostrError> {
    if target_difficulty == 0 {
        return Ok(Some(event.with_computed_event_id()?));
    }
    if target_difficulty > 256 {
        return Err(NostrError::InvalidEvent(
            "NIP-13 target difficulty exceeds 256 bits",
        ));
    }

    let mut candidate = event.clone();
    candidate
        .tags
        .retain(|t| t.first().is_none_or(|k| k != "nonce"));
    let target_str = target_difficulty.to_string();
    candidate
        .tags
        .push(vec!["nonce".to_string(), String::new(), target_str]);
    let nonce_idx = candidate.tags.len() - 1;

    for offset in 0..max_iterations {
        let nonce_val = start_nonce.wrapping_add(offset);
        candidate.tags[nonce_idx][1] = nonce_val.to_string();
        let id_hex = candidate.compute_event_id_hex()?;
        if calculate_difficulty(&id_hex) >= target_difficulty {
            candidate.id = id_hex;
            candidate.sig = None;
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}
