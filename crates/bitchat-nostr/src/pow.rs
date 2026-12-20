use crate::error::NostrError;
use crate::event::NostrEvent;

/// Count leading zero bits in a hexadecimal NIP-01 event ID per NIP-13.
pub fn calculate_difficulty(event_id_hex: &str) -> u32 {
    let mut bits = 0u32;
    for b in event_id_hex.bytes() {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return 0,
        };
        if nibble == 0 {
            bits += 4;
        } else {
            bits += (nibble.leading_zeros() - 4) as u32;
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

/// Return the committed target difficulty from `["nonce", value, target]`, if present and valid.
pub fn get_committed_difficulty(event: &NostrEvent) -> Option<u32> {
    for tag in &event.tags {
        if tag.len() >= 3 && tag[0] == "nonce" {
            if let Ok(target) = tag[2].parse::<u32>() {
                return Some(target);
            }
        }
    }
    None
}

/// Validate that an event satisfies `minimum_difficulty` per NIP-13:
/// - `minimum_difficulty == 0` always passes
/// - Otherwise requires a `nonce` tag, actual leading zero bits `>= minimum_difficulty`,
///   and if a committed target difficulty is declared, `committed >= minimum_difficulty`.
pub fn validate_difficulty(event: &NostrEvent, minimum_difficulty: u32) -> bool {
    if minimum_difficulty == 0 {
        return true;
    }
    if !has_nonce(event) {
        return false;
    }
    let actual = calculate_difficulty(&event.id);
    if actual < minimum_difficulty {
        return false;
    }
    if let Some(committed) = get_committed_difficulty(event) {
        if committed < minimum_difficulty {
            return false;
        }
    }
    true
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

    let mut candidate = event.clone();
    candidate
        .tags
        .retain(|t| !(t.first().is_some_and(|k| k == "nonce")));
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
