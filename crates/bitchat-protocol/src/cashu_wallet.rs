//! Sans-I/O Cashu Pocket Wallet state machine and NUT-02/03/07/09 mint JSON codecs.
//!
//! Matches iOS `CashuMintClient.swift`, `CashuWalletModels.swift`, `CashuWalletStore.swift`,
//! and `CashuWalletStore+SwapAndPersistence.swift`:
//! - Strict mint URL validation (HTTPS, or `.onion` HTTP when Tor is enabled)
//! - NUT-02 keyset ID cryptographic commitment verification on `/v1/keys/{id}` responses
//! - Privacy-preserving `/v1/swap` encoder that unconditionally strips `dleq` / blinding factor `r`
//! - Fail-closed NUT-07 `/v1/checkstate` normalization (filters to requested `Y`s, collapses any
//!   conflicting duplicate state to `Pending`)
//! - Strict HTTP rejection classification (only 400/422 with detail are definitive rejections;
//!   never 403/404/408/429/451/5xx)
//! - Exact subset coin selection (greedy power-of-2 + bounded 2048-entry DP fallback) and
//!   fee-aware minimal cover selection
//! - Durable pre-swap journal (`PendingSwapIntent`), exponential recovery backoff (`60s`..`24h`),
//!   trusted-mint allowlist, reclaimable-preserving ledger trim (`max 250`), Stealth metadata
//!   scrub (keeps proofs & balances), and full Panic Wipe.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitchat_wire::{
    canonical_mint_url, cashu_verify_keyset_id_commitment, CashuBlindSignature,
    CashuBlindedMessage, CashuProof, CASHU_MAX_INPUT_FEE_PPK,
};
use serde::Serialize;
use url::Url;

pub const CASHU_WALLET_SNAPSHOT_VERSION: u32 = 1;
pub const CASHU_WALLET_MAX_TRANSACTIONS: usize = 250;
pub const CASHU_WALLET_MIN_PROTECTED_RECENT_TXS: usize = 20;
pub const CASHU_WALLET_MAX_CLAIMED_INPUT_IDS: usize = 2_000;
pub const CASHU_WALLET_DP_TARGET_CAP: usize = 2_048;
pub const CASHU_SWAP_BACKOFF_BASE_SECS: u64 = 60;
pub const CASHU_SWAP_BACKOFF_MAX_SECS: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CashuMintCodecError {
    #[error("invalid or disallowed mint URL")]
    InvalidMintUrl,
    #[error("malformed mint JSON payload")]
    MalformedJson,
    #[error("mint keyset fee exceeds 1,000,000 ppk cap")]
    FeeOutOfRange,
    #[error("keyset ID failed NUT-02 cryptographic commitment verification")]
    KeysetCommitmentMismatch,
    #[error("missing required field in mint response")]
    MissingField,
}

// ---------------------------------------------------------------------------
// Mint HTTP URL Validation & NUT-02 / 03 / 07 / 09 JSON Codecs
// ---------------------------------------------------------------------------

/// Validates and canonicalizes a Cashu mint base URL.
/// Allows `https://` for any non-empty host, or `http://*.onion`. Onion hosts of either scheme need
/// `tor_enabled`: without Tor the name would be sent to ordinary DNS and could never resolve.
pub fn cashu_validated_mint_base_url(
    raw: &str,
    tor_enabled: bool,
) -> Result<String, CashuMintCodecError> {
    let canonical = canonical_mint_url(raw);
    let parsed = Url::parse(&canonical).map_err(|_| CashuMintCodecError::InvalidMintUrl)?;
    let Some(host) = parsed.host_str() else {
        return Err(CashuMintCodecError::InvalidMintUrl);
    };
    if host.is_empty()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port() == Some(0)
    {
        return Err(CashuMintCodecError::InvalidMintUrl);
    }
    let host_lower = host.to_ascii_lowercase();
    let trimmed_host = if let Some(stripped) = host_lower.strip_suffix('.') {
        if stripped.is_empty() || stripped.ends_with('.') {
            return Err(CashuMintCodecError::InvalidMintUrl);
        }
        stripped
    } else {
        host_lower.as_str()
    };
    if trimmed_host == "onion" || trimmed_host == ".onion" {
        return Err(CashuMintCodecError::InvalidMintUrl);
    }
    let is_onion = trimmed_host.ends_with(".onion");
    if is_onion {
        let valid_onion = trimmed_host.len() > 6
            && !trimmed_host.starts_with('.')
            && trimmed_host.split('.').all(|l| !l.is_empty());
        if !valid_onion {
            return Err(CashuMintCodecError::InvalidMintUrl);
        }
    }
    match parsed.scheme() {
        "https" if tor_enabled || !is_onion => Ok(canonical),
        "http" if tor_enabled && is_onion => Ok(canonical),
        _ => Err(CashuMintCodecError::InvalidMintUrl),
    }
}

/// Cached keyset metadata and optional denomination public keys (`amount -> compressed 33B hex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuKeysetInfo {
    pub id: String,
    pub unit: String,
    pub active: bool,
    pub input_fee_ppk: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_expiry: Option<u64>,
    pub keys: BTreeMap<u64, String>,
}

/// NUT-07 proof spendability state returned by `POST /v1/checkstate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CashuProofState {
    Unspent,
    Pending,
    Spent,
}

/// Fail-closed merger for duplicate `Y` entries in a `/v1/checkstate` response:
/// identical states preserve the value; any conflicting states collapse to `Pending` so proofs
/// are never silently treated as `Spent` or falsely treated as `Unspent`.
pub const fn cashu_merge_check_state(a: CashuProofState, b: CashuProofState) -> CashuProofState {
    match (a, b) {
        (CashuProofState::Unspent, CashuProofState::Unspent) => CashuProofState::Unspent,
        (CashuProofState::Spent, CashuProofState::Spent) => CashuProofState::Spent,
        _ => CashuProofState::Pending,
    }
}

/// Parses `GET /v1/keysets` response, rejecting any keyset whose `input_fee_ppk > 1_000_000`.
pub fn cashu_parse_keysets_response(
    json: &str,
) -> Result<Vec<CashuKeysetInfo>, CashuMintCodecError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
    let arr = root
        .get("keysets")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
        let id = obj
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MissingField)?
            .trim();
        let unit = obj
            .get("unit")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MissingField)?
            .trim();
        let active = obj
            .get("active")
            .and_then(|x| x.as_bool())
            .ok_or(CashuMintCodecError::MissingField)?;
        let fee = match obj.get("input_fee_ppk") {
            None | Some(serde_json::Value::Null) => 0,
            Some(val) => match val.as_u64() {
                Some(v) => v,
                None if val.is_number() => return Err(CashuMintCodecError::FeeOutOfRange),
                None => return Err(CashuMintCodecError::MalformedJson),
            },
        };
        if fee > CASHU_MAX_INPUT_FEE_PPK {
            return Err(CashuMintCodecError::FeeOutOfRange);
        }
        if id.is_empty() || unit.is_empty() {
            return Err(CashuMintCodecError::MissingField);
        }
        out.push(CashuKeysetInfo {
            id: id.to_string(),
            unit: unit.to_ascii_lowercase(),
            active,
            input_fee_ppk: fee,
            final_expiry: obj.get("final_expiry").and_then(|x| x.as_u64()),
            keys: BTreeMap::new(),
        });
    }
    Ok(out)
}

/// Parses `GET /v1/keys/{keyset_id}` (or `/v1/keys`) and verifies NUT-02 v1/v2 keyset ID
/// cryptographic commitments against the returned denomination public keys.
pub fn cashu_parse_keys_response(
    json: &str,
    expected_input_fee_ppk: u64,
    expected_final_expiry: Option<u64>,
) -> Result<Vec<CashuKeysetInfo>, CashuMintCodecError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
    let arr = root
        .get("keysets")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
        let id = obj
            .get("id")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MissingField)?
            .trim()
            .to_string();
        let unit = obj
            .get("unit")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MissingField)?
            .trim()
            .to_ascii_lowercase();
        let active = obj.get("active").and_then(|x| x.as_bool()).unwrap_or(true);
        let fee = match obj.get("input_fee_ppk") {
            None | Some(serde_json::Value::Null) => expected_input_fee_ppk,
            Some(val) => match val.as_u64() {
                Some(v) => v,
                None if val.is_number() => return Err(CashuMintCodecError::FeeOutOfRange),
                None => return Err(CashuMintCodecError::MalformedJson),
            },
        };
        if fee > CASHU_MAX_INPUT_FEE_PPK {
            return Err(CashuMintCodecError::FeeOutOfRange);
        }
        let expiry = obj
            .get("final_expiry")
            .and_then(|x| x.as_u64())
            .or(expected_final_expiry);
        let keys_obj = obj
            .get("keys")
            .and_then(|x| x.as_object())
            .ok_or(CashuMintCodecError::MalformedJson)?;
        let mut num_keys = BTreeMap::new();
        let mut pairs = Vec::with_capacity(keys_obj.len());
        for (amt_str, pub_val) in keys_obj {
            let amt: u64 = amt_str
                .parse()
                .map_err(|_| CashuMintCodecError::MalformedJson)?;
            let pub_hex = pub_val.as_str().ok_or(CashuMintCodecError::MalformedJson)?;
            // Mints publish keys up to 2^63. Every one is part of the keyset ID commitment, including
            // denominations above what this wallet sends.
            if amt == 0 {
                return Err(CashuMintCodecError::MalformedJson);
            }
            let pk_lower = pub_hex.trim().to_ascii_lowercase();
            num_keys.insert(amt, pk_lower.clone());
            pairs.push((amt, pk_lower));
        }
        if !cashu_verify_keyset_id_commitment(&id, &pairs, &unit, fee, expiry) {
            return Err(CashuMintCodecError::KeysetCommitmentMismatch);
        }
        out.push(CashuKeysetInfo {
            id,
            unit,
            active,
            input_fee_ppk: fee,
            final_expiry: expiry,
            keys: num_keys,
        });
    }
    Ok(out)
}

/// Encodes `POST /v1/swap` JSON request body, **unconditionally stripping `dleq` (including
/// blinding factor `r`)** from every input proof so the mint cannot link redemption to issuance.
pub fn cashu_encode_swap_request_body(
    inputs: &[CashuProof],
    outputs: &[CashuBlindedMessage],
) -> Result<String, CashuMintCodecError> {
    #[derive(Serialize)]
    struct StrippedInput<'a> {
        id: &'a str,
        amount: u64,
        secret: &'a str,
        #[serde(rename = "C")]
        c: &'a str,
    }
    #[derive(Serialize)]
    struct SwapRequest<'a> {
        inputs: Vec<StrippedInput<'a>>,
        outputs: &'a [CashuBlindedMessage],
    }

    let stripped: Vec<StrippedInput<'_>> = inputs
        .iter()
        .map(|p| StrippedInput {
            id: &p.id,
            amount: p.amount,
            secret: &p.secret,
            c: &p.c,
        })
        .collect();
    serde_json::to_string(&SwapRequest {
        inputs: stripped,
        outputs,
    })
    .map_err(|_| CashuMintCodecError::MalformedJson)
}

/// Parses `POST /v1/swap` JSON response into `Vec<CashuBlindSignature>`.
pub fn cashu_parse_swap_response(
    json: &str,
) -> Result<Vec<CashuBlindSignature>, CashuMintCodecError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
    let arr = root
        .get("signatures")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    arr.iter()
        .map(|v| CashuBlindSignature::from_json_value(v).ok_or(CashuMintCodecError::MalformedJson))
        .collect()
}

/// Encodes `POST /v1/checkstate` JSON request body (`{"Ys": [...]}`).
pub fn cashu_encode_checkstate_request_body(ys: &[String]) -> Result<String, CashuMintCodecError> {
    #[derive(Serialize)]
    struct CheckStateReq<'a> {
        #[serde(rename = "Ys")]
        ys: &'a [String],
    }
    serde_json::to_string(&CheckStateReq { ys }).map_err(|_| CashuMintCodecError::MalformedJson)
}

/// Parses `POST /v1/checkstate` response, filtering strictly to `requested_ys` and collapsing
/// any duplicate conflicting entries fail-closed to `CashuProofState::Pending`.
pub fn cashu_parse_and_normalize_checkstates(
    json: &str,
    requested_ys: &[String],
) -> Result<BTreeMap<String, CashuProofState>, CashuMintCodecError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
    let arr = root
        .get("states")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    let allowed: HashSet<String> = requested_ys
        .iter()
        .map(|y| y.trim().to_ascii_lowercase())
        .collect();

    let mut out: BTreeMap<String, CashuProofState> = BTreeMap::new();
    for entry in arr {
        let obj = entry
            .as_object()
            .ok_or(CashuMintCodecError::MalformedJson)?;
        let y_lower = obj
            .get("Y")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MalformedJson)?
            .trim()
            .to_ascii_lowercase();
        if !allowed.contains(&y_lower) {
            continue;
        }
        let state_str = obj
            .get("state")
            .and_then(|x| x.as_str())
            .ok_or(CashuMintCodecError::MalformedJson)?;
        let state = match state_str.trim().to_ascii_uppercase().as_str() {
            "UNSPENT" => CashuProofState::Unspent,
            "SPENT" => CashuProofState::Spent,
            _ => CashuProofState::Pending,
        };
        out.entry(y_lower)
            .and_modify(|existing| *existing = cashu_merge_check_state(*existing, state))
            .or_insert(state);
    }
    Ok(out)
}

/// Encodes `POST /v1/restore` JSON request body (`{"outputs": [...]}`).
pub fn cashu_encode_restore_request_body(
    outputs: &[CashuBlindedMessage],
) -> Result<String, CashuMintCodecError> {
    #[derive(Serialize)]
    struct RestoreReq<'a> {
        outputs: &'a [CashuBlindedMessage],
    }
    serde_json::to_string(&RestoreReq { outputs }).map_err(|_| CashuMintCodecError::MalformedJson)
}

/// Parses `POST /v1/restore` response into matched `(outputs, signatures)` vectors.
pub fn cashu_parse_restore_response(
    json: &str,
) -> Result<(Vec<CashuBlindedMessage>, Vec<CashuBlindSignature>), CashuMintCodecError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
    let outputs_arr = root
        .get("outputs")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    let sigs_arr = root
        .get("signatures")
        .and_then(|x| x.as_array())
        .ok_or(CashuMintCodecError::MalformedJson)?;
    if outputs_arr.len() != sigs_arr.len() {
        return Err(CashuMintCodecError::MalformedJson);
    }
    let outputs = outputs_arr
        .iter()
        .map(|v| CashuBlindedMessage::from_json_value(v).ok_or(CashuMintCodecError::MalformedJson))
        .collect::<Result<Vec<_>, _>>()?;
    let sigs = sigs_arr
        .iter()
        .map(|v| CashuBlindSignature::from_json_value(v).ok_or(CashuMintCodecError::MalformedJson))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((outputs, sigs))
}

/// Classifies whether a mint HTTP error is a definitive cryptographic/protocol rejection
/// (so local pending state may be rolled back safely) vs. a transient/proxy/rate-limit failure.
///
/// Strictly matches iOS `CashuMintClient.isDefinitiveMintRejection`:
/// ONLY HTTP `400` or `422` carrying a non-empty mint error detail are definitive rejections.
/// NEVER treats `403`, `404`, `408`, `429`, `451`, or `5xx` as definitive rejections!
pub fn cashu_is_definitive_mint_rejection(http_status: u16, detail: Option<&str>) -> bool {
    matches!(http_status, 400 | 422) && detail.is_some_and(|d| !d.trim_ascii().is_empty())
}

// ---------------------------------------------------------------------------
// Fee Calculation, Exact & Fee-Aware Coin Selection, Recovery Backoff
// ---------------------------------------------------------------------------

/// Computes NUT-02 ceiling fee in base units from aggregate `total_ppk`: `ceil(total_ppk / 1000)`.
/// Completely overflow-safe using `u128` arithmetic.
pub const fn cashu_fee_from_total_ppk(total_ppk: u128) -> u64 {
    if total_ppk == 0 {
        return 0;
    }
    if total_ppk <= u64::MAX as u128 {
        return ((total_ppk as u64) - 1) / 1000 + 1;
    }
    let units = (total_ppk - 1) / 1000 + 1;
    if units > u64::MAX as u128 {
        u64::MAX
    } else {
        units as u64
    }
}

/// Computes total NUT-02 input fee across `keyset_ids` given a fee lookup map (`keyset_id -> ppk`).
pub fn cashu_compute_input_fee(
    keyset_ids: &[String],
    fee_ppk_by_keyset: &HashMap<String, u64>,
) -> u64 {
    let mut total_ppk: u128 = 0;
    for id in keyset_ids {
        let trimmed = id.trim();
        let ppk = fee_ppk_by_keyset
            .get(trimmed)
            .or_else(|| fee_ppk_by_keyset.get(&trimmed.to_ascii_lowercase()))
            .or_else(|| {
                fee_ppk_by_keyset
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case(trimmed))
                    .map(|(_, v)| v)
            })
            .copied()
            .unwrap_or(0)
            .min(CASHU_MAX_INPUT_FEE_PPK);
        total_ppk = total_ppk.saturating_add(u128::from(ppk));
    }
    cashu_fee_from_total_ppk(total_ppk)
}

/// Finds an exact subset of `amounts` summing to `target` (for zero-fee offline Cashu sends).
///
/// 1. Fast descending greedy pass (exact for standard power-of-2 Cashu denominations).
/// 2. Bounded exact DP fallback when `target <= 2048` for non-power-of-2 proof mixtures.
///
/// Returns original slice indices sorted ascending, or `None` if no exact subset exists.
pub fn cashu_select_exact_subset(amounts: &[u64], target: u64) -> Option<Vec<usize>> {
    if target == 0 || amounts.is_empty() {
        return None;
    }
    let mut indexed: Vec<(usize, u64)> = amounts
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, a)| a > 0 && a <= target)
        .collect();
    // Sort descending by amount, ascending by index for determinism.
    bitchat_wire::compact_sort_unstable_by(&mut indexed, |a, b| {
        b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
    });

    // 1. Greedy descending pass
    let mut remaining = target;
    let mut greedy_picked = Vec::new();
    for &(idx, amt) in &indexed {
        if amt <= remaining {
            remaining -= amt;
            greedy_picked.push(idx);
            if remaining == 0 {
                bitchat_wire::compact_sort_unstable_by(&mut greedy_picked, usize::cmp);
                return Some(greedy_picked);
            }
        }
    }

    // 2. Bounded DP fallback for small targets (<= 2048)
    // Compare before narrowing: `usize` is 32 bits on armv7.
    if target > CASHU_WALLET_DP_TARGET_CAP as u64 {
        return None;
    }
    let t = target as usize;
    // dp[s] = Some((prev_sum, original_index))
    let mut dp: Vec<Option<(usize, usize)>> = vec![None; t + 1];
    dp[0] = Some((0, usize::MAX));
    for &(idx, amt_u64) in &indexed {
        let amt = amt_u64 as usize;
        for s in (amt..=t).rev() {
            if dp[s].is_none() && dp[s - amt].is_some() {
                dp[s] = Some((s - amt, idx));
            }
        }
        if dp[t].is_some() {
            break;
        }
    }
    dp[t]?;
    let mut picked = Vec::new();
    let mut cur = t;
    while cur > 0 {
        let (prev, idx) = dp[cur]?;
        picked.push(idx);
        cur = prev;
    }
    bitchat_wire::compact_sort_unstable_by(&mut picked, usize::cmp);
    Some(picked)
}

/// Selects a minimal subset of proofs (each `(amount, input_fee_ppk)`) whose total covers
/// `target + ceil(sum(ppk) / 1000)` for an online `/v1/swap` split.
///
/// Prefers the smallest single proof covering `target + fee`, otherwise accumulates largest-first
/// until `sum(amount) >= target + fee(picked)`.
pub fn cashu_select_minimal_cover_with_fees(
    proofs: &[(u64, u64)],
    target: u64,
) -> Option<Vec<usize>> {
    if target == 0 || proofs.is_empty() {
        return None;
    }
    // Single-proof smallest cover check
    let mut best_single: Option<(u64, usize)> = None;
    for (idx, &(amt, ppk)) in proofs.iter().enumerate() {
        let fee = cashu_fee_from_total_ppk(u128::from(ppk.min(CASHU_MAX_INPUT_FEE_PPK)));
        if let Some(required) = target.checked_add(fee) {
            if amt >= required && best_single.is_none_or(|(best_amt, _)| amt < best_amt) {
                best_single = Some((amt, idx));
            }
        }
    }
    if let Some((_, idx)) = best_single {
        return Some(vec![idx]);
    }

    // Largest net-value-first accumulation, excluding proofs whose fee >= amount (net <= 0)
    // because adding them can never increase `total_amt - ceil(total_ppk / 1000)`.
    let mut indexed: Vec<(usize, u64, u64)> = proofs
        .iter()
        .enumerate()
        .map(|(i, &(a, ppk))| (i, a, ppk.min(CASHU_MAX_INPUT_FEE_PPK)))
        .filter(|&(_, a, ppk)| u128::from(a).saturating_mul(1000) > u128::from(ppk))
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut indexed, |a, b| {
        let net_a = u128::from(a.1).saturating_mul(1000) - u128::from(a.2);
        let net_b = u128::from(b.1).saturating_mul(1000) - u128::from(b.2);
        net_b
            .cmp(&net_a)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then(a.0.cmp(&b.0))
    });

    let mut total_amt: u128 = 0;
    let mut total_ppk: u128 = 0;
    let mut picked = Vec::new();
    for (idx, amt, ppk) in indexed {
        total_amt = total_amt.saturating_add(u128::from(amt));
        total_ppk = total_ppk.saturating_add(u128::from(ppk));
        picked.push(idx);
        let fee = cashu_fee_from_total_ppk(total_ppk);
        if total_amt >= u128::from(target).saturating_add(u128::from(fee)) {
            bitchat_wire::compact_sort_unstable_by(&mut picked, usize::cmp);
            return Some(picked);
        }
    }
    None
}

/// Exponential backoff delay in seconds for recovering an interrupted `PendingSwapIntent`:
/// `60 * 2^(attempts - 1)` clamped to `[60, 86_400]` seconds (1 minute .. 24 hours).
pub const fn cashu_swap_recovery_backoff_secs(attempts: u32) -> u64 {
    if attempts <= 1 {
        return CASHU_SWAP_BACKOFF_BASE_SECS;
    }
    let exp = attempts - 1;
    if exp >= 12 {
        return CASHU_SWAP_BACKOFF_MAX_SECS;
    }
    let delay = CASHU_SWAP_BACKOFF_BASE_SECS << exp;
    if delay > CASHU_SWAP_BACKOFF_MAX_SECS {
        CASHU_SWAP_BACKOFF_MAX_SECS
    } else {
        delay
    }
}

// ---------------------------------------------------------------------------
// Wallet Persistence Models & State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredProofStatus {
    Unspent,
    PendingClaim,
    PendingSend,
    Spent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredCashuProof {
    /// Deterministic proof identity: `"{canonical_mint_url}|{lowercase keyset_id}|{secret}"`.
    pub id: String,
    pub mint_url: String,
    pub unit: String,
    pub proof: CashuProof,
    pub status: StoredProofStatus,
    pub received_at_secs: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    pub offline_dleq_verified: bool,
}

impl StoredCashuProof {
    pub fn canonical_id(mint_url: &str, keyset_id: &str, secret: &str) -> String {
        // Keyset IDs are hex: the same proof must not count twice because of its letter case.
        format!(
            "{}|{}|{}",
            canonical_mint_url(mint_url),
            keyset_id.trim().to_ascii_lowercase(),
            secret
        )
    }

    /// Rewrites an ID saved by an older version to the [`Self::canonical_id`] form.
    fn canonicalize_saved_id(id: &str) -> String {
        // A mint path may itself contain `|`, so look for the keyset ID first (NUT-02: 16 hex
        // digits, or 66 for version 2).
        let mut start = 0;
        while let Some(at) = id[start..].find('|').map(|i| start + i) {
            if let Some((keyset, secret)) = id[at + 1..].split_once('|') {
                if matches!(keyset.len(), 16 | 66) && keyset.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Self::canonical_id(&id[..at], keyset, secret);
                }
            }
            start = at + 1;
        }
        let mut parts = id.splitn(3, '|');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(mint), Some(keyset), Some(secret)) => Self::canonical_id(mint, keyset, secret),
            _ => id.to_owned(),
        }
    }
}

impl StoredProofStatus {
    /// Order used when one proof was saved twice: the copy furthest from spendable wins.
    const fn commitment_rank(self) -> u8 {
        match self {
            Self::Unspent => 0,
            Self::PendingClaim => 1,
            Self::PendingSend => 2,
            Self::Spent => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CashuTxDirection {
    Received,
    Sent,
    Reclaimed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CashuTxState {
    Confirmed,
    PendingOffline,
    PendingRecipient,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuWalletTransaction {
    pub id: String,
    pub direction: CashuTxDirection,
    pub state: CashuTxState,
    pub amount: u64,
    pub unit: String,
    pub mint_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_string: Option<String>,
    pub timestamp_secs: i64,
    pub proof_ids: Vec<String>,
}

impl CashuWalletTransaction {
    pub fn is_reclaimable_pending_send(&self) -> bool {
        self.direction == CashuTxDirection::Sent
            && self.state == CashuTxState::PendingRecipient
            && !self.proof_ids.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CashuSwapOrigin {
    Claim,
    OnlineSplit,
    Reclaim,
}

/// Durable pre-swap journal persisted BEFORE sending `POST /v1/swap` so interrupted network
/// responses can be recovered via NUT-09 `/v1/restore` without ever losing ecash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingSwapIntent {
    pub id: String,
    pub origin: CashuSwapOrigin,
    pub mint_url: String,
    pub unit: String,
    pub keyset_id: String,
    pub input_proof_ids: Vec<String>,
    /// Output drafts serialized as `(amount, secret, blinding_factor_hex, blinded_message)`.
    pub output_secrets: Vec<PendingSwapOutput>,
    pub created_at_secs: i64,
    pub recovery_attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_recovery_after_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingSwapOutput {
    pub amount: u64,
    pub secret: String,
    pub blinding_factor_hex: String,
    pub blinded_message: CashuBlindedMessage,
}

/// Serializable wallet state snapshot persisted in encrypted app storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuWalletSnapshot {
    pub version: u32,
    pub proofs: Vec<StoredCashuProof>,
    pub transactions: Vec<CashuWalletTransaction>,
    pub cached_keysets: BTreeMap<String, Vec<CashuKeysetInfo>>,
    pub trusted_mints: Vec<String>,
    pub pending_swaps: Vec<PendingSwapIntent>,
    pub claimed_input_proof_ids: Vec<String>,
}

impl Default for CashuWalletSnapshot {
    fn default() -> Self {
        Self {
            version: CASHU_WALLET_SNAPSHOT_VERSION,
            proofs: Vec::new(),
            transactions: Vec::new(),
            cached_keysets: BTreeMap::new(),
            trusted_mints: Vec::new(),
            pending_swaps: Vec::new(),
            claimed_input_proof_ids: Vec::new(),
        }
    }
}

/// Result of choosing a mint for an outbound Cashu send of `amount` in `unit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashuMintSelection {
    pub mint_url: String,
    /// `true` when the wallet holds an exact power-of-2/DP subset for zero-fee offline send.
    pub supports_offline_exact: bool,
    pub selected_proof_ids: Vec<String>,
}

/// In-memory Cashu Pocket Wallet state machine.
#[derive(Debug, Clone, Default)]
pub struct CashuWalletState {
    snapshot: CashuWalletSnapshot,
}

impl CashuWalletState {
    pub fn new() -> Self {
        Self {
            snapshot: CashuWalletSnapshot::default(),
        }
    }

    pub fn from_snapshot(mut snapshot: CashuWalletSnapshot) -> Self {
        snapshot.version = CASHU_WALLET_SNAPSHOT_VERSION;
        for m in &mut snapshot.trusted_mints {
            *m = canonical_mint_url(m);
        }
        bitchat_wire::compact_sort_unstable_by(&mut snapshot.trusted_mints, String::cmp);
        snapshot.trusted_mints.dedup();

        let mut unique: Vec<StoredCashuProof> = Vec::with_capacity(snapshot.proofs.len());
        let mut index_by_id: HashMap<String, usize> = HashMap::new();
        for mut proof in std::mem::take(&mut snapshot.proofs) {
            proof.mint_url = canonical_mint_url(&proof.mint_url);
            let canonical_id = StoredCashuProof::canonical_id(
                &proof.mint_url,
                &proof.proof.id,
                &proof.proof.secret,
            );
            // An ID the host chose itself (not `mint|keyset|secret`) is kept: other records use it.
            if proof.id.is_empty() || proof.id.splitn(3, '|').count() == 3 {
                proof.id.clone_from(&canonical_id);
            }
            match index_by_id.get(&canonical_id) {
                Some(&i) => {
                    if proof.status.commitment_rank() > unique[i].status.commitment_rank() {
                        unique[i] = proof;
                    }
                }
                None => {
                    index_by_id.insert(canonical_id, unique.len());
                    unique.push(proof);
                }
            }
        }
        snapshot.proofs = unique;
        let saved_ids = snapshot
            .transactions
            .iter_mut()
            .flat_map(|t| t.proof_ids.iter_mut())
            .chain(
                snapshot
                    .pending_swaps
                    .iter_mut()
                    .flat_map(|s| s.input_proof_ids.iter_mut()),
            )
            .chain(snapshot.claimed_input_proof_ids.iter_mut());
        for id in saved_ids {
            *id = StoredCashuProof::canonicalize_saved_id(id);
        }
        let raw_keysets = std::mem::take(&mut snapshot.cached_keysets);
        let mut state = Self { snapshot };
        for (mint, keysets) in raw_keysets {
            state.upsert_keysets(&mint, keysets);
        }
        state
    }

    /// Proof IDs a pending swap has already committed to the mint as inputs.
    fn swap_reserved_proof_ids(&self) -> HashSet<&str> {
        self.snapshot
            .pending_swaps
            .iter()
            .flat_map(|s| s.input_proof_ids.iter().map(String::as_str))
            .collect()
    }

    pub fn snapshot(&self) -> &CashuWalletSnapshot {
        &self.snapshot
    }

    pub fn to_json(&self) -> Result<String, CashuMintCodecError> {
        serde_json::to_string(&self.snapshot).map_err(|_| CashuMintCodecError::MalformedJson)
    }

    pub fn from_json(json: &str) -> Result<Self, CashuMintCodecError> {
        let root: serde_json::Value =
            serde_json::from_str(json).map_err(|_| CashuMintCodecError::MalformedJson)?;
        let obj = root.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
        let str_list = |k: &str| -> Vec<String> {
            obj.get(k)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut proofs = Vec::new();
        if let Some(arr) = obj.get("proofs").and_then(|x| x.as_array()) {
            for pv in arr {
                let po = pv.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
                let proof = po
                    .get("proof")
                    .and_then(CashuProof::from_json_value)
                    .ok_or(CashuMintCodecError::MalformedJson)?;
                let status = match po.get("status").and_then(|x| x.as_str()) {
                    Some("unspent") => StoredProofStatus::Unspent,
                    Some("pending_claim") => StoredProofStatus::PendingClaim,
                    Some("pending_send") => StoredProofStatus::PendingSend,
                    Some("spent") => StoredProofStatus::Spent,
                    _ => return Err(CashuMintCodecError::MalformedJson),
                };
                proofs.push(StoredCashuProof {
                    id: po
                        .get("id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    mint_url: po
                        .get("mint_url")
                        .and_then(|x| x.as_str())
                        .ok_or(CashuMintCodecError::MalformedJson)?
                        .to_owned(),
                    unit: po
                        .get("unit")
                        .and_then(|x| x.as_str())
                        .unwrap_or("sat")
                        .to_owned(),
                    proof,
                    status,
                    received_at_secs: po
                        .get("received_at_secs")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0),
                    transaction_id: po
                        .get("transaction_id")
                        .and_then(|x| x.as_str())
                        .map(ToOwned::to_owned),
                    offline_dleq_verified: po
                        .get("offline_dleq_verified")
                        .and_then(|x| x.as_bool())
                        .unwrap_or(false),
                });
            }
        }
        let mut transactions = Vec::new();
        if let Some(arr) = obj.get("transactions").and_then(|x| x.as_array()) {
            for tv in arr {
                let to = tv.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
                let direction = match to.get("direction").and_then(|x| x.as_str()) {
                    Some("received") => CashuTxDirection::Received,
                    Some("sent") => CashuTxDirection::Sent,
                    Some("reclaimed") => CashuTxDirection::Reclaimed,
                    _ => return Err(CashuMintCodecError::MalformedJson),
                };
                let state = match to.get("state").and_then(|x| x.as_str()) {
                    Some("confirmed") => CashuTxState::Confirmed,
                    Some("pending_offline") => CashuTxState::PendingOffline,
                    Some("pending_recipient") => CashuTxState::PendingRecipient,
                    Some("failed") => CashuTxState::Failed,
                    _ => return Err(CashuMintCodecError::MalformedJson),
                };
                transactions.push(CashuWalletTransaction {
                    id: to
                        .get("id")
                        .and_then(|x| x.as_str())
                        .ok_or(CashuMintCodecError::MalformedJson)?
                        .to_owned(),
                    direction,
                    state,
                    amount: to
                        .get("amount")
                        .and_then(|x| x.as_u64())
                        .ok_or(CashuMintCodecError::MalformedJson)?,
                    unit: to
                        .get("unit")
                        .and_then(|x| x.as_str())
                        .unwrap_or("sat")
                        .to_owned(),
                    mint_url: to
                        .get("mint_url")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    peer_label: to
                        .get("peer_label")
                        .and_then(|x| x.as_str())
                        .map(ToOwned::to_owned),
                    memo: to
                        .get("memo")
                        .and_then(|x| x.as_str())
                        .map(ToOwned::to_owned),
                    token_string: to
                        .get("token_string")
                        .and_then(|x| x.as_str())
                        .map(ToOwned::to_owned),
                    timestamp_secs: to
                        .get("timestamp_secs")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0),
                    proof_ids: to
                        .get("proof_ids")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                .collect()
                        })
                        .unwrap_or_default(),
                });
            }
        }
        let mut cached_keysets = BTreeMap::new();
        if let Some(map) = obj.get("cached_keysets").and_then(|x| x.as_object()) {
            for (mint, list_v) in map {
                if let Some(arr) = list_v.as_array() {
                    let mut list = Vec::new();
                    for kv in arr {
                        let Some(ko) = kv.as_object() else { continue };
                        let (Some(id), Some(unit)) = (
                            ko.get("id").and_then(|x| x.as_str()),
                            ko.get("unit").and_then(|x| x.as_str()),
                        ) else {
                            continue;
                        };
                        let mut keys = BTreeMap::new();
                        if let Some(km) = ko.get("keys").and_then(|x| x.as_object()) {
                            for (ak, pk) in km {
                                if let (Ok(a), Some(p)) = (ak.parse::<u64>(), pk.as_str()) {
                                    keys.insert(a, p.to_owned());
                                }
                            }
                        }
                        list.push(CashuKeysetInfo {
                            id: id.to_owned(),
                            unit: unit.to_owned(),
                            active: ko.get("active").and_then(|x| x.as_bool()).unwrap_or(true),
                            input_fee_ppk: ko
                                .get("input_fee_ppk")
                                .and_then(|x| x.as_u64())
                                .unwrap_or(0),
                            final_expiry: ko.get("final_expiry").and_then(|x| x.as_u64()),
                            keys,
                        });
                    }
                    cached_keysets.insert(mint.clone(), list);
                }
            }
        }
        let mut pending_swaps = Vec::new();
        if let Some(arr) = obj.get("pending_swaps").and_then(|x| x.as_array()) {
            for sv in arr {
                let so = sv.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
                let origin = match so.get("origin").and_then(|x| x.as_str()) {
                    Some("claim") => CashuSwapOrigin::Claim,
                    Some("online_split") => CashuSwapOrigin::OnlineSplit,
                    Some("reclaim") => CashuSwapOrigin::Reclaim,
                    _ => return Err(CashuMintCodecError::MalformedJson),
                };
                let mut outs = Vec::new();
                if let Some(oa) = so.get("output_secrets").and_then(|x| x.as_array()) {
                    for ov in oa {
                        let oo = ov.as_object().ok_or(CashuMintCodecError::MalformedJson)?;
                        outs.push(PendingSwapOutput {
                            amount: oo
                                .get("amount")
                                .and_then(|x| x.as_u64())
                                .ok_or(CashuMintCodecError::MalformedJson)?,
                            secret: oo
                                .get("secret")
                                .and_then(|x| x.as_str())
                                .ok_or(CashuMintCodecError::MalformedJson)?
                                .to_owned(),
                            blinding_factor_hex: oo
                                .get("blinding_factor_hex")
                                .and_then(|x| x.as_str())
                                .ok_or(CashuMintCodecError::MalformedJson)?
                                .to_owned(),
                            blinded_message: oo
                                .get("blinded_message")
                                .and_then(CashuBlindedMessage::from_json_value)
                                .ok_or(CashuMintCodecError::MalformedJson)?,
                        });
                    }
                }
                pending_swaps.push(PendingSwapIntent {
                    id: so
                        .get("id")
                        .and_then(|x| x.as_str())
                        .ok_or(CashuMintCodecError::MalformedJson)?
                        .to_owned(),
                    origin,
                    mint_url: so
                        .get("mint_url")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    unit: so
                        .get("unit")
                        .and_then(|x| x.as_str())
                        .unwrap_or("sat")
                        .to_owned(),
                    keyset_id: so
                        .get("keyset_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    input_proof_ids: so
                        .get("input_proof_ids")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                                .collect()
                        })
                        .unwrap_or_default(),
                    output_secrets: outs,
                    created_at_secs: so
                        .get("created_at_secs")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0),
                    recovery_attempts: so
                        .get("recovery_attempts")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0) as u32,
                    next_recovery_after_secs: so
                        .get("next_recovery_after_secs")
                        .and_then(|x| x.as_i64()),
                });
            }
        }
        Ok(Self::from_snapshot(CashuWalletSnapshot {
            version: obj
                .get("version")
                .and_then(|x| x.as_u64())
                .unwrap_or(u64::from(CASHU_WALLET_SNAPSHOT_VERSION)) as u32,
            proofs,
            transactions,
            cached_keysets,
            trusted_mints: str_list("trusted_mints"),
            pending_swaps,
            claimed_input_proof_ids: str_list("claimed_input_proof_ids"),
        }))
    }

    pub fn is_mint_trusted(&self, mint_url: &str) -> bool {
        let canonical = canonical_mint_url(mint_url);
        self.snapshot.trusted_mints.iter().any(|m| m == &canonical)
    }

    pub fn trust_mint(&mut self, mint_url: &str) {
        let canonical = canonical_mint_url(mint_url);
        if !canonical.is_empty() && !self.snapshot.trusted_mints.iter().any(|m| m == &canonical) {
            self.snapshot.trusted_mints.push(canonical);
            bitchat_wire::compact_sort_unstable_by(&mut self.snapshot.trusted_mints, String::cmp);
        }
    }

    pub fn untrust_mint(&mut self, mint_url: &str) -> bool {
        let canonical = canonical_mint_url(mint_url);
        let before = self.snapshot.trusted_mints.len();
        self.snapshot.trusted_mints.retain(|m| m != &canonical);
        self.snapshot.trusted_mints.len() != before
    }

    /// Returns unique canonical mint URLs present in `mint_urls` that are NOT in the trusted list.
    pub fn untrusted_mint_urls_in(&self, mint_urls: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw in mint_urls {
            let c = canonical_mint_url(raw);
            if !c.is_empty() && !self.is_mint_trusted(&c) && seen.insert(c.clone()) {
                out.push(c);
            }
        }
        out
    }

    pub fn upsert_keysets(&mut self, mint_url: &str, keysets: Vec<CashuKeysetInfo>) {
        let canonical = canonical_mint_url(mint_url);
        let entry = self.snapshot.cached_keysets.entry(canonical).or_default();
        for ks in keysets {
            if let Some(existing) = entry.iter_mut().find(|e| e.id.eq_ignore_ascii_case(&ks.id)) {
                existing.unit = ks.unit;
                existing.active = ks.active;
                existing.input_fee_ppk = ks.input_fee_ppk;
                if ks.final_expiry.is_some() {
                    existing.final_expiry = ks.final_expiry;
                }
                if !ks.keys.is_empty() {
                    existing.keys = ks.keys;
                }
            } else {
                entry.push(ks);
            }
        }
    }

    pub fn fee_ppk_map_for_mint(&self, mint_url: &str) -> HashMap<String, u64> {
        let canonical = canonical_mint_url(mint_url);
        self.snapshot
            .cached_keysets
            .get(&canonical)
            .map(|list| {
                list.iter()
                    .map(|k| (k.id.trim().to_ascii_lowercase(), k.input_fee_ppk))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Inserts a proof if neither currently stored nor previously claimed.
    pub fn insert_proof(&mut self, mut proof: StoredCashuProof) -> bool {
        proof.mint_url = canonical_mint_url(&proof.mint_url);
        proof.id =
            StoredCashuProof::canonical_id(&proof.mint_url, &proof.proof.id, &proof.proof.secret);
        if self.snapshot.proofs.iter().any(|p| {
            p.id == proof.id
                || StoredCashuProof::canonical_id(&p.mint_url, &p.proof.id, &p.proof.secret)
                    == proof.id
        }) || self
            .snapshot
            .claimed_input_proof_ids
            .iter()
            .any(|id| id == &proof.id || StoredCashuProof::canonicalize_saved_id(id) == proof.id)
            || self.snapshot.pending_swaps.iter().any(|s| {
                s.input_proof_ids.iter().any(|id| {
                    id == &proof.id || StoredCashuProof::canonicalize_saved_id(id) == proof.id
                })
            })
        {
            return false;
        }
        self.snapshot.proofs.push(proof);
        true
    }

    pub fn mark_proof_status(&mut self, proof_id: &str, status: StoredProofStatus) -> bool {
        if let Some(p) = self.snapshot.proofs.iter_mut().find(|p| p.id == proof_id) {
            p.status = status;
            if status == StoredProofStatus::Spent {
                self.record_claimed_input_id(proof_id.to_string());
            }
            return true;
        }
        false
    }

    pub fn record_claimed_input_id(&mut self, proof_id: String) {
        if !self.snapshot.claimed_input_proof_ids.contains(&proof_id) {
            self.snapshot.claimed_input_proof_ids.push(proof_id);
            if self.snapshot.claimed_input_proof_ids.len() > CASHU_WALLET_MAX_CLAIMED_INPUT_IDS {
                let excess = self.snapshot.claimed_input_proof_ids.len()
                    - CASHU_WALLET_MAX_CLAIMED_INPUT_IDS;
                self.snapshot.claimed_input_proof_ids.drain(0..excess);
            }
        }
    }

    /// Spendable unspent balance for `unit` (all mints combined, or a specific mint if `Some`).
    /// Inputs of pending swaps are excluded: the mint may already have spent them.
    pub fn spendable_balance(&self, unit: &str, mint_url: Option<&str>) -> u64 {
        let target_unit = unit.trim().to_ascii_lowercase();
        let target_mint = mint_url.map(canonical_mint_url);
        let reserved = self.swap_reserved_proof_ids();
        self.snapshot
            .proofs
            .iter()
            .filter(|p| {
                p.status == StoredProofStatus::Unspent
                    && !reserved.contains(p.id.as_str())
                    && p.unit.eq_ignore_ascii_case(&target_unit)
                    && target_mint.as_ref().is_none_or(|m| m == &p.mint_url)
            })
            .fold(0u64, |acc, p| acc.saturating_add(p.proof.amount))
    }

    /// Selects the best mint and proofs to send `amount` in `unit`:
    /// 1. Prefers any mint with an exact subset of `Unspent` proofs (zero-fee offline send).
    /// 2. Otherwise chooses the mint with the largest spendable balance that can cover `amount + fee`.
    ///
    /// Inputs of pending swaps are never selected.
    pub fn select_mint_for_send(&self, amount: u64, unit: &str) -> Option<CashuMintSelection> {
        if amount == 0 {
            return None;
        }
        let target_unit = unit.trim().to_ascii_lowercase();
        let reserved = self.swap_reserved_proof_ids();
        let mut by_mint: BTreeMap<String, Vec<&StoredCashuProof>> = BTreeMap::new();
        for p in &self.snapshot.proofs {
            if p.status == StoredProofStatus::Unspent
                && p.unit.eq_ignore_ascii_case(&target_unit)
                && !reserved.contains(p.id.as_str())
            {
                by_mint.entry(p.mint_url.clone()).or_default().push(p);
            }
        }

        // 1. Check offline exact subset first (prefer largest balance among exact-capable mints)
        let mut exact_candidates: Vec<(u64, String, Vec<String>)> = Vec::new();
        for (mint, proofs) in &by_mint {
            let amounts: Vec<u64> = proofs.iter().map(|p| p.proof.amount).collect();
            if let Some(indices) = cashu_select_exact_subset(&amounts, amount) {
                let bal: u64 = amounts.iter().copied().fold(0, u64::saturating_add);
                let ids = indices.into_iter().map(|i| proofs[i].id.clone()).collect();
                exact_candidates.push((bal, mint.clone(), ids));
            }
        }
        if let Some((_, mint, ids)) = exact_candidates
            .into_iter()
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        {
            return Some(CashuMintSelection {
                mint_url: mint,
                supports_offline_exact: true,
                selected_proof_ids: ids,
            });
        }

        // 2. Fallback to fee-covered minimal cover (largest balance mint first)
        let mut cover_candidates: Vec<(u64, String, Vec<String>)> = Vec::new();
        for (mint, proofs) in &by_mint {
            let fee_map = self.fee_ppk_map_for_mint(mint);
            let pairs: Vec<(u64, u64)> = proofs
                .iter()
                .map(|p| {
                    let keyset_id = p.proof.id.trim().to_ascii_lowercase();
                    let ppk = fee_map.get(&keyset_id).copied().unwrap_or(0);
                    (p.proof.amount, ppk)
                })
                .collect();
            if let Some(indices) = cashu_select_minimal_cover_with_fees(&pairs, amount) {
                let bal: u64 = pairs.iter().map(|(a, _)| *a).fold(0, u64::saturating_add);
                let ids = indices.into_iter().map(|i| proofs[i].id.clone()).collect();
                cover_candidates.push((bal, mint.clone(), ids));
            }
        }
        cover_candidates
            .into_iter()
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
            .map(|(_, mint, ids)| CashuMintSelection {
                mint_url: mint,
                supports_offline_exact: false,
                selected_proof_ids: ids,
            })
    }

    pub fn record_pending_swap(&mut self, intent: PendingSwapIntent) {
        self.snapshot.pending_swaps.retain(|p| p.id != intent.id);
        self.snapshot.pending_swaps.push(intent);
    }

    pub fn record_swap_recovery_failure(&mut self, swap_id: &str, now_secs: i64) -> Option<i64> {
        let intent = self
            .snapshot
            .pending_swaps
            .iter_mut()
            .find(|p| p.id == swap_id)?;
        intent.recovery_attempts = intent.recovery_attempts.saturating_add(1);
        let delay = cashu_swap_recovery_backoff_secs(intent.recovery_attempts);
        let next = now_secs.saturating_add(delay as i64);
        intent.next_recovery_after_secs = Some(next);
        Some(next)
    }

    pub fn complete_pending_swap(&mut self, swap_id: &str) -> bool {
        let before = self.snapshot.pending_swaps.len();
        self.snapshot.pending_swaps.retain(|p| p.id != swap_id);
        self.snapshot.pending_swaps.len() != before
    }

    fn cmp_tx(a: &CashuWalletTransaction, b: &CashuWalletTransaction) -> std::cmp::Ordering {
        b.timestamp_secs
            .cmp(&a.timestamp_secs)
            .then(a.id.cmp(&b.id))
    }

    /// Appends a transaction and trims history to `<= 250` entries while ALWAYS protecting
    /// the newest 20 entries and EVERY reclaimable `PendingRecipient` send!
    pub fn record_transaction(&mut self, tx: CashuWalletTransaction) {
        self.snapshot.transactions.retain(|t| t.id != tx.id);
        self.snapshot.transactions.push(tx);
        bitchat_wire::compact_sort_unstable_by(&mut self.snapshot.transactions, Self::cmp_tx);
        self.trim_transactions();
    }

    fn trim_transactions(&mut self) {
        if self.snapshot.transactions.len() <= CASHU_WALLET_MAX_TRANSACTIONS {
            return;
        }
        let mut kept = Vec::with_capacity(CASHU_WALLET_MAX_TRANSACTIONS);
        let mut overflow = Vec::new();
        for (idx, tx) in self.snapshot.transactions.drain(..).enumerate() {
            if idx < CASHU_WALLET_MIN_PROTECTED_RECENT_TXS || tx.is_reclaimable_pending_send() {
                kept.push(tx);
            } else {
                overflow.push(tx);
            }
        }
        let remaining_slots = CASHU_WALLET_MAX_TRANSACTIONS.saturating_sub(kept.len());
        kept.extend(overflow.into_iter().take(remaining_slots));
        bitchat_wire::compact_sort_unstable_by(&mut kept, Self::cmp_tx);
        self.snapshot.transactions = kept;
    }

    /// Stealth Mode scrubber: removes transaction history metadata (peer labels, memos, timestamps)
    /// while preserving ALL ecash proofs, cached keysets, trusted mints, and pending swap journals!
    pub fn scrub_transaction_metadata_for_stealth(&mut self) {
        self.snapshot.transactions.clear();
    }

    /// Emergency Panic Wipe: destroys all proofs, history, keysets, trusted mints, and pending swaps.
    pub fn wipe(&mut self) {
        self.snapshot = CashuWalletSnapshot::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::{cashu_derive_nut02_v1_keyset_id, CashuDleq};

    #[test]
    fn mint_url_validation_keyset_commitment_swap_dleq_stripping_and_checkstate_conflict() {
        assert!(cashu_validated_mint_base_url("https://mint.example.com:443/", false).is_ok());
        assert!(cashu_validated_mint_base_url("http://mint.example.com", false).is_err());
        assert!(cashu_validated_mint_base_url("http://abcdefg.onion", false).is_err());
        assert_eq!(
            cashu_validated_mint_base_url("HTTP://ABCDEFG.ONION:80/", true).unwrap(),
            "http://abcdefg.onion"
        );

        // NUT-02 keyset commitment verification
        let pk1 = format!("02{}", "11".repeat(32));
        let pk2 = format!("03{}", "22".repeat(32));
        let valid_id =
            cashu_derive_nut02_v1_keyset_id(&[(1, pk1.clone()), (2, pk2.clone())]).unwrap();
        let keys_json = format!(
            r#"{{"keysets":[{{"id":"{valid_id}","unit":"sat","keys":{{"1":"{pk1}","2":"{pk2}"}}}}]}}"#
        );
        let parsed = cashu_parse_keys_response(&keys_json, 0, None).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].keys.get(&2), Some(&pk2));

        // Tampered keyset ID rejected fail-closed!
        let bad_json = keys_json.replace(&valid_id, "0000000000000000");
        assert_eq!(
            cashu_parse_keys_response(&bad_json, 0, None),
            Err(CashuMintCodecError::KeysetCommitmentMismatch)
        );

        // Swap request MUST strip `dleq` / `r`
        let proof = CashuProof {
            id: valid_id.clone(),
            amount: 4,
            secret: "sec".into(),
            c: pk1.clone(),
            dleq: Some(CashuDleq {
                e: "aa".repeat(32),
                s: "bb".repeat(32),
                r: Some("cc".repeat(32)),
            }),
        };
        let swap_body = cashu_encode_swap_request_body(
            &[proof],
            &[CashuBlindedMessage {
                amount: 4,
                id: valid_id,
                b_: pk2,
            }],
        )
        .unwrap();
        assert!(!swap_body.contains("dleq"));
        assert!(!swap_body.contains(&"cc".repeat(32)));

        // Conflicting duplicate checkstate collapses fail-closed to Pending & drops unrequested Ys
        let check_json = r#"{"states":[{"Y":"aa","state":"UNSPENT"},{"Y":"aa","state":"SPENT"},{"Y":"unrequested","state":"SPENT"}]}"#;
        let normalized = cashu_parse_and_normalize_checkstates(check_json, &["AA".into()]).unwrap();
        assert_eq!(normalized.len(), 1);
        assert_eq!(normalized.get("aa"), Some(&CashuProofState::Pending));

        // Strict HTTP rejection classification
        assert!(cashu_is_definitive_mint_rejection(
            400,
            Some("already spent")
        ));
        assert!(cashu_is_definitive_mint_rejection(422, Some("bad keyset")));
        assert!(!cashu_is_definitive_mint_rejection(400, Some("   ")));
        assert!(!cashu_is_definitive_mint_rejection(403, Some("cf block")));
        assert!(!cashu_is_definitive_mint_rejection(429, Some("rate limit")));
        assert!(!cashu_is_definitive_mint_rejection(
            500,
            Some("server error")
        ));
    }

    #[test]
    fn coin_selection_dp_fees_trusted_mints_stealth_scrub_and_reclaimable_trim() {
        // Non-power-of-2 DP exact subset: [6, 4, 3] targeting 7 -> [4, 3]
        assert_eq!(cashu_select_exact_subset(&[6, 4, 3], 7), Some(vec![1, 2]));
        // Power-of-2 greedy: [1, 2, 4, 8] targeting 11 -> [1, 2, 8]
        assert_eq!(
            cashu_select_exact_subset(&[1, 2, 4, 8], 11),
            Some(vec![0, 1, 3])
        );
        // Fee-covered minimal cover: single proof 10 with 100 ppk (fee=1) covers 9, NOT 10
        assert_eq!(
            cashu_select_minimal_cover_with_fees(&[(10, 100), (4, 100)], 9),
            Some(vec![0])
        );
        assert_eq!(
            cashu_select_minimal_cover_with_fees(&[(10, 100), (4, 100)], 10),
            Some(vec![0, 1])
        );

        let mut wallet = CashuWalletState::new();
        wallet.trust_mint("https://MINT.example.com:443/");
        assert!(wallet.is_mint_trusted("https://mint.example.com"));
        assert_eq!(
            wallet.untrusted_mint_urls_in(&[
                "https://mint.example.com".into(),
                "https://new.mint/".into()
            ]),
            vec!["https://new.mint".to_string()]
        );

        let mk_stored = |sec: &str, amt: u64| StoredCashuProof {
            id: String::new(),
            mint_url: "https://mint.example.com".into(),
            unit: "sat".into(),
            proof: CashuProof {
                id: "00ad268c4d1f5826".into(),
                amount: amt,
                secret: sec.into(),
                c: format!("02{}", "11".repeat(32)),
                dleq: None,
            },
            status: StoredProofStatus::Unspent,
            received_at_secs: 100,
            transaction_id: None,
            offline_dleq_verified: true,
        };
        assert!(wallet.insert_proof(mk_stored("s1", 4)));
        assert!(wallet.insert_proof(mk_stored("s2", 8)));
        assert_eq!(wallet.spendable_balance("sat", None), 12);

        let sel = wallet.select_mint_for_send(8, "sat").unwrap();
        assert!(sel.supports_offline_exact);
        assert_eq!(sel.selected_proof_ids.len(), 1);

        // Old reclaimable send survives 260-transaction trim
        wallet.record_transaction(CashuWalletTransaction {
            id: "reclaim-me".into(),
            direction: CashuTxDirection::Sent,
            state: CashuTxState::PendingRecipient,
            amount: 4,
            unit: "sat".into(),
            mint_url: "https://mint.example.com".into(),
            peer_label: Some("alice".into()),
            memo: None,
            token_string: Some("cashuB...".into()),
            timestamp_secs: 1,
            proof_ids: vec!["p1".into()],
        });
        for i in 2..=265 {
            wallet.record_transaction(CashuWalletTransaction {
                id: format!("tx-{i}"),
                direction: CashuTxDirection::Received,
                state: CashuTxState::Confirmed,
                amount: 1,
                unit: "sat".into(),
                mint_url: "https://mint.example.com".into(),
                peer_label: None,
                memo: None,
                token_string: None,
                timestamp_secs: i,
                proof_ids: Vec::new(),
            });
        }
        assert_eq!(
            wallet.snapshot().transactions.len(),
            CASHU_WALLET_MAX_TRANSACTIONS
        );
        assert!(wallet
            .snapshot()
            .transactions
            .iter()
            .any(|t| t.id == "reclaim-me"));

        // Stealth scrub clears transactions while keeping proofs & balance!
        wallet.scrub_transaction_metadata_for_stealth();
        assert!(wallet.snapshot().transactions.is_empty());
        assert_eq!(wallet.spendable_balance("sat", None), 12);

        // Panic wipe clears everything
        wallet.wipe();
        assert_eq!(wallet.spendable_balance("sat", None), 0);
        assert!(wallet.snapshot().trusted_mints.is_empty());
    }

    fn stored(keyset: &str, secret: &str, amount: u64) -> StoredCashuProof {
        StoredCashuProof {
            id: String::new(),
            mint_url: "https://mint.example.com".into(),
            unit: "sat".into(),
            proof: CashuProof {
                id: keyset.into(),
                amount,
                secret: secret.into(),
                c: format!("02{}", "11".repeat(32)),
                dleq: None,
            },
            status: StoredProofStatus::Unspent,
            received_at_secs: 1,
            transaction_id: None,
            offline_dleq_verified: true,
        }
    }

    #[test]
    fn keysets_with_large_denominations_are_accepted() {
        let keys: Vec<(u64, String)> = (0..64)
            .map(|i| (1u64 << i, format!("02{:064x}", i + 1)))
            .collect();
        let id = cashu_derive_nut02_v1_keyset_id(&keys).unwrap();
        let body: Vec<String> = keys
            .iter()
            .map(|(a, k)| format!(r#""{a}":"{k}""#))
            .collect();
        let json = |extra: &str| {
            format!(
                r#"{{"keysets":[{{"id":"{id}","unit":"sat","keys":{{{}{extra}}}}}]}}"#,
                body.join(",")
            )
        };
        let parsed = cashu_parse_keys_response(&json(""), 0, None).unwrap();
        assert_eq!(parsed[0].keys.len(), 64);
        assert!(parsed[0].keys.contains_key(&(1 << 63)));
        assert_eq!(
            cashu_parse_keys_response(&json(r#","0":"02aa""#), 0, None),
            Err(CashuMintCodecError::MalformedJson)
        );
    }

    #[test]
    fn mint_urls_with_a_query_or_fragment_are_refused() {
        for url in [
            "https://mint.example.com/?a=b",
            "https://mint.example.com/x#y",
        ] {
            assert_eq!(
                cashu_validated_mint_base_url(url, false),
                Err(CashuMintCodecError::InvalidMintUrl)
            );
        }
    }

    #[test]
    fn inputs_of_a_pending_swap_are_not_spendable() {
        let mut wallet = CashuWalletState::new();
        assert!(wallet.insert_proof(stored("00ad268c4d1f5826", "a", 8)));
        assert!(wallet.insert_proof(stored("00ad268c4d1f5826", "b", 2)));
        let reserved = wallet.snapshot().proofs[0].id.clone();
        wallet.record_pending_swap(PendingSwapIntent {
            id: "swap".into(),
            origin: CashuSwapOrigin::OnlineSplit,
            mint_url: "https://mint.example.com".into(),
            unit: "sat".into(),
            keyset_id: "00ad268c4d1f5826".into(),
            input_proof_ids: vec![reserved],
            output_secrets: vec![],
            created_at_secs: 1,
            recovery_attempts: 0,
            next_recovery_after_secs: None,
        });
        for w in [
            wallet.clone(),
            CashuWalletState::from_json(&wallet.to_json().unwrap()).unwrap(),
        ] {
            assert_eq!(w.spendable_balance("sat", None), 2);
            assert_eq!(w.select_mint_for_send(8, "sat"), None);
            assert!(w.select_mint_for_send(2, "sat").is_some());
        }
    }

    #[test]
    fn a_proof_counts_once_whatever_the_case_of_its_keyset_id() {
        let mut wallet = CashuWalletState::new();
        assert!(wallet.insert_proof(stored("00ad268c4d1f5826", "a", 8)));
        assert!(!wallet.insert_proof(stored("00AD268C4D1F5826", "a", 8)));

        // A snapshot saved with both spellings: the spent copy wins and references are rewritten.
        let mut upper = stored("00AD268C4D1F5826", "a", 8);
        upper.id = "https://mint.example.com|00AD268C4D1F5826|a".into();
        upper.status = StoredProofStatus::Spent;
        let mut snapshot = wallet.snapshot().clone();
        snapshot.claimed_input_proof_ids = vec![upper.id.clone()];
        snapshot.proofs.push(upper);
        let restored = CashuWalletState::from_snapshot(snapshot);
        assert_eq!(restored.snapshot().proofs.len(), 1);
        assert_eq!(restored.spendable_balance("sat", None), 0);
        assert_eq!(
            restored.snapshot().claimed_input_proof_ids,
            vec![restored.snapshot().proofs[0].id.clone()]
        );
    }
}
