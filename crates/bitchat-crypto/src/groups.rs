//! Cryptographic seal/open, bidirectional Nostr key binding, state verification,
//! and epoch-safety transition rules for BitChat Private Groups & Crews.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use k256::schnorr::{
    Signature as SchnorrSignature, SigningKey as SchnorrSigningKey,
    VerifyingKey as SchnorrVerifyingKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use bitchat_wire::{
    crew_telemetry_signing_content, encode_group_tlv, group_key_sync_signing_content,
    group_message_legacy_signing_content_v1, group_message_signing_content_v2,
    group_nostr_binding_content, group_state_legacy_signing_content,
    group_state_signing_content_v3, is_valid_group_message_id, parse_group_tlv, BitchatGroup,
    CrewCheckInPayload, CrewLocationBeacon, CrewTelemetry, GroupKeySyncRequest,
    GroupMessageEnvelope, GroupStatePayload, CREW_CHECKIN_WIRE_SIZE, CREW_LOCATION_WIRE_SIZE,
    GROUP_ID_LENGTH, GROUP_KEY_LENGTH, GROUP_MAX_EPOCH_STEP,
};

use crate::keys::{ed25519_derive_public_key, ed25519_sign, ed25519_verify, random_bytes};

// Inner encrypted TLV field tags
const INNER_FIELD_MESSAGE_ID: u8 = 0x01;
const INNER_FIELD_SENDER_SIGNING_KEY: u8 = 0x02;
const INNER_FIELD_SENDER_NICKNAME: u8 = 0x03;
const INNER_FIELD_TIMESTAMP: u8 = 0x04;
const INNER_FIELD_CONTENT: u8 = 0x05;
const INNER_FIELD_IOS_LEGACY_SIG: u8 = 0x06;
const INNER_FIELD_NOSTR_PUBKEY: u8 = 0x07;
const INNER_FIELD_NOSTR_ED25519_SIG: u8 = 0x08;
const INNER_FIELD_NOSTR_SCHNORR_SIG: u8 = 0x09;
const INNER_FIELD_CREW_LOCATION: u8 = 0x0a;
const INNER_FIELD_CREW_CHECK_IN: u8 = 0x0b;
const INNER_FIELD_CREW_TELEMETRY_SIG: u8 = 0x0c;
const INNER_FIELD_SIGNATURE_V2: u8 = 0x0d;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupCryptoError {
    #[error("malformed group payload")]
    MalformedPayload,
    #[error("group message signing failed")]
    SigningFailed,
    #[error("group message sealing failed")]
    SealFailed,
    #[error("group message decryption failed")]
    DecryptionFailed,
    #[error("bad group sender signature")]
    BadSenderSignature,
}

/// Bidirectional proof that one person holds both an Ed25519 group signing key
/// and an x-only secp256k1 Nostr public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedNostrBinding {
    pub nostr_pubkey: [u8; 32],
    pub ed25519_signature: [u8; 64],
    pub schnorr_signature: [u8; 64],
}

impl SignedNostrBinding {
    pub fn nostr_pubkey_hex(&self) -> String {
        hex::encode(self.nostr_pubkey)
    }
}

/// Decrypted and author-signature-verified inner content of a group message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessagePlaintext {
    pub message_id: String,
    pub sender_signing_key: [u8; 32],
    pub sender_nickname: String,
    pub timestamp_ms: i64,
    pub content: String,
    /// Present only when bidirectional Ed25519 + BIP-340 Schnorr proof verified.
    pub sender_nostr_pubkey_hex: Option<String>,
    /// Present only when the author's Crew Mode telemetry signature verified.
    pub crew: Option<CrewTelemetry>,
}

/// Preimages required to externally sign a group message (for KeyStore/callback signers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessageSigningPreimages {
    pub signature_v2_preimage: Vec<u8>,
    pub legacy_v1_preimage: Vec<u8>,
    pub crew_telemetry_preimage: Option<Vec<u8>>,
}

/// Preimages required to externally sign a [`GroupStatePayload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupStateSigningPreimages {
    pub signature_v3_preimage: Vec<u8>,
    pub legacy_preimage: Vec<u8>,
}

/// Decision produced by [`evaluate_group_state_transition`] (refined by `GroupEpochSafety.tla`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupStateTransitionDecision {
    /// Incoming state passes founder pinning, epoch monotonicity/step, tie-breaking, and departed checks.
    Accept,
    /// Incoming state changes the pinned creator fingerprint or creator signing key.
    RejectWrongCreator,
    /// Incoming epoch is behind existing epoch or exceeds `existing + MAX_EPOCH_STEP`.
    RejectEpochOutOfRange,
    /// Concurrent rotation at the same epoch lost the unsigned lexicographic key tie-breaker.
    RejectLosingTieBreak,
    /// Group was previously left/removed at `departed_epoch`; stale or non-invite replay rejected.
    RejectDepartedReplay,
}

fn additional_data(group_id: &[u8; GROUP_ID_LENGTH], epoch: u32) -> [u8; GROUP_ID_LENGTH + 4] {
    let mut aad = [0u8; GROUP_ID_LENGTH + 4];
    aad[..GROUP_ID_LENGTH].copy_from_slice(group_id);
    aad[GROUP_ID_LENGTH..].copy_from_slice(&epoch.to_be_bytes());
    aad
}

fn sign_schnorr_digest(nostr_private_key: &[u8; 32], digest_32: &[u8; 32]) -> Option<[u8; 64]> {
    let signing_key = SchnorrSigningKey::from_bytes(nostr_private_key.into()).ok()?;
    let mut aux = [0u8; 32];
    random_bytes(&mut aux).ok()?;
    let sig = signing_key.sign_raw(digest_32, &aux).ok()?;
    aux.zeroize();
    Some(sig.to_bytes())
}

fn verify_schnorr_digest(
    xonly_pubkey: &[u8; 32],
    digest_32: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = SchnorrVerifyingKey::from_bytes(xonly_pubkey.into()) else {
        return false;
    };
    let Ok(sig) = SchnorrSignature::try_from(signature.as_slice()) else {
        return false;
    };
    vk.verify_raw(digest_32, &sig).is_ok()
}

/// Derives the x-only Nostr public key and builds a bidirectional binding given an externally
/// computed Ed25519 signature over [`group_nostr_binding_content`].
pub fn make_group_nostr_binding_with_ed25519_sig(
    sender_signing_key: &[u8; 32],
    ed25519_signature: &[u8; 64],
    nostr_private_key: &[u8; 32],
) -> Option<SignedNostrBinding> {
    let signing_key = SchnorrSigningKey::from_bytes(nostr_private_key.into()).ok()?;
    let mut nostr_pubkey = [0u8; 32];
    nostr_pubkey.copy_from_slice(&signing_key.verifying_key().to_bytes());
    let content = group_nostr_binding_content(sender_signing_key, &nostr_pubkey);
    if !ed25519_verify(sender_signing_key, &content, ed25519_signature) {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(&content).into();
    let schnorr_signature = sign_schnorr_digest(nostr_private_key, &digest)?;
    Some(SignedNostrBinding {
        nostr_pubkey,
        ed25519_signature: *ed25519_signature,
        schnorr_signature,
    })
}

/// Creates a bidirectional Ed25519 + BIP-340 Schnorr Nostr binding using raw key seeds.
pub fn make_group_nostr_binding(
    ed25519_seed: &[u8; 32],
    nostr_private_key: &[u8; 32],
) -> Option<SignedNostrBinding> {
    let sender_signing_key = ed25519_derive_public_key(ed25519_seed).ok()?;
    let signing_key = SchnorrSigningKey::from_bytes(nostr_private_key.into()).ok()?;
    let mut nostr_pubkey = [0u8; 32];
    nostr_pubkey.copy_from_slice(&signing_key.verifying_key().to_bytes());
    let content = group_nostr_binding_content(&sender_signing_key, &nostr_pubkey);
    let ed25519_signature = ed25519_sign(ed25519_seed, &content).ok()?;
    let digest: [u8; 32] = Sha256::digest(&content).into();
    let schnorr_signature = sign_schnorr_digest(nostr_private_key, &digest)?;
    Some(SignedNostrBinding {
        nostr_pubkey,
        ed25519_signature,
        schnorr_signature,
    })
}

/// Verifies BOTH the Ed25519 signature (by `sender_signing_key`) and the BIP-340 Schnorr signature
/// (by `binding.nostr_pubkey`) over `bitchat-group-nostr-bind-v1 || sender_signing_key || nostr_pubkey`.
pub fn verify_group_nostr_binding(
    binding: &SignedNostrBinding,
    sender_signing_key: &[u8; 32],
) -> bool {
    let content = group_nostr_binding_content(sender_signing_key, &binding.nostr_pubkey);
    if !ed25519_verify(sender_signing_key, &content, &binding.ed25519_signature) {
        return false;
    }
    let digest: [u8; 32] = Sha256::digest(&content).into();
    verify_schnorr_digest(&binding.nostr_pubkey, &digest, &binding.schnorr_signature)
}

/// Returns `true` iff a group message should embed the 169-byte bidirectional `SignedNostrBinding`
/// TLVs (`0x07..=0x09`).
///
/// Omitted whenever `crew.location` is present (both silent live location beacons and located
/// Crew check-ins/SOS) so the outer BLE packet stays below the 512-byte MTU without fragmenting
/// into peer gossip fragment caches.
pub const fn group_should_include_nostr_binding(crew: Option<&CrewTelemetry>) -> bool {
    !matches!(crew, Some(c) if c.location.is_some())
}

/// Builds the 2 (or 3 with Crew telemetry) preimages to sign for an outgoing group message.
pub fn group_message_signing_preimages(
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    message_id: &str,
    sender_nickname: &str,
    timestamp_ms: i64,
    content: &str,
    crew: Option<&CrewTelemetry>,
) -> Result<GroupMessageSigningPreimages, GroupCryptoError> {
    if !is_valid_group_message_id(message_id) {
        return Err(GroupCryptoError::MalformedPayload);
    }
    let signature_v2_preimage = group_message_signing_content_v2(
        group_id,
        epoch,
        message_id,
        sender_nickname,
        timestamp_ms,
        content,
    );
    let legacy_v1_preimage =
        group_message_legacy_signing_content_v1(group_id, epoch, message_id, timestamp_ms, content);
    let crew_telemetry_preimage = if let Some(c) = crew {
        let loc = c.location.map(|l| l.encode());
        let chk = c.check_in.map(|ch| ch.encode());
        Some(
            crew_telemetry_signing_content(
                group_id,
                epoch,
                message_id,
                timestamp_ms,
                loc.as_ref().map(|a| a.as_slice()),
                chk.as_ref().map(|a| a.as_slice()),
            )
            .ok_or(GroupCryptoError::MalformedPayload)?,
        )
    } else {
        None
    };
    Ok(GroupMessageSigningPreimages {
        signature_v2_preimage,
        legacy_v1_preimage,
        crew_telemetry_preimage,
    })
}

/// Seals a group message using externally computed Ed25519 signatures (exact byte layout matching iOS & Android).
#[allow(clippy::too_many_arguments)]
pub fn seal_group_message_with_signatures(
    content: &str,
    message_id: &str,
    sender_nickname: &str,
    sender_signing_key: &[u8; 32],
    sender_nostr_binding: Option<&SignedNostrBinding>,
    timestamp_ms: i64,
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    key: &[u8; GROUP_KEY_LENGTH],
    crew: Option<&CrewTelemetry>,
    nonce: Option<&[u8; 12]>,
    signature_v2: &[u8; 64],
    legacy_signature_v1: &[u8; 64],
    telemetry_signature: Option<&[u8; 64]>,
) -> Result<Vec<u8>, GroupCryptoError> {
    if !is_valid_group_message_id(message_id) {
        return Err(GroupCryptoError::MalformedPayload);
    }
    if crew.is_some() && telemetry_signature.is_none() {
        return Err(GroupCryptoError::SigningFailed);
    }

    let nonce_bytes: [u8; 12] = match nonce {
        Some(n) => *n,
        None => {
            let mut n = [0u8; 12];
            random_bytes(&mut n).map_err(|_| GroupCryptoError::SealFailed)?;
            n
        }
    };

    let ts_bytes = timestamp_ms.to_be_bytes();
    let loc_bytes = crew.and_then(|c| c.location.map(|l| l.encode()));
    let chk_bytes = crew.and_then(|c| c.check_in.map(|ch| ch.encode()));

    let mut fields: Vec<(u8, &[u8])> = vec![
        (INNER_FIELD_MESSAGE_ID, message_id.as_bytes()),
        (INNER_FIELD_SENDER_SIGNING_KEY, sender_signing_key),
        (INNER_FIELD_SENDER_NICKNAME, sender_nickname.as_bytes()),
        (INNER_FIELD_TIMESTAMP, &ts_bytes),
        (INNER_FIELD_CONTENT, content.as_bytes()),
        (INNER_FIELD_IOS_LEGACY_SIG, legacy_signature_v1),
        (INNER_FIELD_SIGNATURE_V2, signature_v2),
    ];
    if group_should_include_nostr_binding(crew) {
        if let Some(binding) = sender_nostr_binding {
            fields.push((INNER_FIELD_NOSTR_PUBKEY, &binding.nostr_pubkey));
            fields.push((INNER_FIELD_NOSTR_ED25519_SIG, &binding.ed25519_signature));
            fields.push((INNER_FIELD_NOSTR_SCHNORR_SIG, &binding.schnorr_signature));
        }
    }
    if let Some(ref l) = loc_bytes {
        fields.push((INNER_FIELD_CREW_LOCATION, l));
    }
    if let Some(ref c) = chk_bytes {
        fields.push((INNER_FIELD_CREW_CHECK_IN, c));
    }
    if let Some(sig) = telemetry_signature {
        if crew.is_some() {
            fields.push((INNER_FIELD_CREW_TELEMETRY_SIG, sig));
        }
    }

    let inner_tlv = encode_group_tlv(&fields).map_err(|_| GroupCryptoError::SealFailed)?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = additional_data(group_id, epoch);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &inner_tlv,
                aad: &aad,
            },
        )
        .map_err(|_| GroupCryptoError::SealFailed)?;

    let is_silent_telemetry = content.trim().is_empty()
        && crew.is_some_and(|c| c.location.is_some() && c.check_in.is_none());

    GroupMessageEnvelope {
        group_id: *group_id,
        epoch,
        nonce: nonce_bytes,
        ciphertext,
        is_silent_telemetry,
    }
    .encode()
    .map_err(|_| GroupCryptoError::SealFailed)
}

/// Seals and signs a group message directly using the author's 32-byte Ed25519 seed.
#[allow(clippy::too_many_arguments)]
pub fn seal_group_message(
    content: &str,
    message_id: &str,
    sender_nickname: &str,
    ed25519_seed: &[u8; 32],
    sender_nostr_binding: Option<&SignedNostrBinding>,
    timestamp_ms: i64,
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    key: &[u8; GROUP_KEY_LENGTH],
    crew: Option<&CrewTelemetry>,
    nonce: Option<&[u8; 12]>,
) -> Result<Vec<u8>, GroupCryptoError> {
    let sender_signing_key =
        ed25519_derive_public_key(ed25519_seed).map_err(|_| GroupCryptoError::SigningFailed)?;
    let preimages = group_message_signing_preimages(
        group_id,
        epoch,
        message_id,
        sender_nickname,
        timestamp_ms,
        content,
        crew,
    )?;
    let sig_v2 = ed25519_sign(ed25519_seed, &preimages.signature_v2_preimage)
        .map_err(|_| GroupCryptoError::SigningFailed)?;
    let legacy_sig = ed25519_sign(ed25519_seed, &preimages.legacy_v1_preimage)
        .map_err(|_| GroupCryptoError::SigningFailed)?;
    let telemetry_sig = match preimages.crew_telemetry_preimage {
        Some(ref bytes) => {
            Some(ed25519_sign(ed25519_seed, bytes).map_err(|_| GroupCryptoError::SigningFailed)?)
        }
        None => None,
    };

    seal_group_message_with_signatures(
        content,
        message_id,
        sender_nickname,
        &sender_signing_key,
        sender_nostr_binding,
        timestamp_ms,
        group_id,
        epoch,
        key,
        crew,
        nonce,
        &sig_v2,
        &legacy_sig,
        telemetry_sig.as_ref(),
    )
}

/// Decrypts a [`GroupMessageEnvelope`] with `key`, verifies the author's Ed25519 v2 signature,
/// optionally verifies bidirectional Nostr binding (dropped if invalid), and optionally verifies
/// Crew Mode telemetry signature (dropped if invalid, keeping text).
pub fn open_group_message(
    envelope: &GroupMessageEnvelope,
    key: &[u8; GROUP_KEY_LENGTH],
) -> Result<GroupMessagePlaintext, GroupCryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = additional_data(&envelope.group_id, envelope.epoch);
    let inner = cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| GroupCryptoError::DecryptionFailed)?;

    let parsed = parse_group_tlv(&inner).ok_or(GroupCryptoError::MalformedPayload)?;

    // Last occurrence wins for general fields (matches Kotlin `associate`).
    let mut values: [Option<&[u8]>; 14] = [None; 14];
    for f in &parsed {
        if (f.field_type as usize) < values.len() {
            values[f.field_type as usize] = Some(&f.value);
        }
    }

    let get_utf8 = |tag: u8| -> Result<String, GroupCryptoError> {
        let bytes = values[tag as usize].ok_or(GroupCryptoError::MalformedPayload)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| GroupCryptoError::MalformedPayload)
    };
    let get_fixed = |tag: u8| -> Option<&[u8]> { values[tag as usize] };

    let message_id = get_utf8(INNER_FIELD_MESSAGE_ID)?;
    if !is_valid_group_message_id(&message_id) {
        return Err(GroupCryptoError::MalformedPayload);
    }
    let sender_nickname = get_utf8(INNER_FIELD_SENDER_NICKNAME)?;
    let content = get_utf8(INNER_FIELD_CONTENT)?;
    let sender_signing_key: [u8; 32] = get_fixed(INNER_FIELD_SENDER_SIGNING_KEY)
        .and_then(|b| b.try_into().ok())
        .ok_or(GroupCryptoError::MalformedPayload)?;
    let timestamp_ms: i64 = get_fixed(INNER_FIELD_TIMESTAMP)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(i64::from_be_bytes)
        .ok_or(GroupCryptoError::MalformedPayload)?;
    if let Some(raw_sig_v1) = get_fixed(INNER_FIELD_IOS_LEGACY_SIG) {
        let sig_v1: [u8; 64] = raw_sig_v1
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let signed_v1 = group_message_legacy_signing_content_v1(
            &envelope.group_id,
            envelope.epoch,
            &message_id,
            timestamp_ms,
            &content,
        );
        if !ed25519_verify(&sender_signing_key, &signed_v1, &sig_v1) {
            return Err(GroupCryptoError::BadSenderSignature);
        }
    }

    let signature_v2: [u8; 64] = get_fixed(INNER_FIELD_SIGNATURE_V2)
        .and_then(|b| b.try_into().ok())
        .ok_or(GroupCryptoError::MalformedPayload)?;

    let signed_v2 = group_message_signing_content_v2(
        &envelope.group_id,
        envelope.epoch,
        &message_id,
        &sender_nickname,
        timestamp_ms,
        &content,
    );
    if !ed25519_verify(&sender_signing_key, &signed_v2, &signature_v2) {
        return Err(GroupCryptoError::BadSenderSignature);
    }

    // Optional bidirectional Nostr route binding (ignored if missing or unproven).
    let sender_nostr_pubkey_hex = (|| {
        let nostr_pubkey: [u8; 32] = get_fixed(INNER_FIELD_NOSTR_PUBKEY)?.try_into().ok()?;
        let ed25519_signature: [u8; 64] =
            get_fixed(INNER_FIELD_NOSTR_ED25519_SIG)?.try_into().ok()?;
        let schnorr_signature: [u8; 64] =
            get_fixed(INNER_FIELD_NOSTR_SCHNORR_SIG)?.try_into().ok()?;
        let binding = SignedNostrBinding {
            nostr_pubkey,
            ed25519_signature,
            schnorr_signature,
        };
        if verify_group_nostr_binding(&binding, &sender_signing_key) {
            Some(binding.nostr_pubkey_hex())
        } else {
            None
        }
    })();

    // Crew Mode telemetry: last field of exact matching size counts; unsigned/tampered telemetry
    // is dropped silently without failing message text delivery.
    let crew_field = |tag: u8, expected_len: usize| -> Option<&[u8]> {
        parsed
            .iter()
            .rev()
            .find(|f| f.field_type == tag && f.value.len() == expected_len)
            .map(|f| f.value.as_slice())
    };
    let loc_bytes = crew_field(INNER_FIELD_CREW_LOCATION, CREW_LOCATION_WIRE_SIZE);
    let chk_bytes = crew_field(INNER_FIELD_CREW_CHECK_IN, CREW_CHECKIN_WIRE_SIZE);
    let crew = if loc_bytes.is_some() || chk_bytes.is_some() {
        let verified = crew_field(INNER_FIELD_CREW_TELEMETRY_SIG, 64).is_some_and(|sig| {
            crew_telemetry_signing_content(
                &envelope.group_id,
                envelope.epoch,
                &message_id,
                timestamp_ms,
                loc_bytes,
                chk_bytes,
            )
            .is_some_and(|preimage| ed25519_verify(&sender_signing_key, &preimage, sig))
        });
        if verified {
            CrewTelemetry::new(
                loc_bytes.and_then(CrewLocationBeacon::decode),
                chk_bytes.and_then(CrewCheckInPayload::decode),
            )
        } else {
            None
        }
    } else {
        None
    };

    Ok(GroupMessagePlaintext {
        message_id,
        sender_signing_key,
        sender_nickname,
        timestamp_ms,
        content,
        sender_nostr_pubkey_hex,
        crew,
    })
}

// ---------------------------------------------------------------------------
// GroupStatePayload & GroupKeySyncRequest Signing & Verification
// ---------------------------------------------------------------------------

pub fn group_state_signing_preimages(
    group: &BitchatGroup,
    key: &[u8; GROUP_KEY_LENGTH],
    signer_fingerprint: &str,
) -> Option<GroupStateSigningPreimages> {
    Some(GroupStateSigningPreimages {
        signature_v3_preimage: group_state_signing_content_v3(group, key, signer_fingerprint)?,
        legacy_preimage: group_state_legacy_signing_content(group, key, signer_fingerprint)?,
    })
}

pub fn sign_group_state(
    group: BitchatGroup,
    key: [u8; GROUP_KEY_LENGTH],
    signer_fingerprint: String,
    ed25519_seed: &[u8; 32],
) -> Option<GroupStatePayload> {
    let preimages = group_state_signing_preimages(&group, &key, &signer_fingerprint)?;
    let signature = ed25519_sign(ed25519_seed, &preimages.signature_v3_preimage).ok()?;
    let legacy = ed25519_sign(ed25519_seed, &preimages.legacy_preimage).ok()?;
    Some(GroupStatePayload {
        group,
        key,
        signer_fingerprint,
        ios_legacy_signature: Some(legacy),
        signature,
    })
}

/// Verifies admin authority, pinned signer key (when `existing` is `Some`), legacy v1/v2
/// signature (`0x07`, when present), and v3 signature (`0x0C`, always verified when present and
/// required whenever routing/co-admin fields are present or `0x07` is absent).
pub fn verify_group_state(state: &GroupStatePayload, existing: Option<&BitchatGroup>) -> bool {
    if !state.group.is_well_formed() {
        return false;
    }
    let authority = existing.unwrap_or(&state.group);
    if !authority.is_admin(&state.signer_fingerprint) {
        return false;
    }
    let Some(signer) = state.group.member(&state.signer_fingerprint) else {
        return false;
    };
    if let Some(prev) = existing {
        if prev.group_id != state.group.group_id || !prev.has_same_creator(&state.group) {
            return false;
        }
        let Some(stored) = prev.member(&state.signer_fingerprint) else {
            return false;
        };
        if stored.signing_key != signer.signing_key {
            return false;
        }
    }
    if let Some(legacy_sig) = state.ios_legacy_signature.as_ref() {
        let Some(legacy_content) =
            group_state_legacy_signing_content(&state.group, &state.key, &state.signer_fingerprint)
        else {
            return false;
        };
        if !ed25519_verify(&signer.signing_key, &legacy_content, legacy_sig) {
            return false;
        }
    }
    let has_member_routing = state
        .group
        .members
        .iter()
        .any(|m| m.nostr_pubkey_hex.is_some());
    let has_non_creator_admin = state
        .group
        .admin_fingerprints
        .iter()
        .any(|a| a != &state.group.creator_fingerprint);
    let requires_v3 = state.ios_legacy_signature.is_none()
        || has_member_routing
        || (existing.is_none()
            && (has_non_creator_admin
                || state.signer_fingerprint != state.group.creator_fingerprint));
    if state.has_signature_v3() {
        let Some(content) =
            group_state_signing_content_v3(&state.group, &state.key, &state.signer_fingerprint)
        else {
            return false;
        };
        ed25519_verify(&signer.signing_key, &content, &state.signature)
    } else {
        !requires_v3
    }
}

pub fn sign_group_key_sync_request(
    group_id: [u8; GROUP_ID_LENGTH],
    current_epoch: u32,
    observed_epoch: u32,
    requester_fingerprint: String,
    timestamp_ms: i64,
    ed25519_seed: &[u8; 32],
) -> Option<GroupKeySyncRequest> {
    let content = group_key_sync_signing_content(
        &group_id,
        current_epoch,
        observed_epoch,
        &requester_fingerprint,
        timestamp_ms,
    )?;
    let signature = ed25519_sign(ed25519_seed, &content).ok()?;
    Some(GroupKeySyncRequest {
        group_id,
        current_epoch,
        observed_epoch,
        requester_fingerprint,
        timestamp_ms,
        signature,
    })
}

pub fn verify_group_key_sync_request(
    request: &GroupKeySyncRequest,
    signing_key: &[u8; 32],
) -> bool {
    let Some(content) = group_key_sync_signing_content(
        &request.group_id,
        request.current_epoch,
        request.observed_epoch,
        &request.requester_fingerprint,
        request.timestamp_ms,
    ) else {
        return false;
    };
    ed25519_verify(signing_key, &content, &request.signature)
}

// ---------------------------------------------------------------------------
// Formal Epoch-Safety & Concurrent-Rotation State Transition Evaluator
// ---------------------------------------------------------------------------

/// Pure transition validator for accepting an already-signature-verified group state.
///
/// Mirrors `GroupCoordinator.applyState` and refines `formal/tla/GroupEpochSafety.tla`:
/// 1. If the group is already known (`existing_epoch` is `Some`, with or without its key):
///    - Founder fingerprint & founder signing key MUST remain identical (`RejectWrongCreator`).
///    - `incoming_epoch` MUST lie in `existing_epoch ..= existing_epoch + MAX_EPOCH_STEP` (`RejectEpochOutOfRange`).
///    - For concurrent rotations at the same epoch (`step == 0`), the strictly smaller unsigned
///      lexicographic key wins (`incoming_key <= existing_key`, else `RejectLosingTieBreak`).
/// 2. If the group is not currently stored:
///    - If previously left/removed at `departed_epoch`, only an explicit `INVITE` with
///      `incoming_epoch > departed_epoch` may re-join (`RejectDepartedReplay`).
pub fn evaluate_group_state_transition(
    same_creator: bool,
    incoming_epoch: u32,
    incoming_key: &[u8; GROUP_KEY_LENGTH],
    existing_epoch: Option<u32>,
    existing_key: Option<&[u8; GROUP_KEY_LENGTH]>,
    departed_epoch: Option<u32>,
    is_invite: bool,
) -> GroupStateTransitionDecision {
    if let Some(cur_epoch) = existing_epoch {
        if !same_creator {
            return GroupStateTransitionDecision::RejectWrongCreator;
        }
        if incoming_epoch < cur_epoch {
            return GroupStateTransitionDecision::RejectEpochOutOfRange;
        }
        let step = incoming_epoch - cur_epoch;
        if step > GROUP_MAX_EPOCH_STEP {
            return GroupStateTransitionDecision::RejectEpochOutOfRange;
        }
        // A known group whose key is unavailable has nothing to lose the tie-break to, but founder
        // pinning and the epoch window above still apply.
        if step == 0 && existing_key.is_some_and(|cur_key| incoming_key > cur_key) {
            return GroupStateTransitionDecision::RejectLosingTieBreak;
        }
        GroupStateTransitionDecision::Accept
    } else {
        if let Some(dep_epoch) = departed_epoch {
            if !is_invite || incoming_epoch <= dep_epoch {
                return GroupStateTransitionDecision::RejectDepartedReplay;
            }
        }
        GroupStateTransitionDecision::Accept
    }
}
