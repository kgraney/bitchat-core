use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_protocol as proto;
use bitchat_wire as wire;

use crate::crypto::CryptoError;
use crate::WireError;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchAttestationRecord {
    pub vouchee_fingerprint: Vec<u8>,
    pub vouchee_signing_key: Vec<u8>,
    pub timestamp_ms: u64,
    pub signature: Vec<u8>,
}

impl From<wire::VouchAttestation> for VouchAttestationRecord {
    fn from(a: wire::VouchAttestation) -> Self {
        Self {
            vouchee_fingerprint: a.vouchee_fingerprint.to_vec(),
            vouchee_signing_key: a.vouchee_signing_key.to_vec(),
            timestamp_ms: a.timestamp_ms,
            signature: a.signature.to_vec(),
        }
    }
}

impl TryFrom<VouchAttestationRecord> for wire::VouchAttestation {
    type Error = WireError;

    fn try_from(r: VouchAttestationRecord) -> Result<Self, Self::Error> {
        let vouchee_fingerprint: [u8; 32] =
            r.vouchee_fingerprint
                .try_into()
                .map_err(|_| WireError::InvalidPayload {
                    reason: "vouchee_fingerprint must be 32 bytes".into(),
                })?;
        let vouchee_signing_key: [u8; 32] =
            r.vouchee_signing_key
                .try_into()
                .map_err(|_| WireError::InvalidPayload {
                    reason: "vouchee_signing_key must be 32 bytes".into(),
                })?;
        let signature: [u8; 64] =
            r.signature
                .try_into()
                .map_err(|_| WireError::InvalidPayload {
                    reason: "signature must be 64 bytes".into(),
                })?;
        Ok(Self {
            vouchee_fingerprint,
            vouchee_signing_key,
            timestamp_ms: r.timestamp_ms,
            signature,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TrustLevelFfi {
    Unknown,
    Casual,
    Vouched,
    Trusted,
    Verified,
}

impl From<proto::TrustLevel> for TrustLevelFfi {
    fn from(t: proto::TrustLevel) -> Self {
        match t {
            proto::TrustLevel::Unknown => Self::Unknown,
            proto::TrustLevel::Casual => Self::Casual,
            proto::TrustLevel::Vouched => Self::Vouched,
            proto::TrustLevel::Trusted => Self::Trusted,
            proto::TrustLevel::Verified => Self::Verified,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FeedAuthorTrustFfi {
    None,
    Favorite,
    Vouched { voucher_count: u32 },
    Verified,
}

impl From<proto::FeedAuthorTrust> for FeedAuthorTrustFfi {
    fn from(t: proto::FeedAuthorTrust) -> Self {
        match t {
            proto::FeedAuthorTrust::None => Self::None,
            proto::FeedAuthorTrust::Favorite => Self::Favorite,
            proto::FeedAuthorTrust::Vouched { voucher_count } => Self::Vouched { voucher_count },
            proto::FeedAuthorTrust::Verified => Self::Verified,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchRecordFfi {
    pub voucher_fingerprint: String,
    pub timestamp_ms: u64,
}

impl From<proto::VouchRecord> for VouchRecordFfi {
    fn from(r: proto::VouchRecord) -> Self {
        Self {
            voucher_fingerprint: r.voucher_fingerprint,
            timestamp_ms: r.timestamp_ms,
        }
    }
}

impl From<VouchRecordFfi> for proto::VouchRecord {
    fn from(r: VouchRecordFfi) -> Self {
        Self {
            voucher_fingerprint: r.voucher_fingerprint,
            timestamp_ms: r.timestamp_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchBatchEntryFfi {
    pub vouchee_fingerprint: String,
    pub vouchee_signing_key: Vec<u8>,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchVerifiedCandidateFfi {
    pub fingerprint: String,
    pub signing_key: Vec<u8>,
    pub verified_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchBoundKeyFfi {
    pub fingerprint: String,
    pub signing_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchApplyOutcomeFfi {
    pub accepted_count: u32,
    pub newly_bound_signing_keys: Vec<VouchBoundKeyFfi>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VouchExportRowFfi {
    pub vouchee_fingerprint: String,
    pub records: Vec<VouchRecordFfi>,
}

#[uniffi::export]
pub fn vouch_signing_preimage(
    vouchee_fingerprint: Vec<u8>,
    vouchee_signing_key: Vec<u8>,
    timestamp_ms: u64,
) -> Result<Vec<u8>, WireError> {
    let fp: [u8; 32] = vouchee_fingerprint
        .try_into()
        .map_err(|_| WireError::InvalidPayload {
            reason: "vouchee_fingerprint must be 32 bytes".into(),
        })?;
    let sk: [u8; 32] = vouchee_signing_key
        .try_into()
        .map_err(|_| WireError::InvalidPayload {
            reason: "vouchee_signing_key must be 32 bytes".into(),
        })?;
    Ok(wire::vouch_signing_preimage(&fp, &sk, timestamp_ms).to_vec())
}

#[uniffi::export]
pub fn vouch_is_expired(timestamp_ms: u64, now_ms: u64) -> bool {
    wire::vouch_is_expired(timestamp_ms, now_ms)
}

#[uniffi::export]
pub fn vouch_encode_attestation(attestation: VouchAttestationRecord) -> Result<Vec<u8>, WireError> {
    let inner: wire::VouchAttestation = attestation.try_into()?;
    Ok(inner.encode())
}

#[uniffi::export]
pub fn vouch_decode_attestation(data: Vec<u8>) -> Result<VouchAttestationRecord, WireError> {
    wire::VouchAttestation::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn vouch_encode_attestation_list(
    attestations: Vec<VouchAttestationRecord>,
) -> Result<Vec<u8>, WireError> {
    let mut inner = Vec::with_capacity(attestations.len());
    for a in attestations {
        inner.push(a.try_into()?);
    }
    wire::VouchAttestation::encode_list(&inner).map_err(Into::into)
}

#[uniffi::export]
pub fn vouch_decode_attestation_list(data: Vec<u8>) -> Vec<VouchAttestationRecord> {
    wire::VouchAttestation::decode_list(&data)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn vouch_sign_attestation(
    vouchee_fingerprint: Vec<u8>,
    vouchee_signing_key: Vec<u8>,
    timestamp_ms: u64,
    voucher_ed25519_seed: Vec<u8>,
) -> Result<VouchAttestationRecord, CryptoError> {
    let fp: [u8; 32] = vouchee_fingerprint
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let sk: [u8; 32] = vouchee_signing_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let seed: [u8; 32] = voucher_ed25519_seed
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    crypto::sign_vouch_attestation(&fp, &sk, timestamp_ms, &seed)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn vouch_verify_attestation(
    attestation: VouchAttestationRecord,
    voucher_signing_key: Vec<u8>,
) -> bool {
    let Ok(inner) = wire::VouchAttestation::try_from(attestation) else {
        return false;
    };
    let Ok(vk): Result<[u8; 32], _> = voucher_signing_key.try_into() else {
        return false;
    };
    crypto::verify_vouch_attestation(&inner, &vk)
}

#[uniffi::export]
pub fn vouch_resolve_feed_author_trust(
    is_verified: bool,
    valid_voucher_count: u32,
    is_favorite: bool,
    include_favorite: bool,
) -> FeedAuthorTrustFfi {
    proto::resolve_feed_author_trust(
        is_verified,
        valid_voucher_count,
        is_favorite,
        include_favorite,
    )
    .into()
}

#[derive(Default, uniffi::Object)]
pub struct VouchStore {
    inner: Mutex<proto::VouchStore>,
}

#[uniffi::export]
impl VouchStore {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_verified(&self, fingerprint: String, verified: bool) -> bool {
        self.inner
            .lock()
            .unwrap()
            .set_verified(&fingerprint, verified)
    }

    pub fn is_verified(&self, fingerprint: String) -> bool {
        self.inner.lock().unwrap().is_verified(&fingerprint)
    }

    pub fn set_authenticated_signing_key(&self, fingerprint: String, signing_key: Vec<u8>) -> bool {
        let Ok(sk): Result<[u8; 32], _> = signing_key.try_into() else {
            return false;
        };
        self.inner
            .lock()
            .unwrap()
            .set_authenticated_signing_key(&fingerprint, sk)
    }

    pub fn authenticated_signing_key(&self, fingerprint: String) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .authenticated_signing_key(&fingerprint)
            .map(|k| k.to_vec())
    }

    pub fn record_verified_vouches(
        &self,
        voucher_fingerprint: String,
        entries: Vec<VouchBatchEntryFfi>,
        now_ms: u64,
    ) -> VouchApplyOutcomeFfi {
        let parsed: Vec<proto::VouchBatchEntry> = entries
            .into_iter()
            .filter_map(|e| {
                let sk: [u8; 32] = e.vouchee_signing_key.try_into().ok()?;
                Some(proto::VouchBatchEntry {
                    vouchee_fingerprint: e.vouchee_fingerprint,
                    vouchee_signing_key: sk,
                    timestamp_ms: e.timestamp_ms,
                })
            })
            .collect();
        let outcome = self.inner.lock().unwrap().record_verified_vouches(
            &voucher_fingerprint,
            &parsed,
            now_ms,
        );
        VouchApplyOutcomeFfi {
            accepted_count: outcome.accepted_count as u32,
            newly_bound_signing_keys: outcome
                .newly_bound_signing_keys
                .into_iter()
                .map(|(fingerprint, sk)| VouchBoundKeyFfi {
                    fingerprint,
                    signing_key: sk.to_vec(),
                })
                .collect(),
        }
    }

    pub fn valid_vouchers(&self, vouchee_fingerprint: String, now_ms: u64) -> Vec<VouchRecordFfi> {
        self.inner
            .lock()
            .unwrap()
            .valid_vouchers(&vouchee_fingerprint, now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn valid_voucher_count(&self, vouchee_fingerprint: String, now_ms: u64) -> u32 {
        self.inner
            .lock()
            .unwrap()
            .valid_voucher_count(&vouchee_fingerprint, now_ms)
    }

    pub fn is_vouched(&self, fingerprint: String, now_ms: u64) -> bool {
        self.inner.lock().unwrap().is_vouched(&fingerprint, now_ms)
    }

    pub fn resolve_author_trust(
        &self,
        fingerprint: String,
        is_favorite: bool,
        include_favorite: bool,
        now_ms: u64,
    ) -> FeedAuthorTrustFfi {
        self.inner
            .lock()
            .unwrap()
            .resolve_author_trust(&fingerprint, is_favorite, include_favorite, now_ms)
            .into()
    }

    pub fn select_outbound_batch_candidates(
        &self,
        target_peer_fingerprint: String,
        target_peer_caps_raw: u64,
        candidates: Vec<VouchVerifiedCandidateFfi>,
        now_ms: u64,
    ) -> Vec<VouchVerifiedCandidateFfi> {
        let parsed: Vec<proto::VouchVerifiedCandidate> = candidates
            .into_iter()
            .filter_map(|c| {
                let sk: [u8; 32] = c.signing_key.try_into().ok()?;
                Some(proto::VouchVerifiedCandidate {
                    fingerprint: c.fingerprint,
                    signing_key: sk,
                    verified_at_ms: c.verified_at_ms,
                })
            })
            .collect();
        self.inner
            .lock()
            .unwrap()
            .select_outbound_batch_candidates(
                &target_peer_fingerprint,
                target_peer_caps_raw,
                &parsed,
                now_ms,
            )
            .into_iter()
            .map(|c| VouchVerifiedCandidateFfi {
                fingerprint: c.fingerprint,
                signing_key: c.signing_key.to_vec(),
                verified_at_ms: c.verified_at_ms,
            })
            .collect()
    }

    pub fn mark_batch_sent(&self, target_peer_fingerprint: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .mark_batch_sent(&target_peer_fingerprint, now_ms)
    }

    pub fn export_vouches(&self) -> Vec<VouchExportRowFfi> {
        self.inner
            .lock()
            .unwrap()
            .export_vouches()
            .into_iter()
            .map(|(vouchee_fingerprint, records)| VouchExportRowFfi {
                vouchee_fingerprint,
                records: records.into_iter().map(Into::into).collect(),
            })
            .collect()
    }

    pub fn import_vouches(&self, rows: Vec<VouchExportRowFfi>) {
        let parsed: Vec<(String, Vec<proto::VouchRecord>)> = rows
            .into_iter()
            .map(|row| {
                (
                    row.vouchee_fingerprint,
                    row.records.into_iter().map(Into::into).collect(),
                )
            })
            .collect();
        self.inner.lock().unwrap().import_vouches(&parsed);
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}
