use std::sync::Mutex;

use bitchat_nostr as nostr;
use zeroize::Zeroize;

use crate::nostr::NostrError;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FriendInviteRecord {
    pub version: String,
    pub nickname: String,
    pub noise_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
    pub nostr_npub: String,
    pub nostr_pubkey_hex: String,
    pub binding_signature: Vec<u8>,
    pub ed25519_binding_signature: Option<Vec<u8>>,
}

impl From<nostr::FriendInvite> for FriendInviteRecord {
    fn from(inv: nostr::FriendInvite) -> Self {
        Self {
            version: inv.version,
            nickname: inv.nickname,
            noise_public_key: inv.noise_public_key.to_vec(),
            signing_public_key: inv.signing_public_key.to_vec(),
            nostr_npub: inv.nostr_npub,
            nostr_pubkey_hex: inv.nostr_pubkey_hex,
            binding_signature: inv.binding_signature.to_vec(),
            ed25519_binding_signature: inv.ed25519_binding_signature.map(|s| s.to_vec()),
        }
    }
}

fn to_arr_32(bytes: Vec<u8>) -> Result<[u8; 32], NostrError> {
    bytes.try_into().map_err(|_| NostrError::InvalidPublicKey)
}

fn to_arr_64(bytes: Vec<u8>) -> Result<[u8; 64], NostrError> {
    bytes.try_into().map_err(|_| NostrError::InvalidSignature)
}

#[uniffi::export]
pub fn nostr_is_favorite_control_content(content: String) -> bool {
    nostr::is_favorite_control_content(&content)
}

#[uniffi::export]
pub fn nostr_friend_invite_sign_ed25519_binding(
    ed25519_signing_seed: Vec<u8>,
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    nostr_npub: String,
) -> Result<Vec<u8>, NostrError> {
    let mut seed: [u8; 32] = ed25519_signing_seed
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let nk = to_arr_32(noise_public_key)?;
    let sk = to_arr_32(signing_public_key)?;
    let res = nostr::friend_invite_sign_ed25519_binding(&seed, &nk, &sk, &nostr_npub)
        .map(|s| s.to_vec())
        .map_err(Into::into);
    seed.zeroize();
    res
}

#[uniffi::export]
pub fn nostr_encode_signed_favorite_control(
    nostr_npub: String,
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    binding_signature: Vec<u8>,
    ed25519_binding_signature: Option<Vec<u8>>,
    route_refresh: bool,
) -> Result<String, NostrError> {
    let nk = to_arr_32(noise_public_key)?;
    let sk = to_arr_32(signing_public_key)?;
    let bs = to_arr_64(binding_signature)?;
    let ed = match ed25519_binding_signature {
        Some(bytes) => Some(to_arr_64(bytes)?),
        None => None,
    };
    nostr::encode_signed_favorite_control(&nostr_npub, &nk, &sk, &bs, ed.as_ref(), route_refresh)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_friend_invite_create_signed(
    nickname: String,
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    nostr_private_key_hex: String,
    ed25519_signing_seed: Option<Vec<u8>>,
) -> Result<FriendInviteRecord, NostrError> {
    let nk = to_arr_32(noise_public_key)?;
    let sk = to_arr_32(signing_public_key)?;
    let mut seed_opt = match ed25519_signing_seed {
        Some(bytes) => Some(
            bytes
                .try_into()
                .map_err(|_| NostrError::InvalidPrivateKey)?,
        ),
        None => None,
    };
    let res = nostr::FriendInvite::create_signed(
        &nickname,
        nk,
        sk,
        &nostr_private_key_hex,
        seed_opt.as_ref(),
    )
    .map(Into::into)
    .map_err(Into::into);
    if let Some(ref mut s) = seed_opt {
        s.zeroize();
    }
    res
}

#[uniffi::export]
pub fn nostr_friend_invite_to_universal_url(
    invite: FriendInviteRecord,
    use_fragment: bool,
) -> Result<String, NostrError> {
    let core = record_to_invite(invite)?;
    Ok(core.to_universal_url(use_fragment))
}

#[uniffi::export]
pub fn nostr_friend_invite_to_deep_link_url(
    invite: FriendInviteRecord,
) -> Result<String, NostrError> {
    let core = record_to_invite(invite)?;
    Ok(core.to_deep_link_url())
}

#[uniffi::export]
pub fn nostr_friend_invite_to_favorite_acceptance_payload(
    invite: FriendInviteRecord,
    include_ed25519: bool,
    route_refresh: bool,
) -> Result<String, NostrError> {
    let core = record_to_invite(invite)?;
    core.to_favorite_acceptance_payload(include_ed25519, route_refresh)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_friend_invite_parse_from_text(input: String) -> Option<FriendInviteRecord> {
    nostr::FriendInvite::parse_from_text(&input).map(Into::into)
}

fn record_to_invite(inv: FriendInviteRecord) -> Result<nostr::FriendInvite, NostrError> {
    let nk = to_arr_32(inv.noise_public_key)?;
    let sk = to_arr_32(inv.signing_public_key)?;
    let bs = to_arr_64(inv.binding_signature)?;
    let ed = match inv.ed25519_binding_signature {
        Some(bytes) => Some(to_arr_64(bytes)?),
        None => None,
    };
    nostr::FriendInvite::from_verified_parts(&inv.nickname, nk, sk, &inv.nostr_npub, bs, ed)
        .map_err(Into::into)
}

// --- FavoritesStore FSM ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FavoriteRelationshipRecord {
    pub peer_noise_public_key: Vec<u8>,
    pub peer_nostr_public_key: Option<String>,
    pub peer_nickname: String,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
    pub is_mutual: bool,
    pub favorited_at_ms: i64,
    pub last_updated_ms: i64,
}

impl From<nostr::FavoriteRelationship> for FavoriteRelationshipRecord {
    fn from(r: nostr::FavoriteRelationship) -> Self {
        let is_mutual = r.is_mutual();
        Self {
            peer_noise_public_key: r.peer_noise_public_key.to_vec(),
            peer_nostr_public_key: r.peer_nostr_public_key,
            peer_nickname: r.peer_nickname,
            is_favorite: r.is_favorite,
            they_favorited_us: r.they_favorited_us,
            is_mutual,
            favorited_at_ms: r.favorited_at_ms,
            last_updated_ms: r.last_updated_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FavoritePeerUpdateOutcomeRecord {
    pub state_changed: bool,
    pub relationship: Option<FavoriteRelationshipRecord>,
}

#[derive(Default, uniffi::Object)]
pub struct FavoritesStore {
    inner: Mutex<nostr::FavoritesStore>,
}

#[uniffi::export]
impl FavoritesStore {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(nostr::FavoritesStore::new()),
        }
    }

    #[uniffi::constructor]
    pub fn from_json(raw: String) -> Result<Self, NostrError> {
        let store = nostr::FavoritesStore::from_json(&raw)?;
        Ok(Self {
            inner: Mutex::new(store),
        })
    }

    pub fn len(&self) -> u64 {
        self.inner.lock().unwrap().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn get(&self, noise_public_key: Vec<u8>) -> Option<FavoriteRelationshipRecord> {
        let nk: [u8; 32] = noise_public_key.try_into().ok()?;
        self.inner.lock().unwrap().get(&nk).map(Into::into)
    }

    pub fn is_favorite(&self, noise_public_key: Vec<u8>) -> bool {
        let Ok(nk): Result<[u8; 32], _> = noise_public_key.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().is_favorite(&nk)
    }

    pub fn is_mutual(&self, noise_public_key: Vec<u8>) -> bool {
        let Ok(nk): Result<[u8; 32], _> = noise_public_key.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().is_mutual(&nk)
    }

    pub fn find_by_nostr_pubkey(&self, npub_or_hex: String) -> Option<FavoriteRelationshipRecord> {
        self.inner
            .lock()
            .unwrap()
            .find_by_nostr_pubkey(&npub_or_hex)
            .map(Into::into)
    }

    pub fn find_by_short_peer_id(
        &self,
        short_peer_id: String,
    ) -> Option<FavoriteRelationshipRecord> {
        self.inner
            .lock()
            .unwrap()
            .find_by_short_peer_id(&short_peer_id)
            .map(Into::into)
    }

    pub fn all(&self) -> Vec<FavoriteRelationshipRecord> {
        self.inner
            .lock()
            .unwrap()
            .all()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn our_favorites(&self) -> Vec<FavoriteRelationshipRecord> {
        self.inner
            .lock()
            .unwrap()
            .our_favorites()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn mutual_favorites(&self) -> Vec<FavoriteRelationshipRecord> {
        self.inner
            .lock()
            .unwrap()
            .mutual_favorites()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn add_favorite(
        &self,
        noise_public_key: Vec<u8>,
        peer_nickname: String,
        peer_nostr_pubkey: Option<String>,
        now_ms: i64,
    ) -> Result<FavoriteRelationshipRecord, NostrError> {
        let nk = to_arr_32(noise_public_key)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .add_favorite(nk, &peer_nickname, peer_nostr_pubkey.as_deref(), now_ms)
            .into())
    }

    pub fn establish_mutual_favorite(
        &self,
        noise_public_key: Vec<u8>,
        peer_nickname: String,
        peer_nostr_pubkey: Option<String>,
        now_ms: i64,
    ) -> Result<FavoriteRelationshipRecord, NostrError> {
        let nk = to_arr_32(noise_public_key)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .establish_mutual_favorite(nk, &peer_nickname, peer_nostr_pubkey.as_deref(), now_ms)
            .into())
    }

    pub fn remove_favorite(
        &self,
        noise_public_key: Vec<u8>,
        now_ms: i64,
    ) -> Option<FavoriteRelationshipRecord> {
        let nk: [u8; 32] = noise_public_key.try_into().ok()?;
        self.inner
            .lock()
            .unwrap()
            .remove_favorite(&nk, now_ms)
            .map(Into::into)
    }

    pub fn update_peer_favorited_us(
        &self,
        noise_public_key: Vec<u8>,
        favorited: bool,
        peer_nickname: Option<String>,
        peer_nostr_pubkey: Option<String>,
        now_ms: i64,
    ) -> Result<FavoritePeerUpdateOutcomeRecord, NostrError> {
        let nk = to_arr_32(noise_public_key)?;
        let out = self.inner.lock().unwrap().update_peer_favorited_us(
            nk,
            favorited,
            peer_nickname.as_deref(),
            peer_nostr_pubkey.as_deref(),
            now_ms,
        );
        Ok(FavoritePeerUpdateOutcomeRecord {
            state_changed: out.state_changed,
            relationship: out.relationship.map(Into::into),
        })
    }

    pub fn update_nostr_public_key(
        &self,
        noise_public_key: Vec<u8>,
        nostr_pubkey: String,
        now_ms: i64,
    ) -> bool {
        let Ok(nk): Result<[u8; 32], _> = noise_public_key.try_into() else {
            return false;
        };
        self.inner
            .lock()
            .unwrap()
            .update_nostr_public_key(&nk, &nostr_pubkey, now_ms)
    }

    pub fn clear_relationship(
        &self,
        noise_public_key: Vec<u8>,
    ) -> Option<FavoriteRelationshipRecord> {
        let nk: [u8; 32] = noise_public_key.try_into().ok()?;
        self.inner
            .lock()
            .unwrap()
            .clear_relationship(&nk)
            .map(Into::into)
    }

    pub fn clear_all(&self) {
        self.inner.lock().unwrap().clear_all();
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        self.inner.lock().unwrap().to_json().map_err(Into::into)
    }
}

// --- Anti-Hijacking Admission Evaluators ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FavoriteControlTransportFfi {
    BleMesh {
        sender_noise_public_key: Vec<u8>,
    },
    NostrAccountDm {
        authenticated_sender_pubkey_hex: String,
        resolved_noise_public_key: Option<Vec<u8>>,
    },
    NostrGeohashDm,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FavoriteControlRejectReasonFfi {
    NotFavoriteControl,
    GeohashDmForbidden,
    StoresNotLoaded,
    SenderBlocked,
    SelfSender,
    NpubMismatchWithAuthenticatedSender,
    UnverifiedIdentityBinding,
    NpubOwnedByAnotherPeer,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FavoriteControlAdmissionFfi {
    Admit {
        is_favorite: bool,
        noise_public_key: Vec<u8>,
        bind_nostr_npub: Option<String>,
        verified_signing_public_key: Option<Vec<u8>>,
        pin_signing_key: bool,
        authenticated_over_noise: bool,
        should_send_delivered_ack: bool,
    },
    Reject {
        reason: FavoriteControlRejectReasonFfi,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FavoriteControlAdmissionInputFfi {
    pub content: String,
    pub transport: FavoriteControlTransportFfi,
    pub local_noise_public_key: Vec<u8>,
    pub is_sender_blocked: bool,
    pub stores_loaded: bool,
    pub existing_npub_owner_noise_key: Option<Vec<u8>>,
    pub existing_stored_nostr_pubkey_for_target: Option<String>,
    pub is_locally_known_contact: bool,
    pub pinned_signing_key: Option<Vec<u8>>,
    pub authenticated_noise_signing_key: Option<Vec<u8>>,
}

#[uniffi::export]
pub fn nostr_evaluate_inbound_favorite_control(
    input: FavoriteControlAdmissionInputFfi,
) -> FavoriteControlAdmissionFfi {
    let Ok(local_nk): Result<[u8; 32], _> = input.local_noise_public_key.try_into() else {
        return FavoriteControlAdmissionFfi::Reject {
            reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
        };
    };
    let transport = match input.transport {
        FavoriteControlTransportFfi::BleMesh {
            sender_noise_public_key,
        } => {
            let Ok(nk): Result<[u8; 32], _> = sender_noise_public_key.try_into() else {
                return FavoriteControlAdmissionFfi::Reject {
                    reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
                };
            };
            nostr::FavoriteControlTransport::BleMesh {
                sender_noise_public_key: nk,
            }
        }
        FavoriteControlTransportFfi::NostrAccountDm {
            authenticated_sender_pubkey_hex,
            resolved_noise_public_key,
        } => {
            let resolved = match resolved_noise_public_key {
                Some(bytes) => match bytes.try_into() {
                    Ok(arr) => Some(arr),
                    Err(_) => {
                        return FavoriteControlAdmissionFfi::Reject {
                            reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
                        };
                    }
                },
                None => None,
            };
            nostr::FavoriteControlTransport::NostrAccountDm {
                authenticated_sender_pubkey_hex,
                resolved_noise_public_key: resolved,
            }
        }
        FavoriteControlTransportFfi::NostrGeohashDm => {
            nostr::FavoriteControlTransport::NostrGeohashDm
        }
    };

    let existing_npub_owner_noise_key = match input.existing_npub_owner_noise_key {
        Some(v) => match v.try_into() {
            Ok(arr) => Some(arr),
            Err(_) => {
                return FavoriteControlAdmissionFfi::Reject {
                    reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
                };
            }
        },
        None => None,
    };
    let pinned_signing_key = match input.pinned_signing_key {
        Some(v) => match v.try_into() {
            Ok(arr) => Some(arr),
            Err(_) => {
                return FavoriteControlAdmissionFfi::Reject {
                    reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
                };
            }
        },
        None => None,
    };
    let authenticated_noise_signing_key = match input.authenticated_noise_signing_key {
        Some(v) => match v.try_into() {
            Ok(arr) => Some(arr),
            Err(_) => {
                return FavoriteControlAdmissionFfi::Reject {
                    reason: FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding,
                };
            }
        },
        None => None,
    };

    let core_in = nostr::FavoriteControlAdmissionInput {
        content: input.content,
        transport,
        local_noise_public_key: local_nk,
        is_sender_blocked: input.is_sender_blocked,
        stores_loaded: input.stores_loaded,
        existing_npub_owner_noise_key,
        existing_stored_nostr_pubkey_for_target: input.existing_stored_nostr_pubkey_for_target,
        is_locally_known_contact: input.is_locally_known_contact,
        pinned_signing_key,
        authenticated_noise_signing_key,
    };

    match nostr::evaluate_inbound_favorite_control(&core_in) {
        nostr::FavoriteControlAdmission::Admit {
            is_favorite,
            noise_public_key,
            bind_nostr_npub,
            verified_signing_public_key,
            pin_signing_key,
            authenticated_over_noise,
            should_send_delivered_ack,
        } => FavoriteControlAdmissionFfi::Admit {
            is_favorite,
            noise_public_key: noise_public_key.to_vec(),
            bind_nostr_npub,
            verified_signing_public_key: verified_signing_public_key.map(|k| k.to_vec()),
            pin_signing_key,
            authenticated_over_noise,
            should_send_delivered_ack,
        },
        nostr::FavoriteControlAdmission::Reject { reason } => FavoriteControlAdmissionFfi::Reject {
            reason: match reason {
                nostr::FavoriteControlRejectReason::NotFavoriteControl => {
                    FavoriteControlRejectReasonFfi::NotFavoriteControl
                }
                nostr::FavoriteControlRejectReason::GeohashDmForbidden => {
                    FavoriteControlRejectReasonFfi::GeohashDmForbidden
                }
                nostr::FavoriteControlRejectReason::StoresNotLoaded => {
                    FavoriteControlRejectReasonFfi::StoresNotLoaded
                }
                nostr::FavoriteControlRejectReason::SenderBlocked => {
                    FavoriteControlRejectReasonFfi::SenderBlocked
                }
                nostr::FavoriteControlRejectReason::SelfSender => {
                    FavoriteControlRejectReasonFfi::SelfSender
                }
                nostr::FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender => {
                    FavoriteControlRejectReasonFfi::NpubMismatchWithAuthenticatedSender
                }
                nostr::FavoriteControlRejectReason::UnverifiedIdentityBinding => {
                    FavoriteControlRejectReasonFfi::UnverifiedIdentityBinding
                }
                nostr::FavoriteControlRejectReason::NpubOwnedByAnotherPeer => {
                    FavoriteControlRejectReasonFfi::NpubOwnedByAnotherPeer
                }
            },
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NostrRouteExchangeAdmissionFfi {
    Admit {
        nostr_pubkey_hex: String,
        nostr_npub: String,
        signing_public_key: Vec<u8>,
        pin_signing_key: bool,
        is_route_refresh: bool,
    },
    Reject,
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn nostr_evaluate_route_exchange_inbound(
    payload_utf8: String,
    sender_noise_public_key: Vec<u8>,
    local_noise_public_key: Vec<u8>,
    allow_nostr_route_exchange: bool,
    has_local_consent: bool,
    is_sender_or_nostr_blocked: bool,
    existing_npub_owner_noise_key: Option<Vec<u8>>,
) -> NostrRouteExchangeAdmissionFfi {
    let (Ok(sender_nk), Ok(local_nk)) = (
        sender_noise_public_key.try_into(),
        local_noise_public_key.try_into(),
    ) else {
        return NostrRouteExchangeAdmissionFfi::Reject;
    };
    let owner = match existing_npub_owner_noise_key {
        Some(v) => match v.try_into() {
            Ok(arr) => Some(arr),
            Err(_) => return NostrRouteExchangeAdmissionFfi::Reject,
        },
        None => None,
    };
    match nostr::evaluate_nostr_route_exchange_inbound(
        &payload_utf8,
        &sender_nk,
        &local_nk,
        allow_nostr_route_exchange,
        has_local_consent,
        is_sender_or_nostr_blocked,
        owner,
    ) {
        nostr::NostrRouteExchangeAdmission::Admit {
            nostr_pubkey_hex,
            nostr_npub,
            signing_public_key,
            pin_signing_key,
            is_route_refresh,
        } => NostrRouteExchangeAdmissionFfi::Admit {
            nostr_pubkey_hex,
            nostr_npub,
            signing_public_key: signing_public_key.to_vec(),
            pin_signing_key,
            is_route_refresh,
        },
        nostr::NostrRouteExchangeAdmission::Reject => NostrRouteExchangeAdmissionFfi::Reject,
    }
}

// --- NostrPeerRouteStore ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrPeerRouteRecord {
    pub peer_noise_public_key: Vec<u8>,
    pub nostr_pubkey_hex: String,
    pub peer_nickname: String,
    pub updated_at_ms: i64,
}

impl From<nostr::NostrPeerRoute> for NostrPeerRouteRecord {
    fn from(r: nostr::NostrPeerRoute) -> Self {
        Self {
            peer_noise_public_key: r.peer_noise_public_key.to_vec(),
            nostr_pubkey_hex: r.nostr_pubkey_hex,
            peer_nickname: r.peer_nickname,
            updated_at_ms: r.updated_at_ms,
        }
    }
}

#[derive(uniffi::Object)]
pub struct NostrPeerRouteStore {
    inner: Mutex<nostr::NostrPeerRouteStore>,
}

#[uniffi::export]
impl NostrPeerRouteStore {
    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(nostr::NostrPeerRouteStore::default()),
        }
    }

    #[uniffi::constructor]
    pub fn new(max_routes: u32) -> Self {
        Self {
            inner: Mutex::new(nostr::NostrPeerRouteStore::new(max_routes as usize)),
        }
    }

    #[uniffi::constructor]
    pub fn from_json(raw: String, max_routes: u32) -> Result<Self, NostrError> {
        let store = nostr::NostrPeerRouteStore::from_json(&raw, max_routes as usize)?;
        Ok(Self {
            inner: Mutex::new(store),
        })
    }

    pub fn len(&self) -> u64 {
        self.inner.lock().unwrap().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn upsert(
        &self,
        peer_noise_public_key: Vec<u8>,
        nostr_pubkey_or_npub: String,
        peer_nickname: String,
        now_ms: i64,
        authenticated_over_noise: bool,
    ) -> bool {
        let Ok(nk): Result<[u8; 32], _> = peer_noise_public_key.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().upsert(
            nk,
            &nostr_pubkey_or_npub,
            &peer_nickname,
            now_ms,
            authenticated_over_noise,
        )
    }

    pub fn route_for_noise_key(&self, noise_public_key: Vec<u8>) -> Option<NostrPeerRouteRecord> {
        let nk: [u8; 32] = noise_public_key.try_into().ok()?;
        self.inner
            .lock()
            .unwrap()
            .route_for_noise_key(&nk)
            .map(Into::into)
    }

    pub fn route_for_nostr_pubkey(&self, npub_or_hex: String) -> Option<NostrPeerRouteRecord> {
        self.inner
            .lock()
            .unwrap()
            .route_for_nostr_pubkey(&npub_or_hex)
            .map(Into::into)
    }

    pub fn route_for_short_peer_id(&self, short_peer_id: String) -> Option<NostrPeerRouteRecord> {
        self.inner
            .lock()
            .unwrap()
            .route_for_short_peer_id(&short_peer_id)
            .map(Into::into)
    }

    pub fn remove(&self, noise_public_key: Vec<u8>) -> Option<NostrPeerRouteRecord> {
        let nk: [u8; 32] = noise_public_key.try_into().ok()?;
        self.inner.lock().unwrap().remove(&nk).map(Into::into)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn all(&self) -> Vec<NostrPeerRouteRecord> {
        self.inner
            .lock()
            .unwrap()
            .all()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        self.inner.lock().unwrap().to_json().map_err(Into::into)
    }
}

// --- Offline FavoriteNotificationQueue ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingFavoriteNotificationRecord {
    pub peer_id: String,
    pub is_favorite: bool,
    pub cached_nostr_npub: Option<String>,
    pub sender_nostr_pubkey_hex: Option<String>,
    pub custom_favorite_payload: Option<String>,
}

impl From<nostr::PendingFavoriteNotification> for PendingFavoriteNotificationRecord {
    fn from(p: nostr::PendingFavoriteNotification) -> Self {
        Self {
            peer_id: p.peer_id,
            is_favorite: p.is_favorite,
            cached_nostr_npub: p.cached_nostr_npub,
            sender_nostr_pubkey_hex: p.sender_nostr_pubkey_hex,
            custom_favorite_payload: p.custom_favorite_payload,
        }
    }
}

#[derive(Default, uniffi::Object)]
pub struct FavoriteNotificationQueue {
    inner: Mutex<nostr::FavoriteNotificationQueue>,
}

#[uniffi::export]
impl FavoriteNotificationQueue {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(nostr::FavoriteNotificationQueue::new()),
        }
    }

    pub fn len(&self) -> u64 {
        self.inner.lock().unwrap().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn enqueue(
        &self,
        peer_id: String,
        is_favorite: bool,
        cached_nostr_npub: Option<String>,
        sender_nostr_pubkey_hex: Option<String>,
        custom_favorite_payload: Option<String>,
    ) {
        self.inner.lock().unwrap().enqueue(
            &peer_id,
            is_favorite,
            cached_nostr_npub.as_deref(),
            sender_nostr_pubkey_hex.as_deref(),
            custom_favorite_payload.as_deref(),
        );
    }

    pub fn peek_for_peer(&self, peer_id: String) -> Option<PendingFavoriteNotificationRecord> {
        self.inner
            .lock()
            .unwrap()
            .peek_for_peer(&peer_id)
            .map(Into::into)
    }

    pub fn prune_mismatched_sender(&self, current_sender_pubkey_hex: String) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .prune_mismatched_sender(&current_sender_pubkey_hex) as u64
    }

    pub fn take_ready_for_peer(
        &self,
        peer_id: String,
        current_sender_pubkey_hex: Option<String>,
    ) -> Option<PendingFavoriteNotificationRecord> {
        self.inner
            .lock()
            .unwrap()
            .take_ready_for_peer(&peer_id, current_sender_pubkey_hex.as_deref())
            .map(Into::into)
    }

    pub fn take_all_ready(
        &self,
        current_sender_pubkey_hex: Option<String>,
    ) -> Vec<PendingFavoriteNotificationRecord> {
        self.inner
            .lock()
            .unwrap()
            .take_all_ready(current_sender_pubkey_hex.as_deref())
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn cancel(&self, peer_id: String) -> bool {
        self.inner.lock().unwrap().cancel(&peer_id)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn peek_all(&self) -> Vec<PendingFavoriteNotificationRecord> {
        self.inner
            .lock()
            .unwrap()
            .peek_all()
            .into_iter()
            .map(Into::into)
            .collect()
    }
}
