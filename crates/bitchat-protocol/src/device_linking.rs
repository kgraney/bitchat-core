//! Sans-I/O multi-device linking state machine matching iOS `DeviceLinkingService.swift`.
//!
//! Tracks paired devices, short-lived pending pairing offers (5 min), and the
//! `implicit_relink_blocked` anti-relink guard after explicit device unlinking.

/// Default lifetime of a device-linking offer (5 minutes, in milliseconds).
pub const DEVICE_LINK_OFFER_LIFETIME_MS: u64 = 5 * 60 * 1000;

/// A confirmed paired device sharing the local Noise/Ed25519/Nostr identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedDeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub linked_at_ms: u64,
}

/// An unconfirmed short-lived pairing offer awaiting secondary-device adoption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLinkOffer {
    pub id: String,
    pub expected_device_name: String,
    pub expected_platform: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Sans-I/O multi-device pairing state machine.
///
/// Key invariants:
/// - Pending offers never activate NIP-17 self-copy fanout (`has_linked_devices()` is false).
/// - Removing a linked device sets `implicit_relink_blocked = true` so a still-keyed unlinked
///   peer sending a NIP-17 self-copy cannot silently re-link itself.
/// - Explicit link confirmation (`confirm_link_offer`, `record_linked_device`) or panic wipe
///   clears `implicit_relink_blocked`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeviceLinkingState {
    linked_devices: Vec<LinkedDeviceRecord>,
    pending_offers: Vec<PendingLinkOffer>,
    implicit_relink_blocked: bool,
}

impl DeviceLinkingState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_persisted(
        linked_devices: Vec<LinkedDeviceRecord>,
        implicit_relink_blocked: bool,
    ) -> Self {
        Self {
            linked_devices,
            pending_offers: Vec::new(),
            implicit_relink_blocked,
        }
    }

    pub fn linked_devices(&self) -> &[LinkedDeviceRecord] {
        &self.linked_devices
    }

    pub fn pending_offers(&self) -> &[PendingLinkOffer] {
        &self.pending_offers
    }

    pub fn is_implicit_relink_blocked(&self) -> bool {
        self.implicit_relink_blocked
    }

    /// True iff at least one device has completed pairing (activates NIP-17 self-copy fanout).
    pub fn has_linked_devices(&self) -> bool {
        !self.linked_devices.is_empty()
    }

    /// True iff at least one pending offer is still valid at `now_ms`.
    pub fn has_pending_link_offer(&self, now_ms: u64) -> bool {
        self.pending_offers
            .iter()
            .any(|offer| offer.expires_at_ms >= now_ms)
    }

    /// Removes pending offers whose `expires_at_ms < now_ms`.
    pub fn prune_expired_offers(&mut self, now_ms: u64) {
        self.pending_offers
            .retain(|offer| offer.expires_at_ms >= now_ms);
    }

    /// Registers a newly generated offer (pruning expired ones first).
    pub fn register_pending_offer(
        &mut self,
        id: String,
        source_platform: &str,
        now_ms: u64,
    ) -> PendingLinkOffer {
        self.prune_expired_offers(now_ms);
        let (expected_device_name, expected_platform) = if source_platform == "iOS" {
            ("Linked Mac / Device".to_string(), "macOS".to_string())
        } else {
            ("Linked iPhone / Device".to_string(), "iOS".to_string())
        };
        let offer = PendingLinkOffer {
            id,
            expected_device_name,
            expected_platform,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(DEVICE_LINK_OFFER_LIFETIME_MS),
        };
        self.pending_offers.push(offer.clone());
        offer
    }

    /// Cancels a pending offer without marking it linked.
    pub fn cancel_pending_offer(&mut self, offer_id: &str) -> bool {
        let before = self.pending_offers.len();
        self.pending_offers.retain(|o| o.id != offer_id);
        self.pending_offers.len() != before
    }

    /// Promotes a specific pending offer to a confirmed `LinkedDeviceRecord`.
    pub fn confirm_link_offer(
        &mut self,
        offer_id: &str,
        device_name: Option<String>,
        platform: Option<String>,
        now_ms: u64,
    ) -> Option<LinkedDeviceRecord> {
        self.prune_expired_offers(now_ms);
        let idx = self.pending_offers.iter().position(|o| o.id == offer_id)?;
        let offer = self.pending_offers.remove(idx);
        let record = LinkedDeviceRecord {
            id: offer.id,
            name: device_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(offer.expected_device_name),
            platform: platform
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(offer.expected_platform),
            linked_at_ms: now_ms,
        };
        self.record_linked_device(record.clone());
        Some(record)
    }

    /// Promotes the oldest unexpired pending offer (e.g., on first verified NIP-17 self-copy).
    pub fn confirm_oldest_pending_offer(&mut self, now_ms: u64) -> Option<LinkedDeviceRecord> {
        self.prune_expired_offers(now_ms);
        let first_id = self.pending_offers.first()?.id.clone();
        self.confirm_link_offer(&first_id, None, None, now_ms)
    }

    /// Explicitly records a paired device (clearing any prior `implicit_relink_blocked` guard).
    pub fn record_linked_device(&mut self, record: LinkedDeviceRecord) {
        self.implicit_relink_blocked = false;
        self.pending_offers.retain(|o| o.id != record.id);
        if let Some(existing) = self.linked_devices.iter_mut().find(|d| d.id == record.id) {
            *existing = record;
        } else {
            self.linked_devices.push(record);
        }
    }

    /// Records a generic linked device when a cryptographically verified NIP-17 self-copy
    /// arrives from a paired device whose explicit pending offer already expired.
    /// Blocked unconditionally if `implicit_relink_blocked` is true or a device is already linked.
    pub fn record_implicit_linked_device_if_needed(
        &mut self,
        record_id: String,
        local_platform: &str,
        now_ms: u64,
    ) -> bool {
        if self.has_linked_devices() || self.implicit_relink_blocked {
            return false;
        }
        let (name, platform) = if local_platform == "iOS" {
            ("Linked Mac / Device".to_string(), "macOS".to_string())
        } else {
            ("Linked iPhone / Device".to_string(), "iOS".to_string())
        };
        self.linked_devices.push(LinkedDeviceRecord {
            id: record_id,
            name,
            platform,
            linked_at_ms: now_ms,
        });
        true
    }

    /// Removes a linked device (or cancels a matching pending offer).
    /// When an actual linked device is removed, sets `implicit_relink_blocked = true`.
    pub fn remove_linked_device(&mut self, id: &str) -> bool {
        let before_linked = self.linked_devices.len();
        self.linked_devices.retain(|d| d.id != id);
        let removed_linked = self.linked_devices.len() != before_linked;
        if removed_linked {
            self.implicit_relink_blocked = true;
        }
        let removed_pending = self.cancel_pending_offer(id);
        removed_linked || removed_pending
    }

    /// Panic-wipe hook: erases all linked devices, pending offers, and unlink flags.
    pub fn reset_for_panic(&mut self) {
        self.linked_devices.clear();
        self.pending_offers.clear();
        self.implicit_relink_blocked = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_lifecycle_unlink_blocks_implicit_relink_until_explicit_pair() {
        let mut st = DeviceLinkingState::new();
        assert!(!st.has_linked_devices());

        let offer = st.register_pending_offer("off-1".into(), "iOS", 1_000);
        assert!(st.has_pending_link_offer(1_000));
        assert!(!st.has_linked_devices());
        assert_eq!(offer.expected_platform, "macOS");

        // Confirm promotes offer -> linked device
        let linked = st.confirm_link_offer("off-1", None, None, 2_000).unwrap();
        assert_eq!(linked.id, "off-1");
        assert!(st.has_linked_devices());
        assert!(!st.has_pending_link_offer(2_000));

        // Unlink sets implicit_relink_blocked
        assert!(st.remove_linked_device("off-1"));
        assert!(!st.has_linked_devices());
        assert!(st.is_implicit_relink_blocked());

        // Stale self-copy cannot silently re-link
        assert!(!st.record_implicit_linked_device_if_needed("imp-1".into(), "iOS", 3_000));
        assert!(!st.has_linked_devices());

        // Explicit new link clears the block
        st.record_linked_device(LinkedDeviceRecord {
            id: "dev-2".into(),
            name: "Work Mac".into(),
            platform: "macOS".into(),
            linked_at_ms: 4_000,
        });
        assert!(!st.is_implicit_relink_blocked());
        assert!(st.has_linked_devices());

        // Panic clears everything
        st.reset_for_panic();
        assert!(!st.has_linked_devices());
        assert!(!st.is_implicit_relink_blocked());
        assert!(st.record_implicit_linked_device_if_needed("imp-2".into(), "iOS", 5_000));
        assert!(st.has_linked_devices());
    }
}
