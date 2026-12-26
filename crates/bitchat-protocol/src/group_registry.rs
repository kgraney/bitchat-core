//! Sans-I/O private-group registry implementing the shared invariants of iOS `GroupStore.swift`
//! and Android `GroupStore.kt`:
//! - Well-formedness validation (unique 64-hex fingerprints & unique 32-byte signing keys)
//! - Admin normalization (founder always included) & founder pinning
//! - Group quotas (`64` total, `8` unsolicited, `2` unsolicited per creator)
//! - Departed-epoch LRU floor (`128` entries) blocking stale replay
//! - Sticky `Invite` pending key deliveries & short-peer-ID lookup
//! - Anti-hijacking verified member Nostr bindings & O(1) reverse lookup
//! - Epoch rotation & cold-load snapshot merge without clobbering live mutations

use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{
    group_peer_id, is_lowercase_hex_64, is_valid_group_name, BitchatGroup, GroupMember,
    GROUP_ID_LENGTH, GROUP_KEY_LENGTH, GROUP_MAX_EPOCH, GROUP_MAX_GROUPS, GROUP_MAX_MEMBERS,
    GROUP_MAX_UNSOLICITED, GROUP_MAX_UNSOLICITED_PER_CREATOR,
};

use crate::groups_delivery::PendingKeyDeliveryKind;

/// Maximum departed group tombstones kept in the LRU floor (`GROUP_MAX_GROUPS * 2 = 128`).
pub const GROUP_MAX_DEPARTED: usize = GROUP_MAX_GROUPS * 2;

/// Pending key delivery obligation owed to a group member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingKeyDelivery {
    pub kind: PendingKeyDeliveryKind,
    pub epoch: u32,
}

/// Verified bidirectional Ed25519 <-> Nostr pubkey binding for a group member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMemberNostrBinding {
    pub signing_key: [u8; 32],
    pub nostr_pubkey_hex: String,
}

/// Complete registry record for one private group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRegistryRecord {
    pub group: BitchatGroup,
    pub key: [u8; GROUP_KEY_LENGTH],
    pub is_unsolicited: bool,
    pub is_unseen: bool,
    pub pending: HashMap<String, PendingKeyDelivery>,
    pub verified_routes: HashMap<String, VerifiedMemberNostrBinding>,
    pub added_at_ms: i64,
}

/// Serializable snapshot of [`GroupRegistry`] for durable host storage & cold-load merging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupRegistrySnapshot {
    pub records: Vec<GroupRegistryRecord>,
    pub departed_epochs: Vec<([u8; GROUP_ID_LENGTH], u32)>,
}

/// Outcome of inserting or updating a group in [`GroupRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupUpsertOutcome {
    Inserted,
    Updated,
    RejectedMalformed,
    RejectedWrongCreator,
    RejectedDeparted,
    RejectedQuotaFull,
}

/// Sans-I/O private-group registry.
#[derive(Debug, Clone, Default)]
pub struct GroupRegistry {
    records: Vec<GroupRegistryRecord>,
    departed_epochs: VecDeque<([u8; GROUP_ID_LENGTH], u32)>,
}

fn is_strict_well_formed(group: &BitchatGroup) -> bool {
    if group.epoch == 0 || group.epoch > GROUP_MAX_EPOCH {
        return false;
    }
    if !is_valid_group_name(&group.name) {
        return false;
    }
    if group.members.is_empty() || group.members.len() > GROUP_MAX_MEMBERS {
        return false;
    }
    let mut seen_fps = HashSet::with_capacity(group.members.len());
    let mut seen_keys = HashSet::with_capacity(group.members.len());
    for m in &group.members {
        if !is_lowercase_hex_64(&m.fingerprint) || !seen_fps.insert(m.fingerprint.as_str()) {
            return false;
        }
        if !seen_keys.insert(m.signing_key) {
            return false;
        }
    }
    group.member(&group.creator_fingerprint).is_some()
}

fn normalize_group_admins(group: &mut BitchatGroup) {
    let member_fps: HashSet<&str> = group
        .members
        .iter()
        .map(|m| m.fingerprint.as_str())
        .collect();
    let mut normalized: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    if seen.insert(group.creator_fingerprint.clone()) {
        normalized.push(group.creator_fingerprint.clone());
    }
    for fp in &group.admin_fingerprints {
        let lower = fp.trim().to_ascii_lowercase();
        if member_fps.contains(lower.as_str()) && seen.insert(lower.clone()) {
            normalized.push(lower);
        }
    }
    group.admin_fingerprints = normalized;
}

fn reconcile_record(record: &mut GroupRegistryRecord) {
    normalize_group_admins(&mut record.group);
    let member_keys: HashMap<String, [u8; 32]> = record
        .group
        .members
        .iter()
        .map(|m| (m.fingerprint.clone(), m.signing_key))
        .collect();
    record
        .pending
        .retain(|fp, _| member_keys.contains_key(fp.as_str()));
    record.verified_routes.retain(|fp, binding| {
        member_keys
            .get(fp.as_str())
            .is_some_and(|sk| *sk == binding.signing_key)
    });
    // Verified Nostr routes always take precedence over unverified roster claims, and no
    // unverified member may claim a Nostr pubkey already held by another member's verified route.
    let verified_pubkeys: HashSet<String> = record
        .verified_routes
        .values()
        .map(|b| b.nostr_pubkey_hex.trim().to_ascii_lowercase())
        .collect();
    for member in &mut record.group.members {
        if let Some(binding) = record.verified_routes.get(&member.fingerprint) {
            member.nostr_pubkey_hex = Some(binding.nostr_pubkey_hex.trim().to_ascii_lowercase());
        } else if let Some(ref claimed) = member.nostr_pubkey_hex {
            let norm = claimed.trim().to_ascii_lowercase();
            if verified_pubkeys.contains(&norm) {
                member.nostr_pubkey_hex = None;
            }
        }
    }
}

impl GroupRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[GroupRegistryRecord] {
        &self.records
    }

    pub fn record_by_group_id(
        &self,
        group_id: &[u8; GROUP_ID_LENGTH],
    ) -> Option<&GroupRegistryRecord> {
        self.records.iter().find(|r| &r.group.group_id == group_id)
    }

    pub fn record_by_conversation_id(&self, conversation_id: &str) -> Option<&GroupRegistryRecord> {
        self.records
            .iter()
            .find(|r| group_peer_id(&r.group.group_id) == conversation_id)
    }

    pub fn departed_epoch(&self, group_id: &[u8; GROUP_ID_LENGTH]) -> Option<u32> {
        self.departed_epochs
            .iter()
            .find(|(id, _)| id == group_id)
            .map(|(_, ep)| *ep)
    }

    pub fn is_removed(&self, group_id: &[u8; GROUP_ID_LENGTH], through_epoch: u32) -> bool {
        self.departed_epoch(group_id)
            .is_some_and(|dep| through_epoch <= dep)
    }

    /// Inserts or updates a group record enforcing well-formedness, founder pinning,
    /// departed-epoch replay rejection, quotas, and verified-route / pending reconciliation.
    pub fn upsert(
        &mut self,
        mut group: BitchatGroup,
        key: [u8; GROUP_KEY_LENGTH],
        is_unsolicited: bool,
        added_at_ms: i64,
    ) -> GroupUpsertOutcome {
        if !is_strict_well_formed(&group) {
            return GroupUpsertOutcome::RejectedMalformed;
        }
        if self.is_removed(&group.group_id, group.epoch) {
            return GroupUpsertOutcome::RejectedDeparted;
        }
        normalize_group_admins(&mut group);

        if let Some(existing) = self
            .records
            .iter_mut()
            .find(|r| r.group.group_id == group.group_id)
        {
            if !existing.group.has_same_creator(&group) {
                return GroupUpsertOutcome::RejectedWrongCreator;
            }
            existing.group = group;
            existing.key = key;
            if !is_unsolicited {
                existing.is_unsolicited = false;
            }
            reconcile_record(existing);
            let gid = existing.group.group_id;
            self.departed_epochs.retain(|(id, _)| id != &gid);
            return GroupUpsertOutcome::Updated;
        }

        // New group quota checks.
        if self.records.len() >= GROUP_MAX_GROUPS {
            return GroupUpsertOutcome::RejectedQuotaFull;
        }
        if is_unsolicited {
            let total_unsolicited = self.records.iter().filter(|r| r.is_unsolicited).count();
            if total_unsolicited >= GROUP_MAX_UNSOLICITED {
                return GroupUpsertOutcome::RejectedQuotaFull;
            }
            let creator_unsolicited = self
                .records
                .iter()
                .filter(|r| {
                    r.is_unsolicited && r.group.creator_fingerprint == group.creator_fingerprint
                })
                .count();
            if creator_unsolicited >= GROUP_MAX_UNSOLICITED_PER_CREATOR {
                return GroupUpsertOutcome::RejectedQuotaFull;
            }
        }

        let gid = group.group_id;
        let mut record = GroupRegistryRecord {
            group,
            key,
            is_unsolicited,
            is_unseen: is_unsolicited,
            pending: HashMap::new(),
            verified_routes: HashMap::new(),
            added_at_ms,
        };
        reconcile_record(&mut record);
        self.departed_epochs.retain(|(id, _)| id != &gid);
        self.records.push(record);
        GroupUpsertOutcome::Inserted
    }

    /// Removes a group and records `max(previous, through_epoch)` in the bounded departed LRU (128).
    pub fn remove_group(&mut self, group_id: &[u8; GROUP_ID_LENGTH], through_epoch: u32) -> bool {
        let existed = self.records.iter().any(|r| &r.group.group_id == group_id);
        self.records.retain(|r| &r.group.group_id != group_id);

        let prev = self.departed_epoch(group_id).unwrap_or(0);
        let floor = prev.max(through_epoch);
        self.departed_epochs.retain(|(id, _)| id != group_id);
        if self.departed_epochs.len() >= GROUP_MAX_DEPARTED {
            self.departed_epochs.pop_front();
        }
        self.departed_epochs.push_back((*group_id, floor));
        existed
    }

    pub fn mark_seen(&mut self, group_id: &[u8; GROUP_ID_LENGTH]) -> bool {
        if let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        {
            rec.is_unseen = false;
            true
        } else {
            false
        }
    }

    /// Marks local participation (e.g., user sent a message or managed the group), clearing
    /// `is_unsolicited` and `is_unseen` and freeing unsolicited quota slots.
    pub fn mark_participated(&mut self, group_id: &[u8; GROUP_ID_LENGTH]) -> bool {
        if let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        {
            rec.is_unsolicited = false;
            rec.is_unseen = false;
            true
        } else {
            false
        }
    }

    /// Records pending key deliveries with sticky `Invite` preservation (an existing `Invite`
    /// never downgrades to `KeyUpdate`; non-members are ignored).
    pub fn record_pending_key_deliveries(
        &mut self,
        group_id: &[u8; GROUP_ID_LENGTH],
        deliveries: &[(String, PendingKeyDeliveryKind)],
        epoch: u32,
    ) -> bool {
        let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        else {
            return false;
        };
        for (raw_fp, kind) in deliveries {
            let fp = raw_fp.trim().to_ascii_lowercase();
            if rec.group.member(&fp).is_none() {
                continue;
            }
            let next = match rec.pending.get(&fp) {
                Some(existing) => PendingKeyDelivery {
                    kind: if existing.kind == PendingKeyDeliveryKind::Invite {
                        PendingKeyDeliveryKind::Invite
                    } else {
                        *kind
                    },
                    epoch: existing.epoch.max(epoch),
                },
                None => PendingKeyDelivery { kind: *kind, epoch },
            };
            rec.pending.insert(fp, next);
        }
        true
    }

    pub fn clear_pending_key_deliveries(
        &mut self,
        group_id: &[u8; GROUP_ID_LENGTH],
        fingerprints: &[String],
    ) -> usize {
        let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        else {
            return 0;
        };
        let mut removed = 0;
        for raw_fp in fingerprints {
            let fp = raw_fp.trim().to_ascii_lowercase();
            if rec.pending.remove(&fp).is_some() {
                removed += 1;
            }
        }
        removed
    }

    /// Returns distinct member fingerprints with pending key deliveries whose lowercased
    /// 64-hex fingerprint starts with `short_peer_id` (16 lowercase hex chars).
    pub fn pending_fingerprints_matching_short_peer_id(&self, short_peer_id: &str) -> Vec<String> {
        let prefix = short_peer_id.trim().to_ascii_lowercase();
        if prefix.len() != 16 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Vec::new();
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rec in &self.records {
            for fp in rec.pending.keys() {
                if fp.starts_with(&prefix) && seen.insert(fp.clone()) {
                    out.push(fp.clone());
                }
            }
        }
        bitchat_wire::compact_sort_unstable_by(&mut out, String::cmp);
        out
    }

    /// Rotates a group to `epoch + 1` with `new_key`, updating roster/admins, clearing
    /// `is_unsolicited`, marking every member except `own_fingerprint` as pending (preserving
    /// sticky `Invite` and marking `invited_fingerprints` as `Invite`), and reconciling bindings.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_key(
        &mut self,
        group_id: &[u8; GROUP_ID_LENGTH],
        new_key: [u8; GROUP_KEY_LENGTH],
        members: Vec<GroupMember>,
        admin_fingerprints: Vec<String>,
        own_fingerprint: &str,
        invited_fingerprints: &[String],
        crew_mode_enabled: Option<bool>,
    ) -> Option<GroupRegistryRecord> {
        let rec = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)?;
        if rec.group.epoch >= GROUP_MAX_EPOCH {
            return None;
        }

        let mut next_group = BitchatGroup {
            group_id: rec.group.group_id,
            name: rec.group.name.clone(),
            epoch: rec.group.epoch + 1,
            members,
            creator_fingerprint: rec.group.creator_fingerprint.clone(),
            admin_fingerprints,
            crew_mode_enabled: crew_mode_enabled.unwrap_or(rec.group.crew_mode_enabled),
        };
        if !is_strict_well_formed(&next_group) || !rec.group.has_same_creator(&next_group) {
            return None;
        }
        normalize_group_admins(&mut next_group);

        let own = own_fingerprint.trim().to_ascii_lowercase();
        let invited: HashSet<String> = invited_fingerprints
            .iter()
            .map(|f| f.trim().to_ascii_lowercase())
            .collect();

        let next_epoch = next_group.epoch;
        let prev_pending = std::mem::take(&mut rec.pending);
        let mut next_pending = HashMap::new();
        for m in &next_group.members {
            if m.fingerprint == own {
                continue;
            }
            let was_invite = prev_pending
                .get(&m.fingerprint)
                .is_some_and(|p| p.kind == PendingKeyDeliveryKind::Invite);
            let kind = if was_invite || invited.contains(&m.fingerprint) {
                PendingKeyDeliveryKind::Invite
            } else {
                PendingKeyDeliveryKind::KeyUpdate
            };
            next_pending.insert(
                m.fingerprint.clone(),
                PendingKeyDelivery {
                    kind,
                    epoch: next_epoch,
                },
            );
        }

        rec.group = next_group;
        rec.key = new_key;
        rec.is_unsolicited = false;
        rec.is_unseen = false;
        rec.pending = next_pending;
        reconcile_record(rec);
        Some(rec.clone())
    }

    /// Anti-hijacking verified member Nostr pubkey binding:
    /// - Validates `nostr_pubkey_hex` as 64 lowercase hex and matches `(member_fp, signing_key)`.
    /// - Rejects (`false`) if another member in the same group already holds a verified binding
    ///   for `nostr_pubkey_hex`.
    /// - Scrubs any *unverified* `nostr_pubkey_hex` on other members claiming this pubkey.
    pub fn record_verified_member_nostr_pubkey(
        &mut self,
        group_id: &[u8; GROUP_ID_LENGTH],
        member_fingerprint: &str,
        signing_key: [u8; 32],
        nostr_pubkey_hex: &str,
    ) -> bool {
        let pubkey = nostr_pubkey_hex.trim().to_ascii_lowercase();
        if !is_lowercase_hex_64(&pubkey) {
            return false;
        }
        let fp = member_fingerprint.trim().to_ascii_lowercase();
        let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        else {
            return false;
        };
        if !rec
            .group
            .members
            .iter()
            .any(|m| m.fingerprint == fp && m.signing_key == signing_key)
        {
            return false;
        }
        // Reject hijacking another member's already-verified Nostr pubkey.
        if rec.verified_routes.iter().any(|(other_fp, binding)| {
            other_fp != &fp && binding.nostr_pubkey_hex.eq_ignore_ascii_case(&pubkey)
        }) {
            return false;
        }
        rec.verified_routes.insert(
            fp,
            VerifiedMemberNostrBinding {
                signing_key,
                nostr_pubkey_hex: pubkey,
            },
        );
        reconcile_record(rec);
        true
    }

    /// Reverse lookup of all `(group_id, member)` pairs holding a verified binding for `nostr_pubkey_hex`.
    pub fn verified_members_for_nostr_pubkey(
        &self,
        nostr_pubkey_hex: &str,
    ) -> Vec<([u8; GROUP_ID_LENGTH], GroupMember)> {
        let pubkey = nostr_pubkey_hex.trim().to_ascii_lowercase();
        if !is_lowercase_hex_64(&pubkey) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for rec in &self.records {
            for (fp, binding) in &rec.verified_routes {
                if binding.nostr_pubkey_hex == pubkey {
                    if let Some(member) = rec
                        .group
                        .members
                        .iter()
                        .find(|m| &m.fingerprint == fp && m.signing_key == binding.signing_key)
                    {
                        out.push((rec.group.group_id, member.clone()));
                    }
                }
            }
        }
        out
    }

    /// Updates member Nostr pubkeys (only filling `None` unless `overwrite_existing == true`).
    /// If `overwrite_existing` changes a member's pubkey away from a verified binding, drops the
    /// superseded verified binding.
    pub fn update_member_nostr_pubkeys(
        &mut self,
        group_id: &[u8; GROUP_ID_LENGTH],
        updates: &[(String, String)],
        overwrite_existing: bool,
    ) -> usize {
        let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| &r.group.group_id == group_id)
        else {
            return 0;
        };
        let mut updated = 0;
        for (raw_fp, raw_pk) in updates {
            let fp = raw_fp.trim().to_ascii_lowercase();
            let pk = raw_pk.trim().to_ascii_lowercase();
            if !is_lowercase_hex_64(&pk) {
                continue;
            }
            // Never allow an unverified update to hijack another member's verified Nostr pubkey.
            if rec.verified_routes.iter().any(|(other_fp, binding)| {
                other_fp != &fp && binding.nostr_pubkey_hex.eq_ignore_ascii_case(&pk)
            }) {
                continue;
            }
            let Some(member) = rec.group.members.iter_mut().find(|m| m.fingerprint == fp) else {
                continue;
            };
            if member.nostr_pubkey_hex.is_some() && !overwrite_existing {
                continue;
            }
            if member.nostr_pubkey_hex.as_deref() == Some(pk.as_str()) {
                continue;
            }
            if let Some(verified) = rec.verified_routes.get(&fp) {
                if verified.nostr_pubkey_hex != pk {
                    rec.verified_routes.remove(&fp);
                }
            }
            member.nostr_pubkey_hex = Some(pk);
            updated += 1;
        }
        updated
    }

    pub fn export_snapshot(&self) -> GroupRegistrySnapshot {
        GroupRegistrySnapshot {
            records: self.records.clone(),
            departed_epochs: self.departed_epochs.iter().copied().collect(),
        }
    }

    /// Cold-load merges a persisted snapshot without clobbering already-present live records.
    pub fn import_snapshot(&mut self, snapshot: GroupRegistrySnapshot) -> usize {
        for (gid, dep_epoch) in snapshot.departed_epochs {
            let prev = self.departed_epoch(&gid).unwrap_or(0);
            let floor = prev.max(dep_epoch);
            self.departed_epochs.retain(|(id, _)| id != &gid);
            if self.departed_epochs.len() >= GROUP_MAX_DEPARTED {
                self.departed_epochs.pop_front();
            }
            self.departed_epochs.push_back((gid, floor));
        }

        let mut imported = 0;
        for mut rec in snapshot.records {
            if !is_strict_well_formed(&rec.group) {
                continue;
            }
            if self.records.len() >= GROUP_MAX_GROUPS {
                continue;
            }
            if self
                .records
                .iter()
                .any(|live| live.group.group_id == rec.group.group_id)
            {
                continue;
            }
            if self.is_removed(&rec.group.group_id, rec.group.epoch) {
                continue;
            }
            reconcile_record(&mut rec);
            self.records.push(rec);
            imported += 1;
        }
        imported
    }

    /// Backup-restore merge matching iOS `GroupStore.restoreFromBackupBatch`:
    /// imports unseen groups AND upgrades already-live groups whenever `backup.epoch >= current.epoch`
    /// taking only the group and its key from the backup so pending key deliveries and verified
    /// routes survive, while preserving founder pinning (`has_same_creator`), departed-epoch floors, and strict
    /// roster well-formedness.
    pub fn restore_from_backup_snapshot(&mut self, snapshot: GroupRegistrySnapshot) -> usize {
        for (gid, dep_epoch) in snapshot.departed_epochs {
            let prev = self.departed_epoch(&gid).unwrap_or(0);
            let floor = prev.max(dep_epoch);
            self.departed_epochs.retain(|(id, _)| id != &gid);
            if self.departed_epochs.len() >= GROUP_MAX_DEPARTED {
                self.departed_epochs.pop_front();
            }
            self.departed_epochs.push_back((gid, floor));
        }

        let mut restored = 0;
        for mut rec in snapshot.records {
            if !is_strict_well_formed(&rec.group) {
                continue;
            }
            if self.is_removed(&rec.group.group_id, rec.group.epoch) {
                continue;
            }
            if let Some(pos) = self
                .records
                .iter()
                .position(|live| live.group.group_id == rec.group.group_id)
            {
                let live = &self.records[pos];
                if !live.group.has_same_creator(&rec.group) || live.group.epoch > rec.group.epoch {
                    continue;
                }
                let live = &mut self.records[pos];
                live.group = rec.group;
                live.key = rec.key;
                reconcile_record(live);
                restored += 1;
                continue;
            }
            if self.records.len() >= GROUP_MAX_GROUPS {
                continue;
            }
            reconcile_record(&mut rec);
            self.records.push(rec);
            restored += 1;
        }
        restored
    }

    pub fn wipe(&mut self) {
        self.records.clear();
        self.departed_epochs.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn member(ch: char, key_byte: u8, nostr: Option<String>) -> GroupMember {
        GroupMember {
            fingerprint: fp(ch),
            signing_key: [key_byte; 32],
            nickname: format!("user_{ch}"),
            nostr_pubkey_hex: nostr,
        }
    }

    fn group(id_byte: u8, epoch: u32, creator: char, members: Vec<GroupMember>) -> BitchatGroup {
        BitchatGroup {
            group_id: [id_byte; 16],
            name: format!("Group {id_byte}"),
            epoch,
            members,
            creator_fingerprint: fp(creator),
            admin_fingerprints: vec![fp(creator)],
            crew_mode_enabled: false,
        }
    }

    #[test]
    fn quotas_founder_pinning_departed_floor_and_sticky_invite_rotation() {
        let mut reg = GroupRegistry::new();
        let founder = member('a', 1, None);
        let bob = member('b', 2, None);
        let carol = member('c', 3, None);

        // Unsolicited per-creator cap = 2.
        assert_eq!(
            reg.upsert(
                group(1, 1, 'a', vec![founder.clone(), bob.clone()]),
                [1; 32],
                true,
                100
            ),
            GroupUpsertOutcome::Inserted
        );
        assert_eq!(
            reg.upsert(
                group(2, 1, 'a', vec![founder.clone(), bob.clone()]),
                [2; 32],
                true,
                101
            ),
            GroupUpsertOutcome::Inserted
        );
        assert_eq!(
            reg.upsert(
                group(3, 1, 'a', vec![founder.clone(), bob.clone()]),
                [3; 32],
                true,
                102
            ),
            GroupUpsertOutcome::RejectedQuotaFull
        );
        // Participating in group 1 frees an unsolicited slot!
        assert!(reg.mark_participated(&[1; 16]));
        assert_eq!(
            reg.upsert(
                group(3, 1, 'a', vec![founder.clone(), bob.clone()]),
                [3; 32],
                true,
                103
            ),
            GroupUpsertOutcome::Inserted
        );

        // Founder pinning rejects different creator signing key.
        let fake_founder = member('a', 99, None);
        assert_eq!(
            reg.upsert(
                group(1, 2, 'a', vec![fake_founder, bob.clone()]),
                [11; 32],
                false,
                104
            ),
            GroupUpsertOutcome::RejectedWrongCreator
        );

        // Sticky Invite preserved across rotation.
        assert!(reg.record_pending_key_deliveries(
            &[1; 16],
            &[(fp('b'), PendingKeyDeliveryKind::Invite)],
            1
        ));
        let rotated = reg
            .rotate_key(
                &[1; 16],
                [22; 32],
                vec![founder.clone(), bob.clone(), carol.clone()],
                vec![fp('b')], // founder omitted -> auto-restored!
                &fp('a'),
                &[fp('c')],
                Some(true),
            )
            .unwrap();
        assert_eq!(rotated.group.epoch, 2);
        assert!(rotated.group.crew_mode_enabled);
        assert!(rotated.group.admin_fingerprints.contains(&fp('a')));
        assert_eq!(
            rotated.pending.get(&fp('b')),
            Some(&PendingKeyDelivery {
                kind: PendingKeyDeliveryKind::Invite,
                epoch: 2
            })
        );
        assert_eq!(
            rotated.pending.get(&fp('c')),
            Some(&PendingKeyDelivery {
                kind: PendingKeyDeliveryKind::Invite,
                epoch: 2
            })
        );
        assert!(!rotated.pending.contains_key(&fp('a')));

        // Short-peer-ID matching finds pending fingerprints.
        let matching = reg.pending_fingerprints_matching_short_peer_id(&fp('b')[..16]);
        assert_eq!(matching, vec![fp('b')]);

        // Departed floor blocks epoch <= 2 and allows epoch >= 3.
        assert!(reg.remove_group(&[1; 16], 2));
        assert!(reg.is_removed(&[1; 16], 2));
        assert_eq!(
            reg.upsert(
                group(1, 2, 'a', vec![founder.clone(), bob.clone()]),
                [22; 32],
                false,
                200
            ),
            GroupUpsertOutcome::RejectedDeparted
        );
        assert_eq!(
            reg.upsert(group(1, 3, 'a', vec![founder, bob]), [33; 32], false, 201),
            GroupUpsertOutcome::Inserted
        );
    }

    #[test]
    fn verified_member_nostr_binding_prevents_hijacking_and_scrubs_unverified_claims() {
        let mut reg = GroupRegistry::new();
        let pub_b = fp('7');
        let founder = member('a', 1, None);
        let bob = member('b', 2, None);
        let impersonator = member('c', 3, Some(pub_b.clone()));

        assert_eq!(
            reg.upsert(
                group(9, 1, 'a', vec![founder, bob.clone(), impersonator]),
                [9; 32],
                false,
                100
            ),
            GroupUpsertOutcome::Inserted
        );

        // Bob proves ownership of pub_b -> impersonator's unverified claim is scrubbed!
        assert!(reg.record_verified_member_nostr_pubkey(&[9; 16], &fp('b'), [2; 32], &pub_b));
        let rec = reg.record_by_group_id(&[9; 16]).unwrap();
        assert_eq!(
            rec.group
                .member(&fp('b'))
                .unwrap()
                .nostr_pubkey_hex
                .as_deref(),
            Some(pub_b.as_str())
        );
        assert_eq!(rec.group.member(&fp('c')).unwrap().nostr_pubkey_hex, None);

        // Carol cannot hijack Bob's already-verified pub_b.
        assert!(!reg.record_verified_member_nostr_pubkey(&[9; 16], &fp('c'), [3; 32], &pub_b));

        // Reverse lookup finds Bob.
        let found = reg.verified_members_for_nostr_pubkey(&pub_b);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.fingerprint, fp('b'));

        // Cold-load import_snapshot preserves live state without clobbering.
        let snap = reg.export_snapshot();
        let mut fresh = GroupRegistry::new();
        assert_eq!(fresh.import_snapshot(snap), 1);
        assert_eq!(fresh.verified_members_for_nostr_pubkey(&pub_b).len(), 1);
    }
}
