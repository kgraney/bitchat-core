//! Sans-I/O Groups & Crews inbox buffering, durable outbox queue management,
//! and key-delivery throttling / retry state machines.
//!
//! Shared across Android (`GroupInbox.kt`, `GroupOutbox.kt`, `GroupKeyDelivery.kt`)
//! and iOS (`GroupMessageBuffer.swift`, `GroupMessageInbox.swift`, `GroupOutboxStore.swift`,
//! `GroupKeyDelivery.swift`).

use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{CrewCheckInPayload, CrewLocationBeacon, GroupMember};

// --- Crew Radar & GroupMessageDelivery constants ---
pub const CREW_CHECK_IN_TTL_MS: i64 = 30 * 60 * 1_000;
pub const CREW_SHARE_ONE_HOUR_MS: i64 = 60 * 60 * 1_000;
pub const CREW_SHARE_THREE_HOURS_MS: i64 = 3 * 60 * 60 * 1_000;
pub const CREW_SHARE_EIGHT_HOURS_MS: i64 = 8 * 60 * 60 * 1_000;
pub const GROUP_MAX_CONTENT_LENGTH: usize = 60_000;
pub const GROUP_DELIVERY_RETRY_MS: u64 = 15_000;
pub const GROUP_MESH_RESEND_WINDOW_MS: i64 = 10 * 60 * 1_000;
pub const GROUP_MESH_RESEND_INTERVAL_MS: i64 = 10_000;

// --- GroupInbox waiting queue & retry constants ---
pub const GROUP_INBOX_MAX_WAITING: usize = 32;
pub const GROUP_INBOX_MAX_WAITING_BYTES: usize = 64 * 1024;
pub const GROUP_INBOX_MAX_TOTAL_WAITING_BYTES: usize = 4 * 1024 * 1024;
pub const GROUP_INBOX_WAIT_MS: u64 = 60_000;
/// Longest gap between key requests while messages wait; below `GROUP_INBOX_WAIT_MS`.
pub const GROUP_INBOX_MAX_KEY_RETRY_MS: u64 = 40_000;
pub const GROUP_INBOX_KEY_SYNC_COOLDOWN_MS: u64 = 10_000;
pub const GROUP_INBOX_FIRST_KEY_RETRY_MS: u64 = 10_000;
pub const GROUP_INBOX_MAX_SEEN_TEXTLESS_CHECK_INS: usize = 64;

// --- GroupOutbox queue constants ---
pub const GROUP_OUTBOX_MAX_PER_GROUP: usize = 100;
pub const GROUP_OUTBOX_MAX_TOTAL: usize = 400;
pub const GROUP_OUTBOX_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
pub const GROUP_OUTBOX_MAX_ATTEMPTS: u32 = 8;
pub const GROUP_OUTBOX_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1_000;

// --- GroupKeyDelivery throttling & backoff constants ---
pub const GROUP_KEY_DELIVERY_MAX_ATTEMPTS: u32 = 8;
pub const GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS: usize = 256;
pub const GROUP_KEY_DELIVERY_REPLAY_INTERVAL_MS: u64 = 10_000;
pub const GROUP_KEY_DELIVERY_MAX_ANSWERS_PER_WINDOW: usize = 6;
pub const GROUP_KEY_DELIVERY_ANSWER_WINDOW_MS: u64 = 60_000;
/// How far ahead of our clock a key-sync request's timestamp still counts as given.
pub const GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS: u64 = 5 * 60_000;
pub const GROUP_KEY_DELIVERY_FIRST_RETRY_MS: u64 = 15_000;
pub const GROUP_KEY_DELIVERY_MAX_RETRY_MS: u64 = 300_000;

// ---------------------------------------------------------------------------
// GroupInboxBuffer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WaitingGroupMessage {
    conversation_id: String,
    epoch: u32,
    payload: Vec<u8>,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct KeyRetrySchedule {
    attempt: u32,
    at_ms: u64,
}

/// Pair of `(conversation_id, newest_observed_epoch)` for key-sync requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPendingEpoch {
    pub conversation_id: String,
    pub newest_epoch: u32,
}

/// Result of [`GroupInboxBuffer::on_state_accepted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupStateAcceptedPlan {
    pub ready_payloads: Vec<Vec<u8>>,
    pub next_retry_at_ms: Option<u64>,
}

/// Result of [`GroupInboxBuffer::pop_due_key_retries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDueKeyRetries {
    pub due: Vec<GroupPendingEpoch>,
    pub next_retry_at_ms: Option<u64>,
}

/// Computes the exponential key-sync retry delay (`10_000 << attempt`, shift capped to avoid overflow).
pub fn group_inbox_retry_delay_ms(attempt: u32) -> u64 {
    let shift = attempt.min(20);
    GROUP_INBOX_FIRST_KEY_RETRY_MS.saturating_mul(1u64 << shift)
}

/// Sans-I/O inbox waiting queues, key-sync cooldowns, retry scheduling, and textless
/// check-in deduplication for encrypted group messages.
#[derive(Debug, Default, Clone)]
pub struct GroupInboxBuffer {
    awaiting_invite: VecDeque<WaitingGroupMessage>,
    awaiting_key: HashMap<String, VecDeque<WaitingGroupMessage>>,
    last_key_sync_ms: HashMap<(String, String), u64>,
    key_retries: HashMap<String, KeyRetrySchedule>,
    seen_textless_check_ins: HashMap<String, VecDeque<String>>,
}

impl GroupInboxBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    fn total_waiting_bytes(&self) -> usize {
        let inv: usize = self.awaiting_invite.iter().map(|w| w.payload.len()).sum();
        let key: usize = self
            .awaiting_key
            .values()
            .flat_map(|q| q.iter())
            .map(|w| w.payload.len())
            .sum();
        inv + key
    }

    /// Drops expired messages from every queue so they stop counting toward the byte budget.
    fn purge_expired(&mut self, now_ms: u64) {
        self.awaiting_invite.retain(|w| w.expires_at_ms > now_ms);
        self.awaiting_key.retain(|_, queue| {
            queue.retain(|w| w.expires_at_ms > now_ms);
            !queue.is_empty()
        });
        // Without a waiting message its backoff is over; the next message starts afresh.
        let awaiting_key = &self.awaiting_key;
        self.key_retries
            .retain(|cid, _| awaiting_key.contains_key(cid));
    }

    fn enqueue_into(
        queue: &mut VecDeque<WaitingGroupMessage>,
        total_other_bytes: usize,
        waiting: WaitingGroupMessage,
        now_ms: u64,
    ) -> bool {
        queue.retain(|w| w.expires_at_ms > now_ms);
        if waiting.payload.len() > GROUP_INBOX_MAX_WAITING_BYTES {
            return false;
        }
        if queue.iter().any(|w| w.payload == waiting.payload) {
            return false;
        }
        let mut own_bytes: usize = queue.iter().map(|w| w.payload.len()).sum();
        let is_full = queue.len() >= GROUP_INBOX_MAX_WAITING;
        if is_full {
            let oldest = queue.front().map_or(0, |w| w.payload.len());
            own_bytes = own_bytes.saturating_sub(oldest);
        }
        if total_other_bytes
            .saturating_add(own_bytes)
            .saturating_add(waiting.payload.len())
            > GROUP_INBOX_MAX_TOTAL_WAITING_BYTES
        {
            return false;
        }
        if is_full {
            queue.pop_front();
        }
        queue.push_back(waiting);
        true
    }

    /// Buffers a message for a group we have not yet joined (only via Nostr when epoch > departed).
    pub fn enqueue_awaiting_invite(
        &mut self,
        conversation_id: String,
        epoch: u32,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        self.purge_expired(now_ms);
        let other_bytes: usize = self
            .awaiting_key
            .values()
            .flat_map(|q| q.iter())
            .map(|w| w.payload.len())
            .sum();
        Self::enqueue_into(
            &mut self.awaiting_invite,
            other_bytes,
            WaitingGroupMessage {
                conversation_id,
                epoch,
                payload,
                expires_at_ms: now_ms.saturating_add(GROUP_INBOX_WAIT_MS),
            },
            now_ms,
        )
    }

    /// Buffers a message for a known group whose key/epoch we are missing and ensures a retry
    /// is scheduled. Returns `next_retry_at_ms` across all groups.
    pub fn enqueue_awaiting_key(
        &mut self,
        conversation_id: String,
        epoch: u32,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Option<u64> {
        self.purge_expired(now_ms);
        let total_before = self.total_waiting_bytes();
        let own_before: usize = self
            .awaiting_key
            .get(&conversation_id)
            .map(|q| q.iter().map(|w| w.payload.len()).sum())
            .unwrap_or(0);
        let other_bytes = total_before.saturating_sub(own_before);
        let queue = self
            .awaiting_key
            .entry(conversation_id.clone())
            .or_default();
        let inserted = Self::enqueue_into(
            queue,
            other_bytes,
            WaitingGroupMessage {
                conversation_id: conversation_id.clone(),
                epoch,
                payload,
                expires_at_ms: now_ms.saturating_add(GROUP_INBOX_WAIT_MS),
            },
            now_ms,
        );
        if queue.is_empty() {
            self.awaiting_key.remove(&conversation_id);
        }
        if inserted {
            self.key_retries
                .entry(conversation_id)
                .or_insert(KeyRetrySchedule {
                    attempt: 0,
                    at_ms: now_ms.saturating_add(GROUP_INBOX_FIRST_KEY_RETRY_MS),
                });
        }
        self.next_retry_at_ms()
    }

    /// Releases buffered messages matching `new_epoch` after a state update is accepted.
    pub fn on_state_accepted(
        &mut self,
        conversation_id: &str,
        new_epoch: u32,
        now_ms: u64,
    ) -> GroupStateAcceptedPlan {
        self.last_key_sync_ms
            .retain(|(cid, _), _| cid != conversation_id);
        self.key_retries.remove(conversation_id);

        let mut ready = Vec::new();
        let mut later = VecDeque::new();
        let mut keep_invite = VecDeque::with_capacity(self.awaiting_invite.len());
        while let Some(item) = self.awaiting_invite.pop_front() {
            if item.conversation_id == conversation_id {
                // Sent after a rotation this invite predates: wait for that epoch's key.
                if item.epoch > new_epoch {
                    later.push_back(item);
                } else {
                    ready.push(item);
                }
            } else {
                keep_invite.push_back(item);
            }
        }
        self.awaiting_invite = keep_invite;

        if let Some(queue) = self.awaiting_key.remove(conversation_id) {
            for item in queue {
                if item.epoch > new_epoch {
                    later.push_back(item);
                } else {
                    ready.push(item);
                }
            }
        }
        later.retain(|w| w.expires_at_ms > now_ms);
        while later.len() > GROUP_INBOX_MAX_WAITING {
            later.pop_front();
        }
        if !later.is_empty() {
            self.awaiting_key.insert(conversation_id.to_owned(), later);
            self.key_retries.insert(
                conversation_id.to_owned(),
                KeyRetrySchedule {
                    attempt: 0,
                    at_ms: now_ms.saturating_add(GROUP_INBOX_FIRST_KEY_RETRY_MS),
                },
            );
        }

        let ready_payloads = ready
            .into_iter()
            .filter(|w| w.epoch == new_epoch && w.expires_at_ms > now_ms)
            .map(|w| w.payload)
            .collect();

        GroupStateAcceptedPlan {
            ready_payloads,
            next_retry_at_ms: self.next_retry_at_ms(),
        }
    }

    /// Returns `(conversation_id, newest_epoch)` for every group still waiting on a key after
    /// pruning expired items (used when an admin peer reconnects).
    pub fn pending_epochs_for_reconnect(&mut self, now_ms: u64) -> Vec<GroupPendingEpoch> {
        let mut out = Vec::new();
        self.awaiting_key.retain(|cid, queue| {
            queue.retain(|w| w.expires_at_ms > now_ms);
            if let Some(newest) = queue.iter().map(|w| w.epoch).max() {
                out.push(GroupPendingEpoch {
                    conversation_id: cid.clone(),
                    newest_epoch: newest,
                });
                true
            } else {
                false
            }
        });
        bitchat_wire::compact_sort_unstable_by(&mut out, Self::cmp_pending_epoch);
        out
    }

    fn cmp_pending_epoch(a: &GroupPendingEpoch, b: &GroupPendingEpoch) -> std::cmp::Ordering {
        a.conversation_id.cmp(&b.conversation_id)
    }

    /// Evaluates due key-sync retries at `now_ms`, advancing exponential backoff for active queues
    /// and cleaning up expired ones.
    pub fn pop_due_key_retries(&mut self, now_ms: u64) -> GroupDueKeyRetries {
        let mut due = Vec::new();
        let due_ids: Vec<String> = self
            .key_retries
            .iter()
            .filter(|(_, sched)| sched.at_ms <= now_ms)
            .map(|(cid, _)| cid.clone())
            .collect();

        for cid in due_ids {
            let newest = self.awaiting_key.get_mut(&cid).and_then(|queue| {
                queue.retain(|w| w.expires_at_ms > now_ms);
                queue.iter().map(|w| w.epoch).max()
            });
            match newest {
                Some(newest_epoch) => {
                    due.push(GroupPendingEpoch {
                        conversation_id: cid.clone(),
                        newest_epoch,
                    });
                    if let Some(sched) = self.key_retries.get_mut(&cid) {
                        sched.attempt = sched.attempt.saturating_add(1);
                        // Never wait longer than a message does, or it expires unasked for.
                        sched.at_ms = now_ms.saturating_add(
                            group_inbox_retry_delay_ms(sched.attempt)
                                .min(GROUP_INBOX_MAX_KEY_RETRY_MS),
                        );
                    }
                }
                None => {
                    self.awaiting_key.remove(&cid);
                    self.key_retries.remove(&cid);
                }
            }
        }

        bitchat_wire::compact_sort_unstable_by(&mut due, Self::cmp_pending_epoch);
        GroupDueKeyRetries {
            due,
            next_retry_at_ms: self.next_retry_at_ms(),
        }
    }

    pub fn next_retry_at_ms(&self) -> Option<u64> {
        self.key_retries.values().map(|s| s.at_ms).min()
    }

    /// Checks whether a key-sync request to `admin_fingerprint` is outside the 10-second cooldown.
    pub fn can_request_key_sync(
        &self,
        conversation_id: &str,
        admin_fingerprint: &str,
        now_ms: u64,
        ignore_cooldown: bool,
    ) -> bool {
        if ignore_cooldown {
            return true;
        }
        match self
            .last_key_sync_ms
            .get(&(conversation_id.to_owned(), admin_fingerprint.to_owned()))
        {
            None => true,
            Some(&last_ms) => {
                // `last_ms` ahead of now means the clock moved back: don't wait for it to catch up.
                now_ms < last_ms || (now_ms - last_ms) >= GROUP_INBOX_KEY_SYNC_COOLDOWN_MS
            }
        }
    }

    pub fn mark_key_sync_requested(
        &mut self,
        conversation_id: String,
        admin_fingerprint: String,
        now_ms: u64,
    ) {
        self.last_key_sync_ms
            .insert((conversation_id, admin_fingerprint), now_ms);
    }

    /// Deduplicates textless check-in notices (bounded FIFO 64 per group).
    /// Returns `true` if newly recorded, `false` if duplicate.
    pub fn record_textless_check_in(
        &mut self,
        conversation_id: String,
        message_id: String,
    ) -> bool {
        let seen = self
            .seen_textless_check_ins
            .entry(conversation_id)
            .or_default();
        if seen.iter().any(|id| id == &message_id) {
            return false;
        }
        if seen.len() >= GROUP_INBOX_MAX_SEEN_TEXTLESS_CHECK_INS {
            seen.pop_front();
        }
        seen.push_back(message_id);
        true
    }

    pub fn remove_group(&mut self, conversation_id: &str) {
        self.awaiting_key.remove(conversation_id);
        self.awaiting_invite
            .retain(|w| w.conversation_id != conversation_id);
        self.last_key_sync_ms
            .retain(|(cid, _), _| cid != conversation_id);
        self.key_retries.remove(conversation_id);
        self.seen_textless_check_ins.remove(conversation_id);
    }

    pub fn clear(&mut self) {
        self.awaiting_invite.clear();
        self.awaiting_key.clear();
        self.last_key_sync_ms.clear();
        self.key_retries.clear();
        self.seen_textless_check_ins.clear();
    }
}

// ---------------------------------------------------------------------------
// GroupOutboxQueue
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxWaitingMember {
    pub fingerprint: String,
    pub failed_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOutboxEntry {
    pub conversation_id: String,
    pub message_id: String,
    pub epoch: u32,
    pub payload: Vec<u8>,
    pub waiting: Vec<OutboxWaitingMember>,
    pub sent_over_mesh: bool,
    pub confirmed_by_relay: bool,
    pub created_at_ms: u64,
}

impl GroupOutboxEntry {
    pub fn is_undelivered(&self) -> bool {
        !self.sent_over_mesh && !self.confirmed_by_relay
    }
}

/// Active group membership snapshot passed to [`GroupOutboxQueue::prune`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOutboxPruneSpec {
    pub conversation_id: String,
    pub epoch: u32,
    pub member_fingerprints: Vec<String>,
}

/// Result of [`GroupOutboxQueue::record_relay_result`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOutboxRelayResult {
    pub updated: GroupOutboxEntry,
    pub removed_from_queue: bool,
}

/// Sans-I/O bounded ciphertext outbox queue for group messages.
/// Every mutating method that evicts entries returns the dropped entries so the caller can
/// notify the UI for any `is_undelivered()` messages and persist the remaining queue.
#[derive(Debug, Default, Clone)]
pub struct GroupOutboxQueue {
    entries: Vec<GroupOutboxEntry>,
}

impl GroupOutboxQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prepends restored entries ahead of any entries enqueued before disk load completed.
    /// A live entry supersedes the restored copy of the same message.
    pub fn prepend_restored(&mut self, mut restored: Vec<GroupOutboxEntry>) {
        restored.retain(|r| self.find(&r.conversation_id, &r.message_id).is_none());
        restored.append(&mut self.entries);
        self.entries = restored;
    }

    pub fn entries(&self) -> &[GroupOutboxEntry] {
        &self.entries
    }

    pub fn find(&self, conversation_id: &str, message_id: &str) -> Option<GroupOutboxEntry> {
        self.entries
            .iter()
            .find(|e| e.conversation_id == conversation_id && e.message_id == message_id)
            .cloned()
    }

    /// Appends `entry`, replacing any queued entry for the same message, and enforcing per-group (100), total (400), and total-byte (4 MiB) caps.
    /// Returns any dropped entries.
    pub fn add(&mut self, entry: GroupOutboxEntry) -> Vec<GroupOutboxEntry> {
        let mut kept = self.entries.clone();
        let target_cid = entry.conversation_id.clone();
        kept.retain(|e| {
            e.conversation_id != entry.conversation_id || e.message_id != entry.message_id
        });
        kept.push(entry);

        // Enforce per-group cap: keep only the newest GROUP_OUTBOX_MAX_PER_GROUP for target_cid.
        let own_count = kept
            .iter()
            .filter(|e| e.conversation_id == target_cid)
            .count();
        if own_count > GROUP_OUTBOX_MAX_PER_GROUP {
            let mut to_drop = own_count - GROUP_OUTBOX_MAX_PER_GROUP;
            kept.retain(|e| {
                if e.conversation_id == target_cid && to_drop > 0 {
                    to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }

        // Enforce total count cap (keep newest).
        if kept.len() > GROUP_OUTBOX_MAX_TOTAL {
            let drain = kept.len() - GROUP_OUTBOX_MAX_TOTAL;
            kept.drain(0..drain);
        }

        // Enforce total byte cap (keep at least 1 newest message).
        let mut total_bytes: usize = kept.iter().map(|e| e.payload.len()).sum();
        while total_bytes > GROUP_OUTBOX_MAX_TOTAL_BYTES && kept.len() > 1 {
            let dropped = kept.remove(0);
            total_bytes = total_bytes.saturating_sub(dropped.payload.len());
        }

        self.replace(kept)
    }

    /// Marks matching `(conversation_id, message_id)` entries as `sent_over_mesh = true`.
    /// Returns `true` if any entry changed.
    pub fn mark_sent_over_mesh(&mut self, ids: &[(String, String)]) -> bool {
        if ids.is_empty() {
            return false;
        }
        let target: HashSet<(&str, &str)> =
            ids.iter().map(|(c, m)| (c.as_str(), m.as_str())).collect();
        let mut changed = false;
        for entry in &mut self.entries {
            if !entry.sent_over_mesh
                && target.contains(&(entry.conversation_id.as_str(), entry.message_id.as_str()))
            {
                entry.sent_over_mesh = true;
                changed = true;
            }
        }
        changed
    }

    /// Records a relay accept/reject for `(conversation_id, message_id, fingerprint)`.
    pub fn record_relay_result(
        &mut self,
        conversation_id: &str,
        message_id: &str,
        fingerprint: &str,
        accepted: bool,
    ) -> Option<GroupOutboxRelayResult> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.conversation_id == conversation_id && e.message_id == message_id)?;
        let entry = &mut self.entries[pos];
        let Some(member_pos) = entry
            .waiting
            .iter()
            .position(|w| w.fingerprint == fingerprint)
        else {
            return Some(GroupOutboxRelayResult {
                updated: entry.clone(),
                removed_from_queue: false,
            });
        };

        let attempts = entry.waiting[member_pos].failed_attempts.saturating_add(1);
        if accepted || attempts >= GROUP_OUTBOX_MAX_ATTEMPTS {
            entry.waiting.remove(member_pos);
        } else {
            entry.waiting[member_pos].failed_attempts = attempts;
        }
        entry.confirmed_by_relay = entry.confirmed_by_relay || accepted;
        let updated = entry.clone();
        let removed_from_queue = updated.waiting.is_empty();
        if removed_from_queue {
            self.entries.remove(pos);
        }
        Some(GroupOutboxRelayResult {
            updated,
            removed_from_queue,
        })
    }

    /// Prunes entries for missing groups, >24h old, wrong epoch, or with no remaining members.
    /// Returns dropped entries.
    pub fn prune(
        &mut self,
        now_ms: u64,
        active_groups: &[GroupOutboxPruneSpec],
    ) -> Vec<GroupOutboxEntry> {
        let groups: HashMap<&str, (u32, HashSet<&str>)> = active_groups
            .iter()
            .map(|g| {
                (
                    g.conversation_id.as_str(),
                    (
                        g.epoch,
                        g.member_fingerprints.iter().map(String::as_str).collect(),
                    ),
                )
            })
            .collect();

        let mut next = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let Some((group_epoch, members)) = groups.get(entry.conversation_id.as_str()) else {
                continue;
            };
            if now_ms.saturating_sub(entry.created_at_ms) > GROUP_OUTBOX_MAX_AGE_MS
                || entry.epoch != *group_epoch
            {
                continue;
            }
            let waiting: Vec<OutboxWaitingMember> = entry
                .waiting
                .iter()
                .filter(|w| members.contains(w.fingerprint.as_str()))
                .cloned()
                .collect();
            if waiting.is_empty() {
                continue;
            }
            let mut kept_entry = entry.clone();
            kept_entry.waiting = waiting;
            next.push(kept_entry);
        }
        self.replace(next)
    }

    pub fn remove_group(&mut self, conversation_id: &str) -> Vec<GroupOutboxEntry> {
        let next: Vec<GroupOutboxEntry> = self
            .entries
            .iter()
            .filter(|e| e.conversation_id != conversation_id)
            .cloned()
            .collect();
        self.replace(next)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn replace(&mut self, next: Vec<GroupOutboxEntry>) -> Vec<GroupOutboxEntry> {
        if next == self.entries {
            return Vec::new();
        }
        let kept_ids: HashSet<(&str, &str)> = next
            .iter()
            .map(|e| (e.conversation_id.as_str(), e.message_id.as_str()))
            .collect();
        let dropped: Vec<GroupOutboxEntry> = self
            .entries
            .iter()
            .filter(|e| !kept_ids.contains(&(e.conversation_id.as_str(), e.message_id.as_str())))
            .cloned()
            .collect();
        self.entries = next;
        dropped
    }
}

// ---------------------------------------------------------------------------
// GroupKeyDeliveryTracker
// ---------------------------------------------------------------------------

const GROUP_KEY_SYNC_MAX_TRACKED_FUTURE_TIMESTAMPS: usize = 16;

#[derive(Debug, Clone)]
struct KeySyncAnswerWindow {
    newest_request_ms: u64,
    highest_future_raw_ms: u64,
    seen_future_raw_ms: VecDeque<u64>,
    sent_at_ms: Vec<u64>,
}

/// Computes exponential relay retry delay for key delivery (`15s * 2^(failures - 1)` capped at 300s).
pub fn group_key_delivery_retry_delay_ms(failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(10);
    GROUP_KEY_DELIVERY_FIRST_RETRY_MS
        .saturating_mul(1u64 << shift)
        .min(GROUP_KEY_DELIVERY_MAX_RETRY_MS)
}

/// Kind of pending group key delivery owed to a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingKeyDeliveryKind {
    Invite,
    KeyUpdate,
}

/// Recipient key for key-delivery attempt tracking.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GroupKeyRecipient {
    pub conversation_id: String,
    pub fingerprint: String,
}

/// Exact group key state & destination sent in one Nostr relay delivery attempt.
/// Any change in `epoch`, `key`, `kind`, or `destination` defines a distinct attempt
/// (evicting prior retry backoff / exhaustion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupKeyAttempt {
    pub epoch: u32,
    pub key: [u8; 32],
    pub kind: PendingKeyDeliveryKind,
    pub destination: String,
}

/// Gate result returned by [`GroupKeyDeliveryTracker::can_begin_attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAttemptGate {
    Ready,
    AlreadyInFlight,
    Deferred { retry_at_ms: u64 },
    Exhausted,
}

/// Outcome returned by [`GroupKeyDeliveryTracker::complete_attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAttemptOutcome {
    /// Callback belonged to a superseded relay generation or different in-flight attempt.
    Ignored,
    /// Pending obligation is no longer owed (e.g. rotated, cleared, or destination changed).
    StaleCleared,
    /// Relay accepted the state; caller should clear pending delivery for this member.
    ConfirmedClearPending,
    /// Relay rejected while connected; retry scheduled unless `next_attempt_ms == None` (exhausted).
    Failed {
        failures: u32,
        next_attempt_ms: Option<u64>,
    },
    /// Relay disconnected during send; pending delivery kept without burning retry budget.
    DisconnectedKeptPending,
}

#[derive(Debug, Clone)]
struct KeyRetryEntry {
    attempt: GroupKeyAttempt,
    failures: u32,
    next_attempt_ms: Option<u64>,
}

/// Sans-I/O throttling, rate-limit, attempt-backoff FSM, and remembered-removal tracker for
/// `GroupKeyDelivery`:
/// - Strictly-newer key-sync answer gating + 6 answers / 60 s per recipient
/// - 10 s mesh replay cooldown on peer reconnect
/// - Relay-generation-fenced in-flight & capped exponential retry FSM (8 attempts, 15s -> 300s)
/// - Bounded LRU (`256`) of recently removed members for throwaway-key removal notices
#[derive(Debug, Default, Clone)]
pub struct GroupKeyDeliveryTracker {
    last_replay_ms: HashMap<(String, String), u64>,
    answered: HashMap<(String, String), KeySyncAnswerWindow>,
    relay_generation: u64,
    in_flight: HashMap<GroupKeyRecipient, (u64, GroupKeyAttempt)>,
    retries: HashMap<GroupKeyRecipient, KeyRetryEntry>,
    remembered_removals: VecDeque<(GroupKeyRecipient, GroupMember)>,
}

impl GroupKeyDeliveryTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn relay_generation(&self) -> u64 {
        self.relay_generation
    }

    /// Evaluates whether a relay publish attempt for `(recipient, attempt)` may start at `now_ms`.
    /// Evicts any stale retry entry whose `attempt` differs (e.g. rotated epoch/key or new Nostr address).
    pub fn can_begin_attempt(
        &mut self,
        recipient: &GroupKeyRecipient,
        attempt: &GroupKeyAttempt,
        now_ms: u64,
    ) -> KeyAttemptGate {
        if let Some((_, active)) = self.in_flight.get(recipient) {
            if active == attempt {
                return KeyAttemptGate::AlreadyInFlight;
            }
        }
        if let Some(retry) = self.retries.get(recipient) {
            if &retry.attempt != attempt {
                self.retries.remove(recipient);
                return KeyAttemptGate::Ready;
            }
            match retry.next_attempt_ms {
                None => return KeyAttemptGate::Exhausted,
                Some(retry_at_ms) if now_ms < retry_at_ms => {
                    return KeyAttemptGate::Deferred { retry_at_ms };
                }
                Some(_) => return KeyAttemptGate::Ready,
            }
        }
        KeyAttemptGate::Ready
    }

    /// Begins an in-flight relay attempt if `can_begin_attempt == Ready`, returning the fenced
    /// `relay_generation` token to pass into [`Self::complete_attempt`].
    pub fn begin_attempt(
        &mut self,
        recipient: GroupKeyRecipient,
        attempt: GroupKeyAttempt,
        now_ms: u64,
    ) -> Option<u64> {
        if self.can_begin_attempt(&recipient, &attempt, now_ms) != KeyAttemptGate::Ready {
            return None;
        }
        let gen = self.relay_generation;
        self.in_flight.insert(recipient, (gen, attempt));
        Some(gen)
    }

    /// Completes an in-flight relay attempt, enforcing generation/version fencing, `is_still_owed`
    /// verification, 8-attempt exhaustion cap, and disconnect budget preservation.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_attempt(
        &mut self,
        recipient: &GroupKeyRecipient,
        generation: u64,
        attempt: &GroupKeyAttempt,
        accepted: bool,
        is_still_owed: bool,
        relay_connected: bool,
        now_ms: u64,
    ) -> KeyAttemptOutcome {
        if generation != self.relay_generation {
            return KeyAttemptOutcome::Ignored;
        }
        match self.in_flight.get(recipient) {
            Some((active_gen, active_attempt))
                if *active_gen == generation && active_attempt == attempt => {}
            _ => return KeyAttemptOutcome::Ignored,
        }
        self.in_flight.remove(recipient);

        if !is_still_owed {
            self.retries.remove(recipient);
            return KeyAttemptOutcome::StaleCleared;
        }
        if accepted {
            self.retries.remove(recipient);
            return KeyAttemptOutcome::ConfirmedClearPending;
        }
        if !relay_connected {
            self.retries.remove(recipient);
            return KeyAttemptOutcome::DisconnectedKeptPending;
        }

        let prev_failures = self
            .retries
            .get(recipient)
            .filter(|r| &r.attempt == attempt)
            .map_or(0, |r| r.failures);
        let failures = prev_failures.saturating_add(1);
        let next_attempt_ms = if failures < GROUP_KEY_DELIVERY_MAX_ATTEMPTS {
            Some(now_ms.saturating_add(group_key_delivery_retry_delay_ms(failures)))
        } else {
            None
        };
        self.retries.insert(
            recipient.clone(),
            KeyRetryEntry {
                attempt: attempt.clone(),
                failures,
                next_attempt_ms,
            },
        );
        KeyAttemptOutcome::Failed {
            failures,
            next_attempt_ms,
        }
    }

    /// Advances `relay_generation` and clears in-flight/retry state on relay disconnect so
    /// previously exhausted recipients become eligible again on reconnect.
    pub fn on_relay_disconnected(&mut self) -> u64 {
        self.relay_generation = self.relay_generation.wrapping_add(1);
        self.in_flight.clear();
        self.retries.clear();
        self.relay_generation
    }

    /// Clears retry state when pending delivery is cleared out-of-band (e.g. over BLE mesh).
    pub fn on_pending_cleared(&mut self, recipient: &GroupKeyRecipient) {
        self.retries.remove(recipient);
    }

    /// Earliest scheduled retry timestamp across all non-exhausted recipients.
    ///
    /// Recipients with an attempt in flight are skipped: nothing can start for them until it
    /// completes, and that completion reschedules or clears them.
    pub fn next_retry_at_ms(&self) -> Option<u64> {
        self.retries
            .iter()
            .filter(|(recipient, _)| !self.in_flight.contains_key(recipient))
            .filter_map(|(_, r)| r.next_attempt_ms)
            .min()
    }

    /// Records a removed member in the bounded 256-entry LRU so later key-sync requests from
    /// that former member can be answered with a throwaway-key removal notice.
    pub fn remember_removal(&mut self, recipient: GroupKeyRecipient, member: GroupMember) {
        self.remembered_removals
            .retain(|(existing, _)| existing != &recipient);
        if self.remembered_removals.len() >= GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS {
            self.remembered_removals.pop_front();
        }
        self.remembered_removals.push_back((recipient, member));
    }

    pub fn lookup_removed(&self, recipient: &GroupKeyRecipient) -> Option<GroupMember> {
        self.remembered_removals
            .iter()
            .find(|(r, _)| r == recipient)
            .map(|(_, m)| m.clone())
    }

    pub fn forget_removed(&mut self, recipient: &GroupKeyRecipient) -> bool {
        let before = self.remembered_removals.len();
        self.remembered_removals.retain(|(r, _)| r != recipient);
        self.remembered_removals.len() != before
    }

    /// Returns `true` and records the answer iff `request_timestamp_ms` is strictly newer than
    /// any previously answered request for `(conversation_id, sender_fingerprint)` AND fewer than
    /// `GROUP_KEY_DELIVERY_MAX_ANSWERS_PER_WINDOW` (6) answers were sent in the past 60 s.
    pub fn may_answer_key_sync(
        &mut self,
        conversation_id: String,
        sender_fingerprint: String,
        request_timestamp_ms: u64,
        now_ms: u64,
    ) -> bool {
        let key = (conversation_id, sender_fingerprint);
        // A requester whose clock runs ahead must not lock itself out once the clock is corrected,
        // while replaying a captured future-skewed request must still be rejected.
        let skew_cap = now_ms.saturating_add(GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS);
        let is_future_skewed = request_timestamp_ms > skew_cap;
        let clamped_request_ms = request_timestamp_ms.min(skew_cap);
        if let Some(prev) = self.answered.get(&key) {
            if request_timestamp_ms <= prev.newest_request_ms
                || prev.seen_future_raw_ms.contains(&request_timestamp_ms)
                || (is_future_skewed && request_timestamp_ms <= prev.highest_future_raw_ms)
            {
                return false;
            }
            let recent: Vec<u64> = prev
                .sent_at_ms
                .iter()
                .copied()
                .filter(|&ts| {
                    now_ms
                        .checked_sub(ts)
                        .is_some_and(|age| age < GROUP_KEY_DELIVERY_ANSWER_WINDOW_MS)
                })
                .collect();
            if recent.len() >= GROUP_KEY_DELIVERY_MAX_ANSWERS_PER_WINDOW {
                return false;
            }
            let mut next = recent;
            next.push(now_ms);
            let mut seen_future = prev.seen_future_raw_ms.clone();
            let mut highest_future = prev.highest_future_raw_ms;
            if is_future_skewed {
                highest_future = highest_future.max(request_timestamp_ms);
                if seen_future.len() >= GROUP_KEY_SYNC_MAX_TRACKED_FUTURE_TIMESTAMPS {
                    seen_future.pop_front();
                }
                seen_future.push_back(request_timestamp_ms);
            }
            self.answered.insert(
                key,
                KeySyncAnswerWindow {
                    newest_request_ms: prev.newest_request_ms.max(clamped_request_ms),
                    highest_future_raw_ms: highest_future,
                    seen_future_raw_ms: seen_future,
                    sent_at_ms: next,
                },
            );
            true
        } else {
            let mut seen_future = VecDeque::new();
            let highest_future = if is_future_skewed {
                seen_future.push_back(request_timestamp_ms);
                request_timestamp_ms
            } else {
                0
            };
            self.answered.insert(
                key,
                KeySyncAnswerWindow {
                    newest_request_ms: clamped_request_ms,
                    highest_future_raw_ms: highest_future,
                    seen_future_raw_ms: seen_future,
                    sent_at_ms: vec![now_ms],
                },
            );
            true
        }
    }

    /// Returns `true` and records timestamp iff at least 10 s elapsed since last mesh replay.
    pub fn may_replay_on_reconnect(
        &mut self,
        conversation_id: String,
        fingerprint: String,
        now_ms: u64,
    ) -> bool {
        let key = (conversation_id, fingerprint);
        if let Some(&last_ms) = self.last_replay_ms.get(&key) {
            if now_ms >= last_ms && (now_ms - last_ms) < GROUP_KEY_DELIVERY_REPLAY_INTERVAL_MS {
                return false;
            }
        }
        self.last_replay_ms.insert(key, now_ms);
        true
    }

    pub fn remove_group(&mut self, conversation_id: &str) {
        self.last_replay_ms
            .retain(|(cid, _), _| cid != conversation_id);
        self.answered.retain(|(cid, _), _| cid != conversation_id);
        self.in_flight
            .retain(|r, _| r.conversation_id != conversation_id);
        self.retries
            .retain(|r, _| r.conversation_id != conversation_id);
        self.remembered_removals
            .retain(|(r, _)| r.conversation_id != conversation_id);
    }

    pub fn clear(&mut self) {
        self.last_replay_ms.clear();
        self.answered.clear();
        self.in_flight.clear();
        self.retries.clear();
        self.remembered_removals.clear();
    }
}

// ---------------------------------------------------------------------------
// Crew Radar State Reducer
// ---------------------------------------------------------------------------

/// Something a crew member sent at `sent_at_ms`, shown until `expires_at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewTimedLocation {
    pub value: CrewLocationBeacon,
    pub sent_at_ms: i64,
    pub expires_at_ms: i64,
}

impl CrewTimedLocation {
    pub const fn is_live_at(&self, now_ms: i64) -> bool {
        self.expires_at_ms > now_ms
    }
}

/// Check-in a crew member sent at `sent_at_ms`, shown until `expires_at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewTimedCheckIn {
    pub value: CrewCheckInPayload,
    pub sent_at_ms: i64,
    pub expires_at_ms: i64,
}

impl CrewTimedCheckIn {
    pub const fn is_live_at(&self, now_ms: i64) -> bool {
        self.expires_at_ms > now_ms
    }
}

/// Latest live Crew Mode pin and check-in of one member, merged independently until expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrewMemberPin {
    pub fingerprint: String,
    pub nickname: String,
    pub location: Option<CrewTimedLocation>,
    pub check_in: Option<CrewTimedCheckIn>,
    pub updated_at_ms: i64,
}

impl CrewMemberPin {
    pub fn battery_percent(&self) -> Option<u8> {
        self.location
            .and_then(|l| l.value.battery_percent)
            .or_else(|| self.check_in.and_then(|c| c.value.battery_percent))
    }

    pub fn pruned(&self, now_ms: i64) -> Option<Self> {
        let live_location = self.location.filter(|l| l.is_live_at(now_ms));
        let live_check_in = self.check_in.filter(|c| c.is_live_at(now_ms));
        if live_location.is_none() && live_check_in.is_none() {
            return None;
        }
        Some(Self {
            fingerprint: self.fingerprint.clone(),
            nickname: self.nickname.clone(),
            location: live_location,
            check_in: live_check_in,
            updated_at_ms: self.updated_at_ms,
        })
    }

    pub fn next_expiry_ms(&self) -> Option<i64> {
        match (self.location, self.check_in) {
            (Some(l), Some(c)) => Some(l.expires_at_ms.min(c.expires_at_ms)),
            (Some(l), None) => Some(l.expires_at_ms),
            (None, Some(c)) => Some(c.expires_at_ms),
            (None, None) => None,
        }
    }
}

/// Snapshot of live member pins for a single group conversation (sorted by recency descending).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrewGroupPinSnapshot {
    pub conversation_id: String,
    pub pins: Vec<CrewMemberPin>,
}

/// How long this device shares its live location with a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrewShareDuration {
    OneHour,
    ThreeHours,
    EightHours,
    UntilStopped,
}

impl CrewShareDuration {
    pub const fn duration_ms(self) -> Option<i64> {
        match self {
            Self::OneHour => Some(CREW_SHARE_ONE_HOUR_MS),
            Self::ThreeHours => Some(CREW_SHARE_THREE_HOURS_MS),
            Self::EightHours => Some(CREW_SHARE_EIGHT_HOURS_MS),
            Self::UntilStopped => None,
        }
    }
}

/// Active live location share for one group (`until_ms == None` means until stopped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewShare {
    pub duration: CrewShareDuration,
    pub until_ms: Option<i64>,
}

impl CrewShare {
    pub const fn is_active_at(&self, now_ms: i64) -> bool {
        match self.until_ms {
            Some(until) => until > now_ms,
            None => true,
        }
    }
}

/// Snapshot entry pairing a conversation ID with its active `CrewShare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrewGroupShareEntry {
    pub conversation_id: String,
    pub share: CrewShare,
}

/// Computes the saturating expiry timestamp for a Crew location pin (`sent_at_ms + ttl_seconds * 1000`).
pub const fn crew_location_expires_at_ms(sent_at_ms: i64, ttl_seconds: u16) -> i64 {
    sent_at_ms.saturating_add((ttl_seconds as i64) * 1_000)
}

/// Computes the saturating expiry timestamp for a Crew check-in (`sent_at_ms + 30 min`).
pub const fn crew_check_in_expires_at_ms(sent_at_ms: i64) -> i64 {
    sent_at_ms.saturating_add(CREW_CHECK_IN_TTL_MS)
}

/// Pure out-of-order acceptance rule for a single Crew field (location OR check-in):
/// accepted iff the incoming entry is still live (`expires_at_ms > now_ms`) AND either there is
/// no existing live entry or `incoming_sent_at_ms >= existing_sent_at_ms`.
pub const fn crew_field_should_accept(
    existing_sent_at_ms: Option<i64>,
    incoming_sent_at_ms: i64,
    incoming_expires_at_ms: i64,
    now_ms: i64,
) -> bool {
    if incoming_expires_at_ms <= now_ms {
        return false;
    }
    match existing_sent_at_ms {
        Some(existing) => incoming_sent_at_ms >= existing,
        None => true,
    }
}

/// Sans-I/O in-memory Crew Mode radar state reducer (`CrewRadarStore.kt`).
///
/// Tracks per-group member pins & check-ins (with independent out-of-order merging and expiry)
/// RAM-only UWB sample TTL matching iOS `UWBProximityVerificationPolicy.sampleTTLSeconds` (10 s).
pub const CREW_UWB_SAMPLE_TTL_MS: i64 = 10_000;

/// Horizontal direction vector reported by UWB NearbyInteraction (`azimuth = atan2(x, -z)`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CrewUwbDirection {
    pub x: f32,
    pub z: f32,
}

impl CrewUwbDirection {
    pub fn azimuth_radians(self) -> f32 {
        self.x.atan2(-self.z)
    }
}

/// Transient, RAM-only UWB ranging sample stored per group member fingerprint.
#[derive(Debug, Clone, PartialEq)]
pub struct CrewUwbSample {
    pub peer_id_short: String,
    pub distance_meters: f32,
    pub direction: Option<CrewUwbDirection>,
    pub timestamp_ms: i64,
}

impl CrewUwbSample {
    pub fn expires_at_ms(&self) -> i64 {
        self.timestamp_ms.saturating_add(CREW_UWB_SAMPLE_TTL_MS)
    }

    pub fn is_live_at(&self, now_ms: i64) -> bool {
        self.expires_at_ms() > now_ms
    }
}

/// and per-group outbound live location sharing windows.
#[derive(Debug, Default, Clone)]
pub struct CrewRadarState {
    pins: HashMap<String, HashMap<String, CrewMemberPin>>,
    sharing: HashMap<String, CrewShare>,
    uwb_samples: HashMap<String, CrewUwbSample>,
}

impl CrewRadarState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a member's location beacon and/or check-in sent at `timestamp_ms`.
    /// Returns `true` if radar state changed.
    ///
    /// A timestamp ahead of `now_ms` counts as `now_ms`, so a member with a wrong clock can
    /// neither outlive the field's TTL nor block their own later updates.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        conversation_id: String,
        fingerprint: String,
        nickname: String,
        location: Option<CrewLocationBeacon>,
        check_in: Option<CrewCheckInPayload>,
        timestamp_ms: i64,
        now_ms: i64,
    ) -> bool {
        let timestamp_ms = timestamp_ms.min(now_ms);
        let new_location = location
            .map(|loc| CrewTimedLocation {
                value: loc,
                sent_at_ms: timestamp_ms,
                expires_at_ms: crew_location_expires_at_ms(timestamp_ms, loc.ttl_seconds),
            })
            .filter(|t| t.is_live_at(now_ms));
        let new_check_in = check_in
            .map(|ci| CrewTimedCheckIn {
                value: ci,
                sent_at_ms: timestamp_ms,
                expires_at_ms: crew_check_in_expires_at_ms(timestamp_ms),
            })
            .filter(|t| t.is_live_at(now_ms));
        if new_location.is_none() && new_check_in.is_none() {
            return false;
        }

        let existing = self
            .pins
            .get(&conversation_id)
            .and_then(|g| g.get(&fingerprint))
            .and_then(|p| p.pruned(now_ms));

        let updated_location = new_location.filter(|l| {
            crew_field_should_accept(
                existing
                    .as_ref()
                    .and_then(|e| e.location.map(|x| x.sent_at_ms)),
                timestamp_ms,
                l.expires_at_ms,
                now_ms,
            )
        });
        let updated_check_in = new_check_in.filter(|c| {
            crew_field_should_accept(
                existing
                    .as_ref()
                    .and_then(|e| e.check_in.map(|x| x.sent_at_ms)),
                timestamp_ms,
                c.expires_at_ms,
                now_ms,
            )
        });
        if updated_location.is_none() && updated_check_in.is_none() {
            return false;
        }

        let is_newest = existing
            .as_ref()
            .is_none_or(|e| timestamp_ms >= e.updated_at_ms);
        let merged = CrewMemberPin {
            fingerprint: fingerprint.clone(),
            nickname: if is_newest {
                nickname
            } else {
                existing.as_ref().unwrap().nickname.clone()
            },
            location: updated_location.or_else(|| existing.as_ref().and_then(|e| e.location)),
            check_in: updated_check_in.or_else(|| existing.as_ref().and_then(|e| e.check_in)),
            updated_at_ms: if is_newest {
                timestamp_ms
            } else {
                existing.as_ref().unwrap().updated_at_ms
            },
        };
        self.pins
            .entry(conversation_id)
            .or_default()
            .insert(fingerprint, merged);
        true
    }

    /// Prune all expired locations and check-ins as of `now_ms`. Returns `true` if state changed.
    pub fn prune_expired(&mut self, now_ms: i64) -> bool {
        let mut changed = false;
        let mut next_all: HashMap<String, HashMap<String, CrewMemberPin>> =
            HashMap::with_capacity(self.pins.len());
        for (cid, group) in &self.pins {
            let mut kept_group: HashMap<String, CrewMemberPin> =
                HashMap::with_capacity(group.len());
            for (fp, pin) in group {
                match pin.pruned(now_ms) {
                    Some(pruned) => {
                        if &pruned != pin {
                            changed = true;
                        }
                        kept_group.insert(fp.clone(), pruned);
                    }
                    None => {
                        changed = true;
                    }
                }
            }
            if !kept_group.is_empty() {
                next_all.insert(cid.clone(), kept_group);
            } else {
                changed = true;
            }
        }
        if changed {
            self.pins = next_all;
        }
        let uwb_changed = self.prune_expired_uwb_samples(now_ms);
        changed || uwb_changed
    }

    /// Record a RAM-only UWB ranging sample for `fingerprint`. Drops empty fingerprints and
    /// immediately expires stale samples (`timestamp_ms + 10_000 <= now_ms`).
    pub fn record_uwb_sample(
        &mut self,
        fingerprint: String,
        sample: CrewUwbSample,
        now_ms: i64,
    ) -> bool {
        if fingerprint.is_empty() {
            return false;
        }
        let changed = if sample.is_live_at(now_ms) {
            self.uwb_samples.insert(fingerprint, sample);
            true
        } else {
            self.uwb_samples.remove(&fingerprint).is_some()
        };
        let pruned = self.prune_expired_uwb_samples(now_ms);
        changed || pruned
    }

    /// Returns the active (unexpired) UWB ranging sample for `fingerprint` at `now_ms`.
    pub fn active_uwb_sample(&self, fingerprint: &str, now_ms: i64) -> Option<&CrewUwbSample> {
        self.uwb_samples
            .get(fingerprint)
            .filter(|s| s.is_live_at(now_ms))
    }

    pub fn prune_expired_uwb_samples(&mut self, now_ms: i64) -> bool {
        let before = self.uwb_samples.len();
        self.uwb_samples.retain(|_, s| s.is_live_at(now_ms));
        self.uwb_samples.len() != before
    }

    /// Removes any UWB sample matching `fingerprint` OR matching `peer_id_short` (case-insensitive).
    pub fn remove_uwb_sample(
        &mut self,
        fingerprint: Option<&str>,
        peer_id_short: Option<&str>,
    ) -> bool {
        let before = self.uwb_samples.len();
        self.uwb_samples.retain(|fp, sample| {
            let match_fp = fingerprint.is_some_and(|f| f == fp.as_str());
            let match_peer =
                peer_id_short.is_some_and(|p| sample.peer_id_short.eq_ignore_ascii_case(p));
            !(match_fp || match_peer)
        });
        self.uwb_samples.len() != before
    }

    pub fn clear_uwb_samples(&mut self) {
        self.uwb_samples.clear();
    }

    /// Earliest expiry timestamp across all stored pins, check-ins, and UWB samples.
    pub fn next_expiry_ms(&self) -> Option<i64> {
        let pin_min = self
            .pins
            .values()
            .flat_map(|g| g.values())
            .filter_map(CrewMemberPin::next_expiry_ms)
            .min();
        let uwb_min = self
            .uwb_samples
            .values()
            .map(CrewUwbSample::expires_at_ms)
            .min();
        match (pin_min, uwb_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn cmp_crew_pin(a: &CrewMemberPin, b: &CrewMemberPin) -> std::cmp::Ordering {
        b.updated_at_ms
            .cmp(&a.updated_at_ms)
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    }

    /// Snapshot of all groups' live pins (each group's pins ordered by recency descending).
    pub fn all_pins(&self) -> Vec<CrewGroupPinSnapshot> {
        let mut out: Vec<CrewGroupPinSnapshot> = self
            .pins
            .iter()
            .map(|(cid, group)| {
                let mut pins: Vec<CrewMemberPin> = group.values().cloned().collect();
                bitchat_wire::compact_sort_unstable_by(&mut pins, Self::cmp_crew_pin);
                CrewGroupPinSnapshot {
                    conversation_id: cid.clone(),
                    pins,
                }
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.conversation_id.cmp(&b.conversation_id)
        });
        out
    }

    /// Snapshot of one group's pins ordered by recency descending.
    pub fn pins_for_group(&self, conversation_id: &str) -> Vec<CrewMemberPin> {
        let Some(group) = self.pins.get(conversation_id) else {
            return Vec::new();
        };
        let mut pins: Vec<CrewMemberPin> = group.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut pins, Self::cmp_crew_pin);
        pins
    }

    pub fn is_sharing(&self, conversation_id: &str, now_ms: i64) -> bool {
        self.sharing
            .get(conversation_id)
            .is_some_and(|s| s.is_active_at(now_ms))
    }

    pub fn start_sharing(
        &mut self,
        conversation_id: String,
        duration: CrewShareDuration,
        now_ms: i64,
    ) -> CrewShare {
        let share = CrewShare {
            duration,
            until_ms: duration.duration_ms().map(|d| now_ms.saturating_add(d)),
        };
        self.sharing.insert(conversation_id, share);
        share
    }

    pub fn stop_sharing(&mut self, conversation_id: &str) -> bool {
        self.sharing.remove(conversation_id).is_some()
    }

    pub fn stop_all_sharing(&mut self) -> bool {
        if self.sharing.is_empty() {
            return false;
        }
        self.sharing.clear();
        true
    }

    pub fn end_expired_shares(&mut self, now_ms: i64) -> bool {
        let before = self.sharing.len();
        self.sharing.retain(|_, share| share.is_active_at(now_ms));
        self.sharing.len() != before
    }

    pub fn active_shares(&self) -> Vec<CrewGroupShareEntry> {
        let mut out: Vec<CrewGroupShareEntry> = self
            .sharing
            .iter()
            .map(|(cid, &share)| CrewGroupShareEntry {
                conversation_id: cid.clone(),
                share,
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.conversation_id.cmp(&b.conversation_id)
        });
        out
    }

    /// Retain only members in `fingerprints` for `conversation_id`. Returns `true` if changed.
    pub fn retain_members(&mut self, conversation_id: &str, fingerprints: &[String]) -> bool {
        let Some(group) = self.pins.get_mut(conversation_id) else {
            return false;
        };
        let keep: HashSet<&str> = fingerprints.iter().map(String::as_str).collect();
        let before = group.len();
        group.retain(|fp, _| keep.contains(fp.as_str()));
        let changed = group.len() != before;
        if group.is_empty() {
            self.pins.remove(conversation_id);
        }
        changed
    }

    pub fn remove_group(&mut self, conversation_id: &str) -> bool {
        let p = self.pins.remove(conversation_id).is_some();
        let s = self.sharing.remove(conversation_id).is_some();
        p || s
    }

    pub fn wipe(&mut self) {
        self.pins.clear();
        self.sharing.clear();
        self.uwb_samples.clear();
    }
}

// ---------------------------------------------------------------------------
// Group Message Delivery Validation, Initial Status & Mesh Reconnect Resend
// ---------------------------------------------------------------------------

/// Initial delivery status chosen when a group message is sealed (`GroupMessageDelivery.kt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupInitialDeliveryStatus {
    Sent,
    Sending,
    Failed,
}

/// Validates outgoing group chat text content: non-blank and at most 60,000 Unicode code points.
pub fn group_is_valid_message_content(content: &str) -> bool {
    content.chars().any(|c| !c.is_whitespace())
        && content.chars().count() <= GROUP_MAX_CONTENT_LENGTH
}

/// Computes the initial delivery status of a newly sealed group message.
pub const fn group_initial_delivery_status(
    is_on_mesh: bool,
    has_other_members: bool,
    can_use_relays: bool,
) -> GroupInitialDeliveryStatus {
    if is_on_mesh || !has_other_members {
        GroupInitialDeliveryStatus::Sent
    } else if can_use_relays {
        GroupInitialDeliveryStatus::Sending
    } else {
        GroupInitialDeliveryStatus::Failed
    }
}

/// Candidate queued group message considered for mesh repeat when a peer reconnects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMeshResendCandidate {
    pub conversation_id: String,
    pub message_id: String,
    pub created_at_ms: i64,
}

/// Sans-I/O reconnect mesh-resend throttler (`GroupMessageDelivery.onPeerConnected`):
/// - Repeats only messages created within the last 10 minutes (`GROUP_MESH_RESEND_WINDOW_MS`).
/// - Throttles each `(conversation_id, message_id)` to at most once per 10 seconds
///   (`GROUP_MESH_RESEND_INTERVAL_MS`) regardless of how many peers reconnect or flap.
#[derive(Debug, Default, Clone)]
pub struct GroupMeshResendTracker {
    last_resend_ms: HashMap<(String, String), i64>,
}

impl GroupMeshResendTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter `candidates` to those eligible for mesh repeat at `now_ms`, updating internal
    /// per-message timestamps and pruning stale window entries.
    pub fn select_reconnect_resends(
        &mut self,
        candidates: &[GroupMeshResendCandidate],
        now_ms: i64,
    ) -> Vec<(String, String)> {
        let since_ms = now_ms.saturating_sub(GROUP_MESH_RESEND_WINDOW_MS);
        self.last_resend_ms.retain(|_, &mut ts| ts >= since_ms);

        let mut selected = Vec::new();
        for c in candidates {
            if c.created_at_ms < since_ms {
                continue;
            }
            let key = (c.conversation_id.clone(), c.message_id.clone());
            if let Some(&last_ms) = self.last_resend_ms.get(&key) {
                if now_ms >= last_ms && (now_ms - last_ms) < GROUP_MESH_RESEND_INTERVAL_MS {
                    continue;
                }
            }
            self.last_resend_ms.insert(key.clone(), now_ms);
            selected.push(key);
        }
        selected
    }

    pub fn remove_group(&mut self, conversation_id: &str) {
        self.last_resend_ms
            .retain(|(cid, _), _| cid != conversation_id);
    }

    pub fn clear(&mut self) {
        self.last_resend_ms.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_inbox_buffer_waiting_retry_and_state_acceptance() {
        let mut inbox = GroupInboxBuffer::new();
        assert!(inbox.enqueue_awaiting_invite("g1".into(), 2, vec![1, 2], 1_000));
        // Duplicate payload rejected
        assert!(!inbox.enqueue_awaiting_invite("g1".into(), 2, vec![1, 2], 1_500));
        // Oversized payload rejected
        assert!(!inbox.enqueue_awaiting_invite(
            "g1".into(),
            2,
            vec![0u8; GROUP_INBOX_MAX_WAITING_BYTES + 1],
            1_500
        ));

        let next = inbox.enqueue_awaiting_key("g1".into(), 3, vec![9, 9], 2_000);
        assert_eq!(next, Some(12_000));

        // State accepted at epoch 2 releases invite payload, keeps epoch 3 waiting
        let plan = inbox.on_state_accepted("g1", 2, 3_000);
        assert_eq!(plan.ready_payloads, vec![vec![1, 2]]);
        assert_eq!(plan.next_retry_at_ms, Some(13_000));

        // Due key retry advances exponential backoff (10s -> 20s)
        let due = inbox.pop_due_key_retries(13_000);
        assert_eq!(
            due.due,
            vec![GroupPendingEpoch {
                conversation_id: "g1".into(),
                newest_epoch: 3
            }]
        );
        assert_eq!(due.next_retry_at_ms, Some(33_000));

        // Textless check-in dedup
        assert!(inbox.record_textless_check_in("g1".into(), "m1".into()));
        assert!(!inbox.record_textless_check_in("g1".into(), "m1".into()));
    }

    #[test]
    fn group_outbox_queue_caps_relay_results_and_pruning() {
        let mut outbox = GroupOutboxQueue::new();
        let e1 = GroupOutboxEntry {
            conversation_id: "g1".into(),
            message_id: "m1".into(),
            epoch: 1,
            payload: vec![1, 2, 3],
            waiting: vec![OutboxWaitingMember {
                fingerprint: "fp-bob".into(),
                failed_attempts: 0,
            }],
            sent_over_mesh: false,
            confirmed_by_relay: false,
            created_at_ms: 1_000,
        };
        assert!(outbox.add(e1).is_empty());

        let r1 = outbox
            .record_relay_result("g1", "m1", "fp-bob", false)
            .unwrap();
        assert!(!r1.removed_from_queue);
        assert_eq!(r1.updated.waiting[0].failed_attempts, 1);

        let r2 = outbox
            .record_relay_result("g1", "m1", "fp-bob", true)
            .unwrap();
        assert!(r2.removed_from_queue);
        assert!(r2.updated.confirmed_by_relay);
        assert!(outbox.entries().is_empty());
    }

    #[test]
    fn invite_queue_messages_from_a_later_epoch_wait_for_that_key() {
        let mut inbox = GroupInboxBuffer::new();
        assert!(inbox.enqueue_awaiting_invite("g1".into(), 2, vec![2], 1_000));
        assert!(inbox.enqueue_awaiting_invite("g1".into(), 3, vec![3], 1_000));
        assert!(inbox.enqueue_awaiting_invite("g2".into(), 9, vec![9], 1_000));

        let plan = inbox.on_state_accepted("g1", 2, 2_000);
        assert_eq!(plan.ready_payloads, vec![vec![2]]);
        assert_eq!(plan.next_retry_at_ms, Some(12_000));
        assert_eq!(
            inbox.pending_epochs_for_reconnect(2_000),
            vec![GroupPendingEpoch {
                conversation_id: "g1".into(),
                newest_epoch: 3
            }]
        );
        let plan = inbox.on_state_accepted("g1", 3, 3_000);
        assert_eq!(plan.ready_payloads, vec![vec![3]]);
        assert_eq!(plan.next_retry_at_ms, None);
        // The unrelated group is untouched.
        assert_eq!(
            inbox.on_state_accepted("g2", 9, 3_000).ready_payloads,
            vec![vec![9]]
        );

        // An expired later-epoch message schedules nothing.
        assert!(inbox.enqueue_awaiting_invite("g1".into(), 5, vec![5], 1_000));
        let plan = inbox.on_state_accepted("g1", 4, 1_000 + GROUP_INBOX_WAIT_MS);
        assert_eq!(
            (plan.ready_payloads.len(), plan.next_retry_at_ms),
            (0, None)
        );
    }

    #[test]
    fn expired_inbox_messages_release_the_shared_byte_budget() {
        let mut inbox = GroupInboxBuffer::new();
        let per_group = GROUP_INBOX_MAX_WAITING;
        let groups = GROUP_INBOX_MAX_TOTAL_WAITING_BYTES / GROUP_INBOX_MAX_WAITING_BYTES;
        for i in 0..groups {
            let mut payload = vec![0u8; GROUP_INBOX_MAX_WAITING_BYTES];
            payload[..8].copy_from_slice(&(i as u64).to_be_bytes());
            inbox.enqueue_awaiting_key(format!("g{}", i / per_group), 1, payload, 1_000);
        }
        assert_eq!(
            inbox.total_waiting_bytes(),
            GROUP_INBOX_MAX_TOTAL_WAITING_BYTES
        );
        assert!(!inbox.enqueue_awaiting_invite("new".into(), 1, vec![1], 1_001));
        assert!(inbox.enqueue_awaiting_invite(
            "new".into(),
            1,
            vec![1],
            1_000 + GROUP_INBOX_WAIT_MS
        ));
        assert_eq!(inbox.total_waiting_bytes(), 1);
    }

    #[test]
    fn re_adding_or_restoring_an_outbox_message_does_not_duplicate_it() {
        let entry = |id: &str, payload: u8| GroupOutboxEntry {
            conversation_id: "g1".into(),
            message_id: id.into(),
            epoch: 1,
            payload: vec![payload],
            waiting: vec![OutboxWaitingMember {
                fingerprint: "fp".into(),
                failed_attempts: 0,
            }],
            sent_over_mesh: false,
            confirmed_by_relay: false,
            created_at_ms: 1_000,
        };
        let payloads = |q: &GroupOutboxQueue| -> Vec<u8> {
            q.entries().iter().map(|e| e.payload[0]).collect()
        };
        let mut outbox = GroupOutboxQueue::new();
        outbox.add(entry("m1", 1));
        outbox.add(entry("m2", 2));
        assert!(outbox.add(entry("m1", 3)).is_empty());
        assert_eq!(payloads(&outbox), vec![2, 3]);
        outbox.prepend_restored(vec![entry("m0", 0), entry("m1", 9)]);
        assert_eq!(payloads(&outbox), vec![0, 2, 3]);
    }

    #[test]
    fn crew_radar_does_not_trust_timestamps_from_the_future() {
        let mut radar = CrewRadarState::new();
        let loc = CrewLocationBeacon::from_degrees(37.7, -122.4, 10, None, Some(80), 600).unwrap();
        let mut record = |sent: i64, now: i64| {
            radar.record(
                "g".into(),
                "fp".into(),
                "n".into(),
                Some(loc),
                None,
                sent,
                now,
            )
        };
        assert!(record(i64::MAX, 1_000));
        // A later, correctly timestamped update still wins.
        assert!(record(2_000, 2_000));
        assert!(record(i64::MAX, 3_000));
        drop(record);
        let pin = &radar.pins["g"]["fp"];
        assert_eq!(pin.updated_at_ms, 3_000);
        assert_eq!(pin.location.unwrap().expires_at_ms, 3_000 + 600_000);
    }

    #[test]
    fn group_key_delivery_throttling_and_retry_backoff() {
        assert_eq!(group_key_delivery_retry_delay_ms(1), 15_000);
        assert_eq!(group_key_delivery_retry_delay_ms(2), 30_000);
        assert_eq!(group_key_delivery_retry_delay_ms(5), 240_000);
        assert_eq!(group_key_delivery_retry_delay_ms(6), 300_000);
        assert_eq!(group_key_delivery_retry_delay_ms(u32::MAX), 300_000);

        let mut tracker = GroupKeyDeliveryTracker::new();
        for i in 1..=6u64 {
            assert!(tracker.may_answer_key_sync("g1".into(), "fp".into(), i * 100, 1_000 + i));
        }
        // 7th within 60s window blocked
        assert!(!tracker.may_answer_key_sync("g1".into(), "fp".into(), 700, 2_000));
        // Duplicate/older request timestamp blocked even after window
        assert!(!tracker.may_answer_key_sync("g1".into(), "fp".into(), 600, 100_000));
        // Newer request after 60s window allowed
        assert!(tracker.may_answer_key_sync("g1".into(), "fp".into(), 800, 100_000));
    }

    #[test]
    fn crew_radar_independent_merge_out_of_order_and_expiry() {
        let mut radar = CrewRadarState::new();
        let loc_old =
            CrewLocationBeacon::from_degrees(37.7, -122.4, 10, None, Some(80), 600).unwrap();
        let loc_new =
            CrewLocationBeacon::from_degrees(37.8, -122.5, 5, Some(90), Some(75), 600).unwrap();
        let check_in = CrewCheckInPayload {
            status: bitchat_wire::CrewCheckInStatus::Safe,
            battery_percent: Some(80),
        };

        // Newer location arrives first at t=2000
        assert!(radar.record(
            "grp1".into(),
            "fp1".into(),
            "AliceNew".into(),
            Some(loc_new),
            None,
            2_000,
            2_000,
        ));
        // Earlier check-in arrives out-of-order at t=1500: check-in is accepted without overwriting
        // newer location or nickname/updated_at_ms!
        assert!(radar.record(
            "grp1".into(),
            "fp1".into(),
            "AliceOld".into(),
            Some(loc_old),
            Some(check_in),
            1_500,
            2_500,
        ));
        let pins = radar.pins_for_group("grp1");
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].nickname, "AliceNew");
        assert_eq!(pins[0].updated_at_ms, 2_000);
        assert_eq!(pins[0].location.unwrap().value, loc_new);
        assert_eq!(pins[0].check_in.unwrap().value, check_in);
        assert_eq!(pins[0].next_expiry_ms(), Some(2_000 + 600_000));

        // Location expires at 602_000, check-in stays live until 1_500 + 1_800_000
        assert!(radar.prune_expired(602_000));
        let pins = radar.pins_for_group("grp1");
        assert_eq!(pins.len(), 1);
        assert!(pins[0].location.is_none());
        assert_eq!(pins[0].check_in.unwrap().value, check_in);

        // Sharing lifecycle
        let share = radar.start_sharing("grp1".into(), CrewShareDuration::OneHour, 10_000);
        assert_eq!(share.until_ms, Some(10_000 + CREW_SHARE_ONE_HOUR_MS));
        assert!(radar.is_sharing("grp1", 10_000 + CREW_SHARE_ONE_HOUR_MS - 1));
        assert!(!radar.is_sharing("grp1", 10_000 + CREW_SHARE_ONE_HOUR_MS));
        assert!(radar.end_expired_shares(10_000 + CREW_SHARE_ONE_HOUR_MS));
        assert!(radar.active_shares().is_empty());
    }

    #[test]
    fn group_message_delivery_validation_status_and_mesh_resend_throttle() {
        assert!(!group_is_valid_message_content("   \n\t "));
        assert!(group_is_valid_message_content("hello crew"));
        let max_emoji: String = "😀".repeat(GROUP_MAX_CONTENT_LENGTH);
        assert!(group_is_valid_message_content(&max_emoji));
        let over_emoji: String = "😀".repeat(GROUP_MAX_CONTENT_LENGTH + 1);
        assert!(!group_is_valid_message_content(&over_emoji));

        assert_eq!(
            group_initial_delivery_status(true, true, false),
            GroupInitialDeliveryStatus::Sent
        );
        assert_eq!(
            group_initial_delivery_status(false, false, false),
            GroupInitialDeliveryStatus::Sent
        );
        assert_eq!(
            group_initial_delivery_status(false, true, true),
            GroupInitialDeliveryStatus::Sending
        );
        assert_eq!(
            group_initial_delivery_status(false, true, false),
            GroupInitialDeliveryStatus::Failed
        );

        let mut resend = GroupMeshResendTracker::new();
        let fresh = GroupMeshResendCandidate {
            conversation_id: "g1".into(),
            message_id: "m1".into(),
            created_at_ms: 1_000_000,
        };
        let old = GroupMeshResendCandidate {
            conversation_id: "g1".into(),
            message_id: "m-old".into(),
            created_at_ms: 1_000_000 - GROUP_MESH_RESEND_WINDOW_MS - 1,
        };
        assert_eq!(
            resend.select_reconnect_resends(&[fresh.clone(), old], 1_000_000),
            vec![("g1".into(), "m1".into())]
        );
        // Within 10s interval: throttled
        assert!(resend
            .select_reconnect_resends(std::slice::from_ref(&fresh), 1_009_999)
            .is_empty());
        // At 10s interval: allowed again
        assert_eq!(
            resend.select_reconnect_resends(&[fresh], 1_010_000),
            vec![("g1".into(), "m1".into())]
        );
    }

    #[test]
    fn next_retry_skips_recipients_with_an_attempt_in_flight() {
        let mut tracker = GroupKeyDeliveryTracker::new();
        let recipient = |f: &str| GroupKeyRecipient {
            conversation_id: "g".into(),
            fingerprint: f.into(),
        };
        let attempt = GroupKeyAttempt {
            epoch: 1,
            key: [1; 32],
            kind: PendingKeyDeliveryKind::Invite,
            destination: "d".repeat(64),
        };
        let mut fail = |f: &str, now| {
            let gen = tracker
                .begin_attempt(recipient(f), attempt.clone(), now)
                .unwrap();
            tracker.complete_attempt(&recipient(f), gen, &attempt, false, true, true, now);
            tracker.next_retry_at_ms().unwrap()
        };
        let first = fail("a", 1_000);
        fail("b", 5_000);
        // While `a` is being retried its past-due time must not be reported again.
        let gen = tracker
            .begin_attempt(recipient("a"), attempt.clone(), first)
            .unwrap();
        let next = tracker.next_retry_at_ms().unwrap();
        assert!(next > first, "{next} is not after {first}");
        tracker.complete_attempt(&recipient("a"), gen, &attempt, true, true, true, first);
        assert_eq!(tracker.next_retry_at_ms(), Some(next));
    }

    #[test]
    fn clock_changes_do_not_lock_out_key_sync() {
        let mut tracker = GroupKeyDeliveryTracker::new();
        let now = 10_000_000u64;
        let ask = |t: &mut GroupKeyDeliveryTracker, ts, now| {
            t.may_answer_key_sync("g".into(), "f".into(), ts, now)
        };
        // A requester a day ahead is answered, and again soon after fixing its clock.
        assert!(ask(&mut tracker, now + 86_400_000, now));
        assert!(!ask(&mut tracker, now + 1_000, now + 1_000));
        let later = now + GROUP_KEY_SYNC_MAX_REQUEST_SKEW_MS + 1;
        assert!(ask(&mut tracker, later, later));
        assert!(!ask(&mut tracker, later, later), "replay");

        // Our own clock moving back ends the cooldowns.
        assert!(tracker.may_replay_on_reconnect("g".into(), "f".into(), now));
        assert!(!tracker.may_replay_on_reconnect("g".into(), "f".into(), now + 1));
        assert!(tracker.may_replay_on_reconnect("g".into(), "f".into(), now - 5_000));
    }
}
