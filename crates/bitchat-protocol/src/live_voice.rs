//! Sans-I/O live push-to-talk voice burst reassembler and finalized-note absorption engine.
//!
//! Unifies iOS and Android inbound live voice burst assembly, resolving all cross-platform
//! divergences:
//! 1. Strict UUID-prefixed `.m4a` voice filename parser (rejects path traversal, `voice_live_*`,
//!    `.aac`, and date-stamped notes).
//! 2. Explicit `gap_since_ms` deadline (`LIVE_VOICE_GAP_SKIP_MS = 500 ms`) evaluated on both
//!    packet arrival and `tick(now_ms)`.
//! 3. Bounded out-of-order reorder buffer (`LIVE_VOICE_MAX_BUFFERED_PACKETS = 128`).
//! 4. Exact integer inbound flood-rate limiter (`6_000 B/s` with `2_000 ms` burst credit and
//!    `384 KiB` hard burst ceiling).
//! 5. RFC 1982 modular `u16` sequence wrap-around (`dist = seq.wrapping_sub(next_seq)`) and
//!    `u32` packet completion accounting.

use std::collections::HashMap;

use bitchat_wire::{VoiceBurstCodec, VoiceBurstKind, VoiceBurstPacket};

fn burst_id_to_lower_hex(burst_id: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in burst_id {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Maximum concurrent active live voice assemblies across all scopes.
pub const LIVE_VOICE_MAX_CONCURRENT_ASSEMBLIES: usize = 8;
/// Hard byte ceiling for a single inbound live voice burst (384 KiB).
pub const LIVE_VOICE_MAX_BURST_BYTES: usize = 384 * 1_024;
/// Sustained inbound bitrate cap per burst (bytes/second).
pub const LIVE_VOICE_INBOUND_BYTES_PER_SECOND: u64 = 6_000;
/// Initial burst credit window for rate limiting (milliseconds).
pub const LIVE_VOICE_RATE_INITIAL_CREDIT_MS: u64 = 2_000;
/// Maximum out-of-order packets buffered per active assembly.
pub const LIVE_VOICE_MAX_BUFFERED_PACKETS: usize = 128;
/// Maximum time to wait for a missing sequence before skipping the gap (milliseconds).
pub const LIVE_VOICE_GAP_SKIP_MS: u64 = 500;
/// Idle timeout after the last packet before auto-finalizing an active burst (milliseconds).
pub const LIVE_VOICE_IDLE_TIMEOUT_MS: u64 = 3_000;
/// Retention TTL for finished bursts awaiting finalized note absorption (10 minutes).
pub const LIVE_VOICE_FINISHED_TTL_MS: u64 = 10 * 60 * 1_000;
/// Maximum retained finished bursts awaiting absorption.
pub const LIVE_VOICE_FINISHED_CAP: usize = 32;
/// Maximum age/skew for public mesh live voice frames (30 seconds).
pub const LIVE_VOICE_PUBLIC_FRAME_MAX_AGE_MS: u64 = 30_000;

/// Conversation scope of a live voice burst.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LiveVoiceScope {
    DirectMessage,
    PublicMesh,
    Group { conversation_id: String },
}

/// Unique identity of a live voice burst assembly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LiveVoiceKey {
    pub peer_id: String,
    pub scope: LiveVoiceScope,
    pub burst_id: String,
}

impl LiveVoiceKey {
    /// Conversation ID where the live row resides, or `None` for the public `#mesh` timeline.
    pub fn private_conversation_id(&self) -> Option<&str> {
        match &self.scope {
            LiveVoiceScope::PublicMesh => None,
            LiveVoiceScope::DirectMessage => Some(&self.peer_id),
            LiveVoiceScope::Group { conversation_id } => Some(conversation_id),
        }
    }
}

/// Active live talker entry (ordered oldest-first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVoiceActiveTalker {
    pub key: LiveVoiceKey,
    pub nickname: String,
    pub message_id: String,
}

/// Summary emitted when an active live burst finalizes with at least one decoded audio frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVoiceFinishedSummary {
    pub key: LiveVoiceKey,
    pub message_id: String,
    pub nickname: String,
    pub started_timestamp_ms: u64,
    pub data_packets: u32,
    pub frames: u32,
    pub bytes: u32,
    pub expected_packets: Option<u16>,
    pub missing_packets: u32,
    pub is_complete: bool,
    pub had_existing_group_note: bool,
}

/// Side-effect instruction emitted by [`LiveVoiceReassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveVoiceAction {
    Started {
        key: LiveVoiceKey,
        message_id: String,
        nickname: String,
        timestamp_ms: u64,
        had_existing_group_note: bool,
    },
    DeliverFrames {
        key: LiveVoiceKey,
        message_id: String,
        frames: Vec<Vec<u8>>,
    },
    Finished(LiveVoiceFinishedSummary),
    RemovedEmpty {
        key: LiveVoiceKey,
        message_id: String,
        had_existing_group_note: bool,
    },
    Canceled {
        key: LiveVoiceKey,
        message_id: String,
    },
}

/// Result of ingesting a single wire `VoiceBurstPacket` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVoiceIngestResult {
    pub accepted: bool,
    pub actions: Vec<LiveVoiceAction>,
    pub next_deadline_ms: Option<u64>,
}

/// Result of advancing timers via [`LiveVoiceReassembler::tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVoiceTickResult {
    pub actions: Vec<LiveVoiceAction>,
    pub next_deadline_ms: Option<u64>,
}

/// Result of matching a finalized voice note filename against active or finished bursts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveVoiceNoteAbsorption {
    NotMatched,
    /// A finalized group note arrived while its live stream is still actively receiving packets.
    AttachedToActiveGroupStream {
        key: LiveVoiceKey,
        live_message_id: String,
        timestamp_ms: u64,
    },
    /// Matched a finished burst (or finalized an active DM/Public burst) for replacement.
    AbsorbedFinished {
        key: LiveVoiceKey,
        finished_message_id: String,
        nickname: String,
        timestamp_ms: u64,
        is_complete: bool,
        extra_actions: Vec<LiveVoiceAction>,
    },
}

fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Extracts the canonical 16-char lowercase hex burst ID from a finalized live voice note filename.
///
/// Accepts:
/// - `voice_<16hex>.m4a`
/// - `voice_<16hex> <suffix>.m4a` / `voice_<16hex>_<suffix>.m4a` (e.g. deduplicated download names)
/// - `<UUID>_voice_<16hex>.m4a` (UUID-prefixed storage filenames)
///
/// Rejects path separators (`/` or `\`), `voice_live_*`, `.aac`, date-stamped names, and
/// non-hex burst IDs.
pub fn burst_id_from_voice_filename(name: &str) -> Option<String> {
    if name.contains('/') || name.contains('\\') {
        return None;
    }
    let stripped =
        if name.len() > 37 && name.as_bytes()[36] == b'_' && is_canonical_uuid(&name[..36]) {
            &name[37..]
        } else {
            name
        };
    let rest = stripped.strip_prefix("voice_")?;
    let (id_part, suffix) = rest.split_at_checked(16)?;
    if !id_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let suffix_lower = suffix.to_ascii_lowercase();
    let valid_suffix = suffix_lower == ".m4a"
        || (suffix_lower.ends_with(".m4a")
            && (suffix_lower.starts_with(' ') || suffix_lower.starts_with('_')));
    if !valid_suffix {
        return None;
    }
    Some(id_part.to_ascii_lowercase())
}

/// Exact overflow-free integer flood-rate and burst-size quota check.
///
/// `received_bytes <= 384 KiB` AND `received_bytes <= 6_000 * (elapsed_ms + 2_000) / 1_000`.
pub const fn live_voice_rate_within_quota(
    received_bytes: usize,
    started_at_ms: u64,
    now_ms: u64,
) -> bool {
    if received_bytes > LIVE_VOICE_MAX_BURST_BYTES {
        return false;
    }
    let elapsed_ms = now_ms.saturating_sub(started_at_ms);
    let credit_ms = (elapsed_ms as u128) + (LIVE_VOICE_RATE_INITIAL_CREDIT_MS as u128);
    let max_allowed = ((LIVE_VOICE_INBOUND_BYTES_PER_SECOND as u128) * credit_ms) / 1_000;
    (received_bytes as u128) <= max_allowed
}

/// RFC 1982 modular `u16` distance `seq - next_seq (mod 65536)`.
///
/// - `0` => exact next expected packet.
/// - `1..=0x7FFF` => future packet (gap ahead).
/// - `0x8000..=0xFFFF` => stale / already-passed packet.
pub const fn live_voice_sequence_distance(seq: u16, next_seq: u16) -> u16 {
    seq.wrapping_sub(next_seq)
}

/// True iff a public `#mesh` live voice frame timestamp is within ±30 seconds of `now_ms`.
pub const fn live_voice_public_frame_fresh(packet_timestamp_ms: u64, now_ms: u64) -> bool {
    now_ms.abs_diff(packet_timestamp_ms) <= LIVE_VOICE_PUBLIC_FRAME_MAX_AGE_MS
}

#[derive(Debug, Clone)]
struct Assembly {
    key: LiveVoiceKey,
    message_id: String,
    nickname: String,
    timestamp_ms: u64,
    started_at_ms: u64,
    last_packet_at_ms: u64,
    gap_since_ms: Option<u64>,
    buffered: HashMap<u16, Vec<Vec<u8>>>,
    next_sequence: u16,
    delivered_frames: u32,
    delivered_packets: u32,
    missing_packets: u32,
    received_bytes: usize,
    end_total_packets: Option<u16>,
    has_group_note: bool,
}

impl Assembly {
    fn next_deadline_ms(&self) -> u64 {
        let idle_at = self
            .last_packet_at_ms
            .saturating_add(LIVE_VOICE_IDLE_TIMEOUT_MS);
        match self.gap_since_ms {
            Some(gap_start) => idle_at.min(gap_start.saturating_add(LIVE_VOICE_GAP_SKIP_MS)),
            None => idle_at,
        }
    }

    fn is_complete(&self) -> bool {
        self.end_total_packets.is_some_and(|total| {
            self.delivered_packets.saturating_add(self.missing_packets) >= u32::from(total)
        })
    }

    fn nearest_future_sequence(&self) -> Option<(u16, u16)> {
        let mut best: Option<(u16, u16)> = None;
        for &seq in self.buffered.keys() {
            let dist = live_voice_sequence_distance(seq, self.next_sequence);
            if dist < 0x8000 {
                match best {
                    None => best = Some((seq, dist)),
                    Some((_, best_dist)) if dist < best_dist => best = Some((seq, dist)),
                    _ => {}
                }
            }
        }
        best
    }

    fn skip_gap_to_nearest(&mut self) -> bool {
        let Some((seq, dist)) = self.nearest_future_sequence() else {
            // Only stale entries remained; clear them so drain terminates.
            self.buffered.clear();
            self.gap_since_ms = None;
            return false;
        };
        if dist > 0 {
            self.missing_packets = self.missing_packets.saturating_add(u32::from(dist));
        }
        self.next_sequence = seq;
        self.gap_since_ms = None;
        true
    }

    fn drain_in_order(&mut self, now_ms: u64, actions: &mut Vec<LiveVoiceAction>) {
        let mut drained_frames: Vec<Vec<u8>> = Vec::new();
        loop {
            if let Some(frames) = self.buffered.remove(&self.next_sequence) {
                self.delivered_frames = self.delivered_frames.saturating_add(frames.len() as u32);
                self.delivered_packets = self.delivered_packets.saturating_add(1);
                self.next_sequence = self.next_sequence.wrapping_add(1);
                self.gap_since_ms = None;
                drained_frames.extend(frames);
                continue;
            }
            if !self.buffered.is_empty() {
                if let Some(gap_start) = self.gap_since_ms {
                    if now_ms.saturating_sub(gap_start) >= LIVE_VOICE_GAP_SKIP_MS
                        && self.skip_gap_to_nearest()
                    {
                        continue;
                    }
                } else {
                    self.gap_since_ms = Some(now_ms);
                }
            }
            break;
        }
        if !drained_frames.is_empty() {
            actions.push(LiveVoiceAction::DeliverFrames {
                key: self.key.clone(),
                message_id: self.message_id.clone(),
                frames: drained_frames,
            });
        }
    }
}

#[derive(Debug, Clone)]
struct FinishedBurstRecord {
    key: LiveVoiceKey,
    message_id: String,
    nickname: String,
    timestamp_ms: u64,
    expires_at_ms: u64,
    is_complete: bool,
}

/// Sans-I/O live voice burst reassembler managing bounded concurrent streams, gap skipping,
/// idle finalization, flood-rate enforcement, and finalized-note absorption.
#[derive(Debug, Clone, Default)]
pub struct LiveVoiceReassembler {
    assemblies: Vec<Assembly>,
    finished: Vec<FinishedBurstRecord>,
    /// Bursts whose finalized note took over the live row, oldest first, with their expiry.
    absorbed: Vec<(LiveVoiceKey, u64)>,
}

impl LiveVoiceReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all currently active live talkers in oldest-first insertion order.
    pub fn active_talkers(&self) -> Vec<LiveVoiceActiveTalker> {
        self.assemblies
            .iter()
            .map(|a| LiveVoiceActiveTalker {
                key: a.key.clone(),
                nickname: a.nickname.clone(),
                message_id: a.message_id.clone(),
            })
            .collect()
    }

    /// Returns the number of currently active live assemblies.
    pub fn active_count(&self) -> usize {
        self.assemblies.len()
    }

    /// Returns the number of finished bursts retained for note absorption.
    pub fn finished_count(&self) -> usize {
        self.finished.len()
    }

    /// Next monotonic deadline (in ms) when the caller should invoke [`Self::tick`], if any.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.assemblies.iter().map(Assembly::next_deadline_ms).min()
    }

    /// Updates the message ID associated with an active live assembly (e.g. when a finalized
    /// group voice note attaches to an in-progress stream and replaces its temporary live ID).
    pub fn update_active_message_id(&mut self, key: &LiveVoiceKey, new_message_id: String) -> bool {
        if let Some(a) = self.assemblies.iter_mut().find(|a| &a.key == key) {
            a.message_id = new_message_id;
            true
        } else {
            false
        }
    }

    /// Ingests one raw `VoiceBurstPacket` wire payload.
    ///
    /// - `fallback_message_id` is assigned if this packet starts a new assembly without an
    ///   already-arrived group note.
    /// - `existing_group_note_message_id` should be `Some(id)` when a finalized group note with
    ///   the same `(peer_id, conversation_id, burst_id)` arrived before the live stream started.
    /// - `enforce_public_freshness`: when `true` and `scope == PublicMesh`, rejects packets whose
    ///   `packet_timestamp_ms` is outside ±30 s of `now_ms`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_packet(
        &mut self,
        peer_id: &str,
        nickname: &str,
        scope: LiveVoiceScope,
        payload: &[u8],
        packet_timestamp_ms: u64,
        fallback_message_id: &str,
        existing_group_note_message_id: Option<&str>,
        enforce_public_freshness: bool,
        now_ms: u64,
    ) -> LiveVoiceIngestResult {
        let Ok(packet) = VoiceBurstPacket::decode(payload) else {
            return LiveVoiceIngestResult {
                accepted: false,
                actions: Vec::new(),
                next_deadline_ms: self.next_deadline_ms(),
            };
        };

        let is_group_scope = matches!(scope, LiveVoiceScope::Group { .. });
        if is_group_scope != packet.group_id.is_some() {
            return LiveVoiceIngestResult {
                accepted: false,
                actions: Vec::new(),
                next_deadline_ms: self.next_deadline_ms(),
            };
        }

        if enforce_public_freshness
            && matches!(scope, LiveVoiceScope::PublicMesh)
            && !live_voice_public_frame_fresh(packet_timestamp_ms, now_ms)
        {
            return LiveVoiceIngestResult {
                accepted: false,
                actions: Vec::new(),
                next_deadline_ms: self.next_deadline_ms(),
            };
        }

        let key = LiveVoiceKey {
            peer_id: peer_id.to_owned(),
            scope,
            burst_id: burst_id_to_lower_hex(&packet.burst_id),
        };

        let mut actions = Vec::new();
        let idx = match self.assemblies.iter().position(|a| a.key == key) {
            Some(i) => i,
            None => {
                if matches!(
                    packet.kind,
                    VoiceBurstKind::End { .. } | VoiceBurstKind::Canceled
                ) {
                    return LiveVoiceIngestResult {
                        accepted: true,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
                // Audio that arrives after its note must not open a second row.
                if self
                    .absorbed
                    .iter()
                    .any(|(k, expires_at_ms)| *k == key && now_ms < *expires_at_ms)
                {
                    return LiveVoiceIngestResult {
                        accepted: true,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
                if self.assemblies.len() >= LIVE_VOICE_MAX_CONCURRENT_ASSEMBLIES {
                    return LiveVoiceIngestResult {
                        accepted: false,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
                let (message_id, had_existing_group_note) = match existing_group_note_message_id {
                    Some(existing) if is_group_scope => (existing.to_owned(), true),
                    _ => (fallback_message_id.to_owned(), false),
                };
                actions.push(LiveVoiceAction::Started {
                    key: key.clone(),
                    message_id: message_id.clone(),
                    nickname: nickname.to_owned(),
                    timestamp_ms: packet_timestamp_ms,
                    had_existing_group_note,
                });
                self.assemblies.push(Assembly {
                    key: key.clone(),
                    message_id,
                    nickname: nickname.to_owned(),
                    timestamp_ms: packet_timestamp_ms,
                    started_at_ms: now_ms,
                    last_packet_at_ms: now_ms,
                    gap_since_ms: None,
                    buffered: HashMap::new(),
                    next_sequence: 1,
                    delivered_frames: 0,
                    delivered_packets: 0,
                    missing_packets: 0,
                    received_bytes: 0,
                    end_total_packets: None,
                    has_group_note: had_existing_group_note,
                });
                self.assemblies.len() - 1
            }
        };

        // Flood-rate & burst-size ceiling check.
        let over_quota = {
            let a = &mut self.assemblies[idx];
            a.received_bytes = a.received_bytes.saturating_add(payload.len());
            !live_voice_rate_within_quota(a.received_bytes, a.started_at_ms, now_ms)
        };
        if over_quota {
            self.finalize_at(idx, now_ms, &mut actions);
            return LiveVoiceIngestResult {
                accepted: false,
                actions,
                next_deadline_ms: self.next_deadline_ms(),
            };
        }

        self.assemblies[idx].last_packet_at_ms = now_ms;

        match packet.kind {
            VoiceBurstKind::Start { codec } => {
                if codec != VoiceBurstCodec::AacLc16kMono {
                    self.cancel_at(idx, &mut actions);
                    return LiveVoiceIngestResult {
                        accepted: false,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
            }
            VoiceBurstKind::Frames { frames } => {
                let a = &mut self.assemblies[idx];
                let dist = live_voice_sequence_distance(packet.sequence, a.next_sequence);
                if dist >= 0x8000 || a.buffered.contains_key(&packet.sequence) {
                    return LiveVoiceIngestResult {
                        accepted: true,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
                if dist > 0 && a.buffered.len() >= LIVE_VOICE_MAX_BUFFERED_PACKETS {
                    return LiveVoiceIngestResult {
                        accepted: false,
                        actions,
                        next_deadline_ms: self.next_deadline_ms(),
                    };
                }
                a.buffered.insert(packet.sequence, frames);
                a.drain_in_order(now_ms, &mut actions);
                if a.is_complete() {
                    self.finalize_at(idx, now_ms, &mut actions);
                }
            }
            VoiceBurstKind::End {
                total_data_packets, ..
            } => {
                let a = &mut self.assemblies[idx];
                a.end_total_packets = Some(total_data_packets);
                a.drain_in_order(now_ms, &mut actions);
                if a.is_complete() {
                    self.finalize_at(idx, now_ms, &mut actions);
                }
            }
            VoiceBurstKind::Canceled => {
                self.cancel_at(idx, &mut actions);
            }
        }

        LiveVoiceIngestResult {
            accepted: true,
            actions,
            next_deadline_ms: self.next_deadline_ms(),
        }
    }

    /// Evaluates gap-skip and idle-timeout deadlines across all active assemblies and prunes
    /// expired finished-burst absorption entries.
    pub fn tick(&mut self, now_ms: u64) -> LiveVoiceTickResult {
        self.prune_finished(now_ms);
        let mut actions = Vec::new();
        let keys: Vec<LiveVoiceKey> = self.assemblies.iter().map(|a| a.key.clone()).collect();

        for key in keys {
            let Some(idx) = self.assemblies.iter().position(|a| a.key == key) else {
                continue;
            };
            let is_idle = now_ms.saturating_sub(self.assemblies[idx].last_packet_at_ms)
                >= LIVE_VOICE_IDLE_TIMEOUT_MS;
            if is_idle {
                self.finalize_at(idx, now_ms, &mut actions);
                continue;
            }
            let gap_due = self.assemblies[idx]
                .gap_since_ms
                .is_some_and(|g| now_ms.saturating_sub(g) >= LIVE_VOICE_GAP_SKIP_MS);
            if gap_due {
                let complete = {
                    let a = &mut self.assemblies[idx];
                    if a.skip_gap_to_nearest() {
                        a.drain_in_order(now_ms, &mut actions);
                    }
                    a.is_complete()
                };
                if complete {
                    self.finalize_at(idx, now_ms, &mut actions);
                }
            }
        }

        LiveVoiceTickResult {
            actions,
            next_deadline_ms: self.next_deadline_ms(),
        }
    }

    /// Explicitly finalizes one active assembly (if present).
    pub fn finalize_key(&mut self, key: &LiveVoiceKey, now_ms: u64) -> Vec<LiveVoiceAction> {
        let mut actions = Vec::new();
        if let Some(idx) = self.assemblies.iter().position(|a| &a.key == key) {
            self.finalize_at(idx, now_ms, &mut actions);
        }
        actions
    }

    /// Attempts to absorb a finalized voice note into an existing live burst.
    ///
    /// - For `DirectMessage` / `PublicMesh`: finalizes any still-active burst for the same key
    ///   first, then pops the matching finished burst for replacement.
    /// - For `Group`: if the live stream is still active and has no note yet, marks it attached
    ///   (stream keeps running in the same row); otherwise pops a matching finished burst.
    pub fn absorb_note(
        &mut self,
        peer_id: &str,
        scope: LiveVoiceScope,
        file_name: &str,
        now_ms: u64,
    ) -> LiveVoiceNoteAbsorption {
        let Some(burst_id) = burst_id_from_voice_filename(file_name) else {
            return LiveVoiceNoteAbsorption::NotMatched;
        };
        let key = LiveVoiceKey {
            peer_id: peer_id.to_owned(),
            scope: scope.clone(),
            burst_id,
        };

        if matches!(scope, LiveVoiceScope::Group { .. }) {
            if let Some(a) = self.assemblies.iter_mut().find(|a| a.key == key) {
                if a.has_group_note {
                    return LiveVoiceNoteAbsorption::NotMatched;
                }
                a.has_group_note = true;
                return LiveVoiceNoteAbsorption::AttachedToActiveGroupStream {
                    key,
                    live_message_id: a.message_id.clone(),
                    timestamp_ms: a.timestamp_ms,
                };
            }
            self.prune_finished(now_ms);
            let Some(pos) = self.finished.iter().position(|f| f.key == key) else {
                return LiveVoiceNoteAbsorption::NotMatched;
            };
            let finished = self.finished.remove(pos);
            return LiveVoiceNoteAbsorption::AbsorbedFinished {
                key,
                finished_message_id: finished.message_id,
                nickname: finished.nickname,
                timestamp_ms: finished.timestamp_ms,
                is_complete: finished.is_complete,
                extra_actions: Vec::new(),
            };
        }

        // DirectMessage / PublicMesh: finalize any active assembly first.
        let mut extra_actions = Vec::new();
        let mut empty_row = None;
        if let Some(idx) = self.assemblies.iter().position(|a| a.key == key) {
            let a = &self.assemblies[idx];
            let row = (a.message_id.clone(), a.nickname.clone(), a.timestamp_ms);
            self.finalize_at(idx, now_ms, &mut extra_actions);
            // No audio arrived before the note: the note takes over the empty live row, so the
            // host must not remove that row.
            let before = extra_actions.len();
            extra_actions.retain(|a| !matches!(a, LiveVoiceAction::RemovedEmpty { .. }));
            if extra_actions.len() != before {
                empty_row = Some(row);
            }
        }
        if let Some((finished_message_id, nickname, timestamp_ms)) = empty_row {
            self.remember_absorbed(&key, now_ms);
            return LiveVoiceNoteAbsorption::AbsorbedFinished {
                key,
                finished_message_id,
                nickname,
                timestamp_ms,
                is_complete: false,
                extra_actions,
            };
        }
        self.prune_finished(now_ms);
        let Some(pos) = self.finished.iter().position(|f| f.key == key) else {
            return LiveVoiceNoteAbsorption::NotMatched;
        };
        let finished = self.finished.remove(pos);
        self.remember_absorbed(&key, now_ms);
        LiveVoiceNoteAbsorption::AbsorbedFinished {
            key,
            finished_message_id: finished.message_id,
            nickname: finished.nickname,
            timestamp_ms: finished.timestamp_ms,
            is_complete: finished.is_complete,
            extra_actions,
        }
    }

    /// Cancels all active bursts and forgets finished bursts for a group conversation.
    pub fn discard_group(&mut self, conversation_id: &str) -> Vec<LiveVoiceAction> {
        let mut actions = Vec::new();
        let mut i = 0;
        while i < self.assemblies.len() {
            let matches_group = matches!(
                &self.assemblies[i].key.scope,
                LiveVoiceScope::Group { conversation_id: cid } if cid == conversation_id
            );
            if matches_group {
                self.cancel_at(i, &mut actions);
            } else {
                i += 1;
            }
        }
        self.finished.retain(|f| {
            !matches!(
                &f.key.scope,
                LiveVoiceScope::Group { conversation_id: cid } if cid == conversation_id
            )
        });
        actions
    }

    /// Cancels all active assemblies and clears all finished-burst state.
    pub fn reset(&mut self) -> Vec<LiveVoiceAction> {
        let mut actions = Vec::new();
        while !self.assemblies.is_empty() {
            self.cancel_at(0, &mut actions);
        }
        self.finished.clear();
        self.absorbed.clear();
        actions
    }

    fn cancel_at(&mut self, idx: usize, actions: &mut Vec<LiveVoiceAction>) {
        let removed = self.assemblies.remove(idx);
        actions.push(LiveVoiceAction::Canceled {
            key: removed.key,
            message_id: removed.message_id,
        });
    }

    fn finalize_at(&mut self, idx: usize, now_ms: u64, actions: &mut Vec<LiveVoiceAction>) {
        let mut assembly = self.assemblies.remove(idx);
        // Drain any remaining buffered packets in modular sequence order.
        while !assembly.buffered.is_empty() {
            if !assembly.skip_gap_to_nearest() {
                break;
            }
            assembly.drain_in_order(now_ms, actions);
        }

        let missing_packets = match assembly.end_total_packets {
            Some(total) => u32::from(total)
                .saturating_sub(assembly.delivered_packets)
                .max(assembly.missing_packets),
            None => assembly.missing_packets,
        };

        if assembly.delivered_frames == 0 {
            actions.push(LiveVoiceAction::RemovedEmpty {
                key: assembly.key,
                message_id: assembly.message_id,
                had_existing_group_note: assembly.has_group_note,
            });
            return;
        }

        let is_complete = assembly.end_total_packets.is_some() && missing_packets == 0;
        self.prune_finished(now_ms);
        if !assembly.has_group_note {
            self.finished.retain(|f| f.key != assembly.key);
            while self.finished.len() >= LIVE_VOICE_FINISHED_CAP {
                let oldest_idx = self
                    .finished
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, f)| f.expires_at_ms)
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                self.finished.remove(oldest_idx);
            }
            self.finished.push(FinishedBurstRecord {
                key: assembly.key.clone(),
                message_id: assembly.message_id.clone(),
                nickname: assembly.nickname.clone(),
                timestamp_ms: assembly.timestamp_ms,
                expires_at_ms: now_ms.saturating_add(LIVE_VOICE_FINISHED_TTL_MS),
                is_complete,
            });
        }

        actions.push(LiveVoiceAction::Finished(LiveVoiceFinishedSummary {
            key: assembly.key,
            message_id: assembly.message_id,
            nickname: assembly.nickname,
            started_timestamp_ms: assembly.timestamp_ms,
            data_packets: assembly.delivered_packets,
            frames: assembly.delivered_frames,
            bytes: assembly.received_bytes.min(u32::MAX as usize) as u32,
            expected_packets: assembly.end_total_packets,
            missing_packets,
            is_complete,
            had_existing_group_note: assembly.has_group_note,
        }));
    }

    fn remember_absorbed(&mut self, key: &LiveVoiceKey, now_ms: u64) {
        self.absorbed
            .retain(|(k, expires_at_ms)| k != key && now_ms < *expires_at_ms);
        if self.absorbed.len() >= LIVE_VOICE_FINISHED_CAP {
            self.absorbed.remove(0);
        }
        self.absorbed.push((
            key.clone(),
            now_ms.saturating_add(LIVE_VOICE_FINISHED_TTL_MS),
        ));
    }

    fn prune_finished(&mut self, now_ms: u64) {
        self.finished.retain(|f| f.expires_at_ms > now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_start(burst_id: [u8; 8], group_id: Option<[u8; 16]>) -> Vec<u8> {
        VoiceBurstPacket {
            burst_id,
            sequence: 0,
            kind: VoiceBurstKind::Start {
                codec: VoiceBurstCodec::AacLc16kMono,
            },
            group_id,
        }
        .encode()
        .unwrap()
    }

    fn encode_data(
        burst_id: [u8; 8],
        sequence: u16,
        frames: Vec<Vec<u8>>,
        group_id: Option<[u8; 16]>,
    ) -> Vec<u8> {
        VoiceBurstPacket {
            burst_id,
            sequence,
            kind: VoiceBurstKind::Frames { frames },
            group_id,
        }
        .encode()
        .unwrap()
    }

    fn encode_end(
        burst_id: [u8; 8],
        sequence: u16,
        total_data_packets: u16,
        group_id: Option<[u8; 16]>,
    ) -> Vec<u8> {
        VoiceBurstPacket {
            burst_id,
            sequence,
            kind: VoiceBurstKind::End {
                total_data_packets,
                duration_ms: 1_000,
            },
            group_id,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn voice_filename_parser_handles_uuid_prefix_and_rejects_traversal_or_aac() {
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789ABCDEF.m4a"),
            Some("0123456789abcdef".to_owned())
        );
        assert_eq!(
            burst_id_from_voice_filename(
                "550e8400-e29b-41d4-a716-446655440000_voice_0123456789abcdef.m4a"
            ),
            Some("0123456789abcdef".to_owned())
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789abcdef (1).M4A"),
            Some("0123456789abcdef".to_owned())
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789abcdef_2.m4a"),
            Some("0123456789abcdef".to_owned())
        );
        // Rejections
        assert_eq!(
            burst_id_from_voice_filename("../voice_0123456789abcdef.m4a"),
            None
        );
        assert_eq!(
            burst_id_from_voice_filename("dir\\voice_0123456789abcdef.m4a"),
            None
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_live_0123456789abcdef.aac"),
            None
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789abcdef.aac"),
            None
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_20260401_123456.m4a"),
            None
        );
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789abcdefextra.m4a"),
            None
        );
    }

    #[test]
    fn reassembler_skips_gaps_at_500ms_and_handles_u16_wraparound() {
        let mut r = LiveVoiceReassembler::new();
        let bid = [0xAA; 8];
        let t0 = 10_000u64;

        // Start + seq 2 (gap at seq 1)
        let res1 = r.ingest_packet(
            "peer1",
            "alice",
            LiveVoiceScope::DirectMessage,
            &encode_start(bid, None),
            t0,
            "msg-1",
            None,
            true,
            t0,
        );
        assert!(res1.accepted);
        assert_eq!(res1.next_deadline_ms, Some(t0 + LIVE_VOICE_IDLE_TIMEOUT_MS));

        let res2 = r.ingest_packet(
            "peer1",
            "alice",
            LiveVoiceScope::DirectMessage,
            &encode_data(bid, 2, vec![vec![1, 2, 3]], None),
            t0,
            "msg-1",
            None,
            true,
            t0 + 10,
        );
        assert!(res2.accepted);
        assert!(res2.actions.is_empty());
        assert_eq!(
            res2.next_deadline_ms,
            Some(t0 + 10 + LIVE_VOICE_GAP_SKIP_MS)
        );

        // 1ms before gap timeout -> still waiting.
        let tick_early = r.tick(t0 + 10 + LIVE_VOICE_GAP_SKIP_MS - 1);
        assert!(tick_early.actions.is_empty());

        // At gap timeout -> skips seq 1 (missing = 1) and delivers seq 2.
        let tick_due = r.tick(t0 + 10 + LIVE_VOICE_GAP_SKIP_MS);
        assert!(matches!(
            tick_due.actions.as_slice(),
            [LiveVoiceAction::DeliverFrames { frames, .. }] if frames == &[vec![1, 2, 3]]
        ));

        // End packet reports 2 total packets -> delivered(1) + missing(1) == 2 => finalizes incomplete.
        let res3 = r.ingest_packet(
            "peer1",
            "alice",
            LiveVoiceScope::DirectMessage,
            &encode_end(bid, 3, 2, None),
            t0,
            "msg-1",
            None,
            true,
            t0 + 600,
        );
        assert!(res3.accepted);
        assert!(matches!(
            res3.actions.as_slice(),
            [LiveVoiceAction::Finished(s)]
                if s.data_packets == 1 && s.missing_packets == 1 && !s.is_complete
        ));

        // Verify RFC 1982 wrap-around distance helper directly at 0xFFFF -> 0.
        assert_eq!(live_voice_sequence_distance(0, 0xFFFF), 1);
        assert_eq!(live_voice_sequence_distance(0xFFFE, 0), 0xFFFE);
        assert!(live_voice_sequence_distance(0xFFFE, 0) >= 0x8000);
    }

    #[test]
    fn reassembler_enforces_buffer_cap_rate_quota_and_group_absorption() {
        let mut r = LiveVoiceReassembler::new();
        let bid = [0x11; 8];
        let gid = [0x22; 16];
        let scope = LiveVoiceScope::Group {
            conversation_id: "grp-1".into(),
        };
        let t0 = 50_000u64;

        // Scope mismatch rejected.
        assert!(
            !r.ingest_packet(
                "p1",
                "bob",
                scope.clone(),
                &encode_start(bid, None),
                t0,
                "m1",
                None,
                true,
                t0,
            )
            .accepted
        );

        // Group stream starts, note arrives mid-stream -> attaches to active stream.
        assert!(
            r.ingest_packet(
                "p1",
                "bob",
                scope.clone(),
                &encode_start(bid, Some(gid)),
                t0,
                "live-1",
                None,
                true,
                t0,
            )
            .accepted
        );
        let absorbed = r.absorb_note("p1", scope.clone(), "voice_1111111111111111.m4a", t0 + 50);
        assert!(matches!(
            absorbed,
            LiveVoiceNoteAbsorption::AttachedToActiveGroupStream {
                ref live_message_id,
                ..
            } if live_message_id == "live-1"
        ));
        // Second absorption attempt while still attached is ignored.
        assert_eq!(
            r.absorb_note("p1", scope.clone(), "voice_1111111111111111.m4a", t0 + 60),
            LiveVoiceNoteAbsorption::NotMatched
        );

        // Buffer cap test: fill 128 out-of-order packets (seqs 2..=129) -> 129th fails.
        // Use small 1-byte frames spaced in time so we stay well below 6000 B/s.
        for seq in 2u16..=(LIVE_VOICE_MAX_BUFFERED_PACKETS as u16 + 1) {
            let ok = r
                .ingest_packet(
                    "p1",
                    "bob",
                    scope.clone(),
                    &encode_data(bid, seq, vec![vec![0xAB]], Some(gid)),
                    t0,
                    "live-1",
                    None,
                    true,
                    t0 + 100, // within 500ms gap window and 12 KB initial credit
                )
                .accepted;
            assert!(ok, "seq {seq} should buffer");
        }
        let overflow = r.ingest_packet(
            "p1",
            "bob",
            scope.clone(),
            &encode_data(
                bid,
                LIVE_VOICE_MAX_BUFFERED_PACKETS as u16 + 2,
                vec![vec![0xAB]],
                Some(gid),
            ),
            t0,
            "live-1",
            None,
            true,
            t0 + 100,
        );
        assert!(!overflow.accepted);

        // Flood rate quota check: > 12_000 bytes at elapsed = 0 must be rejected.
        assert!(live_voice_rate_within_quota(12_000, t0, t0));
        assert!(!live_voice_rate_within_quota(12_001, t0, t0));
        assert!(live_voice_rate_within_quota(18_000, t0, t0 + 1_000));
        assert!(!live_voice_rate_within_quota(
            LIVE_VOICE_MAX_BURST_BYTES + 1,
            t0,
            t0 + 1_000_000
        ));
    }

    #[test]
    fn voice_filename_with_a_multibyte_character_at_the_id_boundary_is_not_a_burst() {
        for name in [
            "voice_0123456789abcde\u{e9}x.m4a",
            "voice_0123456789abcd\u{1f600}.m4a",
            "voice_\u{e9}",
            "voice_",
            "voice_0123456789abcde",
        ] {
            assert_eq!(burst_id_from_voice_filename(name), None, "{name}");
        }
        assert_eq!(
            burst_id_from_voice_filename("voice_0123456789ABCDEF_\u{e9}.m4a").as_deref(),
            Some("0123456789abcdef")
        );
    }

    #[test]
    fn note_arriving_before_any_audio_takes_over_the_live_row() {
        let mut r = LiveVoiceReassembler::new();
        let t0 = 50_000;
        let started = r.ingest_packet(
            "p1",
            "bob",
            LiveVoiceScope::DirectMessage,
            &encode_start([0x11; 8], None),
            t0,
            "live-1",
            None,
            true,
            t0,
        );
        assert!(started.accepted);
        let absorbed = r.absorb_note(
            "p1",
            LiveVoiceScope::DirectMessage,
            "voice_1111111111111111.m4a",
            t0 + 10,
        );
        assert!(
            matches!(
                &absorbed,
                LiveVoiceNoteAbsorption::AbsorbedFinished { finished_message_id, is_complete: false, extra_actions, .. }
                    if finished_message_id == "live-1" && extra_actions.is_empty()
            ),
            "{absorbed:?}"
        );
        assert!(r.tick(t0 + LIVE_VOICE_IDLE_TIMEOUT_MS).actions.is_empty());

        // Audio that was still on its way must not open a second row for the same burst.
        let mut late = |at: u64| {
            r.ingest_packet(
                "p1",
                "bob",
                LiveVoiceScope::DirectMessage,
                &encode_data([0x11; 8], 1, vec![vec![1, 2, 3]], None),
                at,
                "live-2",
                None,
                true,
                at,
            )
        };
        let ignored = late(t0 + 20);
        assert!(ignored.accepted && ignored.actions.is_empty());
        // Remembered no longer than a finished burst would be.
        let expired = late(t0 + 10 + LIVE_VOICE_FINISHED_TTL_MS);
        assert!(matches!(
            expired.actions.first(),
            Some(LiveVoiceAction::Started { message_id, .. }) if message_id == "live-2"
        ));
    }
}
