use std::collections::{BTreeMap, HashMap};

use bitchat_wire::PrivateMessagePacket;

use crate::error::ProtocolError;

pub const DEFAULT_MESSAGE_TTL_MS: u64 = 24 * 60 * 60 * 1000; // 24 hours
pub const DEFAULT_FAILOVER_DELAY_MS: u64 = 4_000; // 4 seconds
pub const DEFAULT_MAX_SEND_ATTEMPTS: u32 = 8;
pub const DEFAULT_MAX_COURIERS_PER_MESSAGE: usize = 3;
/// Largest plain NIP-17 message body, in UTF-8 bytes, keeping every NIP-44 v2 layer within 65,535 B.
pub const MAX_STANDARD_NIP17_PLAINTEXT_BYTES: usize = 16_384;
/// Mesh outbox retry backoff schedule (ms) across up to 8 attempts.
pub const OUTBOX_RETRY_BACKOFF_MS: [u64; 7] =
    [10_000, 30_000, 60_000, 120_000, 300_000, 600_000, 1_800_000];
/// Nostr store-and-forward retry backoff schedule (ms) spanning the 24-hour outbox TTL.
pub const NOSTR_OUTBOX_RETRY_BACKOFF_MS: [u64; 7] = [
    120_000, 600_000, 1_800_000, 3_600_000, 10_800_000, 21_600_000, 21_600_000,
];
/// Noise handshake / persistence retry backoff schedule (ms).
pub const HANDSHAKE_RETRY_BACKOFF_MS: [u64; 4] = [5_000, 15_000, 30_000, 60_000];

/// Available Nostr route capability for a destination conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NostrRouteKind {
    None,
    BitChatAcked,
    StandardNip17Plaintext,
    AccountBitChat,
}

/// Immediate direct-message routing decision given live mesh & Nostr reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectMessageDecision {
    SendMesh,
    SendStandardNip17,
    SendBitChatNostr,
    SendAccountNostr,
    Queue,
    DropOversized,
}

/// Returns `true` when `content` fits within the 16 KiB standard NIP-17 plaintext limit.
pub const fn fits_standard_nip17_plaintext(content: &str) -> bool {
    content.len() <= MAX_STANDARD_NIP17_PLAINTEXT_BYTES
}

/// Returns the backoff delay (ms) after `send_attempts` previous attempts.
pub const fn outbox_retry_backoff_ms(send_attempts: u32, use_nostr_backoff: bool) -> u64 {
    if send_attempts == 0 {
        return 0;
    }
    let idx = (send_attempts - 1) as usize;
    if use_nostr_backoff {
        if idx >= NOSTR_OUTBOX_RETRY_BACKOFF_MS.len() {
            NOSTR_OUTBOX_RETRY_BACKOFF_MS[NOSTR_OUTBOX_RETRY_BACKOFF_MS.len() - 1]
        } else {
            NOSTR_OUTBOX_RETRY_BACKOFF_MS[idx]
        }
    } else if idx >= OUTBOX_RETRY_BACKOFF_MS.len() {
        OUTBOX_RETRY_BACKOFF_MS[OUTBOX_RETRY_BACKOFF_MS.len() - 1]
    } else {
        OUTBOX_RETRY_BACKOFF_MS[idx]
    }
}

/// Returns the handshake / persistence retry backoff (ms) for 0-based `attempt_index`.
pub const fn handshake_retry_backoff_ms(attempt_index: u32) -> u64 {
    let idx = attempt_index as usize;
    if idx >= HANDSHAKE_RETRY_BACKOFF_MS.len() {
        HANDSHAKE_RETRY_BACKOFF_MS[HANDSHAKE_RETRY_BACKOFF_MS.len() - 1]
    } else {
        HANDSHAKE_RETRY_BACKOFF_MS[idx]
    }
}

/// Returns `true` when an outbox entry is due to be sent/retried over `via_nostr` at `now_ms`.
pub const fn outbox_entry_is_due(
    send_attempts: u32,
    last_attempt_at_ms: u64,
    last_sent_via_nostr: bool,
    now_ms: u64,
    via_nostr: bool,
    max_send_attempts: u32,
) -> bool {
    if send_attempts == 0 {
        return true;
    }
    if send_attempts >= max_send_attempts {
        return false;
    }
    let use_nostr_backoff = via_nostr && last_sent_via_nostr;
    now_ms.saturating_sub(last_attempt_at_ms)
        >= outbox_retry_backoff_ms(send_attempts, use_nostr_backoff)
}

/// Returns `true` when an outbox entry has expired at `now_ms`:
/// - Always expires once `now_ms - enqueued_at_ms > ttl_ms` (24 h).
/// - Direct mesh retries also expire once `max_send_attempts` are exhausted AND the final ACK
///   backoff window has elapsed; store-and-forward Nostr messages stay eligible until full TTL.
pub const fn outbox_entry_is_expired(
    enqueued_at_ms: u64,
    send_attempts: u32,
    last_attempt_at_ms: u64,
    last_sent_via_nostr: bool,
    now_ms: u64,
    ttl_ms: u64,
    max_send_attempts: u32,
) -> bool {
    if now_ms.saturating_sub(enqueued_at_ms) > ttl_ms {
        return true;
    }
    if !last_sent_via_nostr
        && send_attempts >= max_send_attempts
        && now_ms.saturating_sub(last_attempt_at_ms)
            >= outbox_retry_backoff_ms(send_attempts, false)
    {
        return true;
    }
    false
}

/// Pure routing decision for a non-geohash private message.
pub const fn select_dm_route(
    mesh_ready: bool,
    nostr_ready: bool,
    nostr_route: NostrRouteKind,
    content: &str,
) -> DirectMessageDecision {
    if mesh_ready {
        return DirectMessageDecision::SendMesh;
    }
    match nostr_route {
        NostrRouteKind::StandardNip17Plaintext => {
            if !fits_standard_nip17_plaintext(content) {
                DirectMessageDecision::DropOversized
            } else if nostr_ready {
                DirectMessageDecision::SendStandardNip17
            } else {
                DirectMessageDecision::Queue
            }
        }
        NostrRouteKind::BitChatAcked => {
            if nostr_ready {
                DirectMessageDecision::SendBitChatNostr
            } else {
                DirectMessageDecision::Queue
            }
        }
        NostrRouteKind::AccountBitChat => {
            if nostr_ready {
                DirectMessageDecision::SendAccountNostr
            } else {
                DirectMessageDecision::Queue
            }
        }
        NostrRouteKind::None => DirectMessageDecision::Queue,
    }
}

/// Available delivery transports in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportKind {
    BleMesh,
    WifiAware,
    Nostr,
    Courier,
    BridgeCourier,
}

/// Live reachability snapshot of a peer on one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerReachability {
    pub transport: TransportKind,
    pub connected: bool,
    pub reachable: bool,
    pub prompt: bool,
    pub secure: bool,
}

/// Monotonic delivery lifecycle state (receipts never downgrade back to `Sent`/`Carried`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryState {
    Sending,
    Carried,
    Sent,
    Delivered,
    Read,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    TtlExpired,
    MaxAttemptsExceeded,
    NoCapableTransport,
}

/// Declarative commands returned by `MessageRouter` for the native shell to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterCommand {
    SendViaTransport {
        peer_key: String,
        message_id: String,
        content: String,
        transport: TransportKind,
    },
    DepositToCourier {
        peer_key: String,
        message_id: String,
        content: String,
        via_bridge: bool,
    },
    UpdateStatus {
        peer_key: String,
        message_id: String,
        state: DeliveryState,
    },
    DropMessage {
        peer_key: String,
        message_id: String,
        reason: FailureReason,
    },
}

const MEDIA_MARKER_PREFIX: &[u8] = b"[bitchat-media:v1:";
const FAVORITED_PREFIX: &[u8] = b"[FAVORITED]:";
const ED25519_TOKEN_PREFIX: &[u8] = b"ed25519=";

#[inline]
const fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
fn starts_with_bytes(haystack: &[u8], prefix: &[u8]) -> bool {
    if haystack.len() < prefix.len() {
        return false;
    }
    let mut i = 0usize;
    while i < prefix.len() {
        if haystack[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` when `content` is a structured Nostr-only payload eligible for
/// extended `0x02` TLV encoding (`> 255` UTF-8 bytes up to `16_000` bytes), matching
/// iOS `PrivateMessagePacket.allowsExtendedEncodingOverNostr`:
/// - standalone `[bitchat-media:v1:<payload>]` remote media markers (allowing surrounding ASCII whitespace), or
/// - Ed25519-co-signed `[FAVORITED]:<npub>:<noise>:<sign>:<sig>:ed25519=<edSig>` invite acceptances.
///
/// Plain-text DMs > 255 bytes are forbidden even over Nostr so older decoders never silently drop them.
pub fn allows_extended_encoding_over_nostr(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && is_ascii_ws(bytes[start]) {
        start += 1;
    }
    while end > start && is_ascii_ws(bytes[end - 1]) {
        end -= 1;
    }
    let trimmed = &bytes[start..end];

    if starts_with_bytes(trimmed, MEDIA_MARKER_PREFIX)
        && trimmed.len() > MEDIA_MARKER_PREFIX.len() + 1
        && trimmed[trimmed.len() - 1] == b']'
    {
        let body = &trimmed[MEDIA_MARKER_PREFIX.len()..trimmed.len() - 1];
        let mut i = 0usize;
        while i < body.len() {
            let b = body[i];
            if is_ascii_ws(b) || b == b'[' || b == b']' {
                return false;
            }
            i += 1;
        }
        return true;
    }

    if starts_with_bytes(bytes, FAVORITED_PREFIX) {
        let mut i = 0usize;
        while i < bytes.len() {
            if is_ascii_ws(bytes[i]) {
                return false;
            }
            i += 1;
        }
        let rest = &bytes[FAVORITED_PREFIX.len()..];
        let mut part_index = 0usize;
        let mut part_start = 0usize;
        let mut ed25519_count = 0usize;
        let mut pos = 0usize;
        while pos <= rest.len() {
            if pos == rest.len() || rest[pos] == b':' {
                let part = &rest[part_start..pos];
                if part_index < 4 {
                    if part.is_empty() {
                        return false;
                    }
                } else if starts_with_bytes(part, ED25519_TOKEN_PREFIX) {
                    if part.len() == ED25519_TOKEN_PREFIX.len() {
                        return false;
                    }
                    ed25519_count += 1;
                }
                part_index += 1;
                part_start = pos + 1;
            }
            pos += 1;
        }
        return part_index >= 5 && ed25519_count == 1;
    }

    false
}

/// Check whether `transport` can carry `content`:
/// - All transports carry `<= 255` UTF-8 bytes (legacy `0x01` TLV).
/// - `TransportKind::Nostr` additionally carries structured extended `0x02` payloads
///   (`allows_extended_encoding_over_nostr`) up to `16_000` UTF-8 bytes.
pub fn transport_can_carry_content(transport: TransportKind, content: &str) -> bool {
    let byte_len = content.len();
    if byte_len <= PrivateMessagePacket::MAX_CONTENT_UTF8_BYTES {
        return true;
    }
    matches!(transport, TransportKind::Nostr)
        && byte_len <= PrivateMessagePacket::MAX_EXTENDED_CONTENT_UTF8_BYTES
        && allows_extended_encoding_over_nostr(content)
}

/// Select the best transport for a delivery/read receipt, matching iOS
/// `MessageRoutes.receiptTransport` (`7f70a62b`) priority order:
/// 1. `connected && secure` (live authenticated BLE / Wi-Fi Aware)
/// 2. `Nostr && reachable && secure` (beats stale 60 s BLE reachability window)
/// 3. any other `reachable && secure` (multi-hop mesh)
/// 4. `connected`
/// 5. `reachable && prompt`
pub fn select_receipt_transport(
    reachability: &[PeerReachability],
    nostr_allowed: bool,
) -> Option<TransportKind> {
    let allowed = |r: &&PeerReachability| nostr_allowed || r.transport != TransportKind::Nostr;
    reachability
        .iter()
        .find(|r| allowed(r) && r.connected && r.secure)
        .or_else(|| {
            reachability.iter().find(|r| {
                allowed(r) && r.transport == TransportKind::Nostr && r.reachable && r.secure
            })
        })
        .or_else(|| {
            reachability
                .iter()
                .find(|r| allowed(r) && r.reachable && r.secure)
        })
        .or_else(|| reachability.iter().find(|r| allowed(r) && r.connected))
        .or_else(|| {
            reachability
                .iter()
                .find(|r| allowed(r) && r.reachable && r.prompt)
        })
        .map(|r| r.transport)
}

struct OutboxEntry {
    peer_key: String,
    message_id: String,
    content: String,
    created_at_ms: u64,
    state: DeliveryState,
    attempts: u32,
    active_transport: Option<TransportKind>,
    failover_deadline_ms: Option<u64>,
    accepted_nostr_recipient: Option<String>,
    courier_deposits: usize,
    bridge_deposit_requested: bool,
    bridge_accepted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchTrigger {
    Initial,
    FailoverTimer,
    ReachabilityChange,
}

/// Sans-I/O private-message outbox & failover router (`ARCHITECTURE_V2.md`).
pub struct MessageRouter {
    nostr_allowed: bool,
    bridge_courier_enabled: bool,
    message_ttl_ms: u64,
    failover_delay_ms: u64,
    max_send_attempts: u32,
    reachability: HashMap<String, Vec<PeerReachability>>,
    outbox: BTreeMap<(String, String), OutboxEntry>,
}

impl Default for MessageRouter {
    fn default() -> Self {
        Self::new(
            DEFAULT_MESSAGE_TTL_MS,
            DEFAULT_FAILOVER_DELAY_MS,
            DEFAULT_MAX_SEND_ATTEMPTS,
        )
    }
}

impl MessageRouter {
    pub fn new(message_ttl_ms: u64, failover_delay_ms: u64, max_send_attempts: u32) -> Self {
        Self {
            nostr_allowed: true,
            bridge_courier_enabled: false,
            message_ttl_ms,
            failover_delay_ms,
            max_send_attempts: max_send_attempts.max(1),
            reachability: HashMap::new(),
            outbox: BTreeMap::new(),
        }
    }

    pub fn set_nostr_allowed(&mut self, allowed: bool) {
        self.nostr_allowed = allowed;
    }

    pub fn set_bridge_courier_enabled(&mut self, enabled: bool) {
        self.bridge_courier_enabled = enabled;
    }

    pub fn pending_count(&self) -> usize {
        self.outbox.len()
    }

    /// Update live transport reachability for `peer_key` and flush/failover queued messages.
    pub fn update_peer_reachability(
        &mut self,
        peer_key: &str,
        reachability: Vec<PeerReachability>,
        now_ms: u64,
    ) -> Vec<RouterCommand> {
        self.reachability.insert(peer_key.to_string(), reachability);
        let keys: Vec<(String, String)> = self
            .outbox
            .keys()
            .filter(|(p, _)| p == peer_key)
            .cloned()
            .collect();

        let mut cmds = Vec::new();
        for key in keys {
            self.dispatch_or_failover(&key, now_ms, DispatchTrigger::ReachabilityChange, &mut cmds);
        }
        cmds
    }

    /// Notify router that `peer_key`'s Nostr recipient npub changed (e.g. key rotation),
    /// clearing any stale `accepted_nostr_recipient` that no longer matches `current_npub`
    /// and re-dispatching pending messages.
    pub fn on_nostr_recipient_npub_changed(
        &mut self,
        peer_key: &str,
        current_npub: &str,
        now_ms: u64,
    ) -> Vec<RouterCommand> {
        let keys: Vec<(String, String)> = self
            .outbox
            .iter_mut()
            .filter_map(|(k, entry)| {
                if k.0 == peer_key
                    && entry
                        .accepted_nostr_recipient
                        .as_deref()
                        .is_some_and(|prev| prev != current_npub)
                {
                    entry.accepted_nostr_recipient = None;
                    entry.active_transport = None;
                    entry.failover_deadline_ms = None;
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();

        let mut cmds = Vec::new();
        for key in keys {
            self.dispatch_or_failover(&key, now_ms, DispatchTrigger::ReachabilityChange, &mut cmds);
        }
        cmds
    }

    /// Enqueue and immediately attempt delivery of a private message.
    pub fn send_private(
        &mut self,
        peer_key: &str,
        message_id: &str,
        content: &str,
        now_ms: u64,
    ) -> Result<Vec<RouterCommand>, ProtocolError> {
        if content.len() > PrivateMessagePacket::MAX_CONTENT_UTF8_BYTES
            && !transport_can_carry_content(TransportKind::Nostr, content)
        {
            return Err(ProtocolError::ContentTooLarge);
        }
        let key = (peer_key.to_string(), message_id.to_string());
        self.outbox.insert(
            key.clone(),
            OutboxEntry {
                peer_key: peer_key.to_string(),
                message_id: message_id.to_string(),
                content: content.to_string(),
                created_at_ms: now_ms,
                state: DeliveryState::Sending,
                attempts: 0,
                active_transport: None,
                failover_deadline_ms: None,
                accepted_nostr_recipient: None,
                courier_deposits: 0,
                bridge_deposit_requested: false,
                bridge_accepted: false,
            },
        );
        let mut cmds = Vec::new();
        self.dispatch_or_failover(&key, now_ms, DispatchTrigger::Initial, &mut cmds);
        Ok(cmds)
    }

    /// Notify router that a transport dispatched or accepted a message (e.g., BLE send or Nostr OK).
    pub fn on_transport_sent(
        &mut self,
        peer_key: &str,
        message_id: &str,
        transport: TransportKind,
        accepted_nostr_recipient: Option<&str>,
    ) -> Vec<RouterCommand> {
        let key = (peer_key.to_string(), message_id.to_string());
        let Some(entry) = self.outbox.get_mut(&key) else {
            return Vec::new();
        };
        if transport == TransportKind::Nostr {
            if let Some(npub) = accepted_nostr_recipient {
                entry.accepted_nostr_recipient = Some(npub.to_string());
                entry.failover_deadline_ms = None;
            } else {
                // Standard NIP-17 clients have no BitChat delivery ACK; relay OK is terminal
                // for the outbox entry while UI status advances to `Sent` (iOS MessageRouter.swift:750-753).
                let should_update = entry.state < DeliveryState::Sent;
                let removed = self.outbox.remove(&key).unwrap();
                return if should_update {
                    vec![RouterCommand::UpdateStatus {
                        peer_key: removed.peer_key,
                        message_id: removed.message_id,
                        state: DeliveryState::Sent,
                    }]
                } else {
                    Vec::new()
                };
            }
        } else if transport == TransportKind::BridgeCourier {
            entry.bridge_deposit_requested = true;
            entry.bridge_accepted = true;
        } else if transport == TransportKind::Courier {
            if entry.courier_deposits == 0 {
                entry.courier_deposits = 1;
            }
            if entry.state < DeliveryState::Carried {
                entry.state = DeliveryState::Carried;
                return vec![RouterCommand::UpdateStatus {
                    peer_key: entry.peer_key.clone(),
                    message_id: entry.message_id.clone(),
                    state: DeliveryState::Carried,
                }];
            }
            return Vec::new();
        }

        // Never downgrade Confirmed/Delivered/Read receipts!
        if entry.state < DeliveryState::Sent {
            entry.state = DeliveryState::Sent;
            return vec![RouterCommand::UpdateStatus {
                peer_key: entry.peer_key.clone(),
                message_id: entry.message_id.clone(),
                state: DeliveryState::Sent,
            }];
        }
        Vec::new()
    }

    /// Retire an outbox entry upon receiving a delivery or read receipt.
    pub fn on_receipt(
        &mut self,
        peer_key: &str,
        message_id: &str,
        is_read: bool,
    ) -> Vec<RouterCommand> {
        let key = (peer_key.to_string(), message_id.to_string());
        if self.outbox.remove(&key).is_some() {
            vec![RouterCommand::UpdateStatus {
                peer_key: peer_key.to_string(),
                message_id: message_id.to_string(),
                state: if is_read {
                    DeliveryState::Read
                } else {
                    DeliveryState::Delivered
                },
            }]
        } else {
            Vec::new()
        }
    }

    /// Drive failover deadlines, TTL expiry, and courier fallback retries at `now_ms`.
    pub fn tick(&mut self, now_ms: u64) -> Vec<RouterCommand> {
        let keys: Vec<(String, String)> = self.outbox.keys().cloned().collect();
        let mut cmds = Vec::new();

        for key in keys {
            let expired = self
                .outbox
                .get(&key)
                .is_some_and(|e| now_ms.saturating_sub(e.created_at_ms) > self.message_ttl_ms);
            if expired {
                if let Some(entry) = self.outbox.remove(&key) {
                    // Expiring an optional mesh retry after Nostr relay or bridge acceptance
                    // cannot establish that delivery failed (matching iOS `MessageRouter.swift:571-577`).
                    if !entry.bridge_accepted && entry.accepted_nostr_recipient.is_none() {
                        cmds.push(RouterCommand::DropMessage {
                            peer_key: entry.peer_key,
                            message_id: entry.message_id,
                            reason: FailureReason::TtlExpired,
                        });
                    }
                }
                continue;
            }

            let deadline_hit = self
                .outbox
                .get(&key)
                .and_then(|e| e.failover_deadline_ms)
                .is_some_and(|d| now_ms >= d);
            if deadline_hit {
                self.dispatch_or_failover(&key, now_ms, DispatchTrigger::FailoverTimer, &mut cmds);
            }
        }

        cmds
    }

    fn is_transport_live_for(
        &self,
        peer_key: &str,
        content: &str,
        transport: TransportKind,
    ) -> bool {
        let Some(list) = self.reachability.get(peer_key) else {
            return false;
        };
        list.iter().any(|r| {
            r.transport == transport
                && (self.nostr_allowed || r.transport != TransportKind::Nostr)
                && transport_can_carry_content(r.transport, content)
                && (r.connected || (r.reachable && r.prompt))
        })
    }

    fn dispatch_or_failover(
        &mut self,
        key: &(String, String),
        now_ms: u64,
        trigger: DispatchTrigger,
        cmds: &mut Vec<RouterCommand>,
    ) {
        let Some(entry) = self.outbox.get(key) else {
            return;
        };
        // Already accepted by current Nostr route -> do not fail back to courier on transient disconnect
        if entry.accepted_nostr_recipient.is_some() && trigger != DispatchTrigger::Initial {
            return;
        }

        // On a benign reachability refresh, leave a healthy in-flight attempt alone so we do
        // not prematurely leak a BLE send onto Nostr before its 4 s ACK window expires.
        if trigger == DispatchTrigger::ReachabilityChange {
            if let Some(active) = entry.active_transport {
                let active_still_live =
                    self.is_transport_live_for(&entry.peer_key, &entry.content, active);
                let within_window = active == TransportKind::Nostr
                    || entry.failover_deadline_ms.is_some_and(|d| now_ms < d);
                if active_still_live && within_window {
                    return;
                }
            }
        }

        let exclude = match trigger {
            DispatchTrigger::Initial => None,
            DispatchTrigger::FailoverTimer => entry.active_transport,
            DispatchTrigger::ReachabilityChange => None,
        };
        let selected = self.select_transport(&entry.peer_key, &entry.content, exclude);

        if let Some(transport) = selected {
            let entry = self.outbox.get_mut(key).unwrap();
            if entry.attempts >= self.max_send_attempts {
                let dropped = self.outbox.remove(key).unwrap();
                cmds.push(RouterCommand::DropMessage {
                    peer_key: dropped.peer_key,
                    message_id: dropped.message_id,
                    reason: FailureReason::MaxAttemptsExceeded,
                });
                return;
            }
            entry.attempts += 1;
            entry.active_transport = Some(transport);
            // NEVER arm the 4 s connected-transport failover timer on Nostr (prevents
            // Nostr <-> dead-BLE ping-pong over Tor; matching iOS `MessageRouter.swift:1056`).
            entry.failover_deadline_ms = if transport == TransportKind::Nostr {
                None
            } else {
                Some(now_ms.saturating_add(self.failover_delay_ms))
            };
            cmds.push(RouterCommand::SendViaTransport {
                peer_key: entry.peer_key.clone(),
                message_id: entry.message_id.clone(),
                content: entry.content.clone(),
                transport,
            });
            return;
        }

        // No live prompt/connected transport -> clear stale active_transport so a future
        // reconnect immediately retries, then attempt courier / bridge deposit if content fits BLE wire.
        let entry = self.outbox.get_mut(key).unwrap();
        entry.active_transport = None;
        entry.failover_deadline_ms = None;
        if transport_can_carry_content(TransportKind::Courier, &entry.content) {
            if self.bridge_courier_enabled
                && self.nostr_allowed
                && !entry.bridge_deposit_requested
                && !entry.bridge_accepted
            {
                entry.bridge_deposit_requested = true;
                cmds.push(RouterCommand::DepositToCourier {
                    peer_key: entry.peer_key.clone(),
                    message_id: entry.message_id.clone(),
                    content: entry.content.clone(),
                    via_bridge: true,
                });
            } else if entry.courier_deposits < DEFAULT_MAX_COURIERS_PER_MESSAGE {
                entry.courier_deposits += 1;
                cmds.push(RouterCommand::DepositToCourier {
                    peer_key: entry.peer_key.clone(),
                    message_id: entry.message_id.clone(),
                    content: entry.content.clone(),
                    via_bridge: false,
                });
            }
        }
    }

    fn select_transport(
        &self,
        peer_key: &str,
        content: &str,
        excluding: Option<TransportKind>,
    ) -> Option<TransportKind> {
        let list = self.reachability.get(peer_key)?;
        let eligible = |r: &&PeerReachability| {
            Some(r.transport) != excluding
                && (self.nostr_allowed || r.transport != TransportKind::Nostr)
                && transport_can_carry_content(r.transport, content)
        };
        // Priority: connected & secure -> connected -> reachable & prompt
        list.iter()
            .find(|r| eligible(r) && r.connected && r.secure)
            .or_else(|| list.iter().find(|r| eligible(r) && r.connected))
            .or_else(|| list.iter().find(|r| eligible(r) && r.reachable && r.prompt))
            .map(|r| r.transport)
    }
}
