use std::collections::{BTreeMap, HashMap};

use bitchat_wire::PrivateMessagePacket;

use crate::error::ProtocolError;

pub const DEFAULT_MESSAGE_TTL_MS: u64 = 24 * 60 * 60 * 1000; // 24 hours
pub const DEFAULT_FAILOVER_DELAY_MS: u64 = 4_000; // 4 seconds
pub const DEFAULT_MAX_SEND_ATTEMPTS: u32 = 8;
pub const DEFAULT_MAX_COURIERS_PER_MESSAGE: usize = 3;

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

/// Check whether `transport` can carry `content` (mesh/BLE strictly 255-byte `0x01` TLV;
/// Nostr allows extended `0x02` up to 16,000 bytes).
pub fn transport_can_carry_content(transport: TransportKind, content: &str) -> bool {
    let byte_len = content.len();
    if byte_len <= PrivateMessagePacket::MAX_CONTENT_UTF8_BYTES {
        return true;
    }
    matches!(transport, TransportKind::Nostr)
        && byte_len <= PrivateMessagePacket::MAX_EXTENDED_CONTENT_UTF8_BYTES
}

/// Select the best transport for a delivery/read receipt (preferring secure reachable ->
/// connected -> prompt, matching `MessageRoutes.receiptTransport`).
pub fn select_receipt_transport(
    reachability: &[PeerReachability],
    nostr_allowed: bool,
) -> Option<TransportKind> {
    let allowed = |r: &&PeerReachability| nostr_allowed || r.transport != TransportKind::Nostr;
    reachability
        .iter()
        .find(|r| allowed(r) && r.reachable && r.secure)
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
    bridge_deposited: bool,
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
            self.dispatch_or_failover(&key, now_ms, false, &mut cmds);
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
        if content.len() > PrivateMessagePacket::MAX_EXTENDED_CONTENT_UTF8_BYTES {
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
                bridge_deposited: false,
            },
        );
        let mut cmds = Vec::new();
        self.dispatch_or_failover(&key, now_ms, true, &mut cmds);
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
            }
        } else if transport == TransportKind::BridgeCourier {
            entry.bridge_deposited = true;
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
                    cmds.push(RouterCommand::DropMessage {
                        peer_key: entry.peer_key,
                        message_id: entry.message_id,
                        reason: FailureReason::TtlExpired,
                    });
                }
                continue;
            }

            let deadline_hit = self
                .outbox
                .get(&key)
                .and_then(|e| e.failover_deadline_ms)
                .is_some_and(|d| now_ms >= d);
            if deadline_hit {
                self.dispatch_or_failover(&key, now_ms, false, &mut cmds);
            }
        }

        cmds
    }

    fn dispatch_or_failover(
        &mut self,
        key: &(String, String),
        now_ms: u64,
        is_initial: bool,
        cmds: &mut Vec<RouterCommand>,
    ) {
        let Some(entry) = self.outbox.get(key) else {
            return;
        };
        // Already accepted by current Nostr route -> do not fail back to courier on transient disconnect
        if entry.accepted_nostr_recipient.is_some() && !is_initial {
            return;
        }
        let exclude = if is_initial {
            None
        } else {
            entry.active_transport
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
            entry.failover_deadline_ms = Some(now_ms.saturating_add(self.failover_delay_ms));
            cmds.push(RouterCommand::SendViaTransport {
                peer_key: entry.peer_key.clone(),
                message_id: entry.message_id.clone(),
                content: entry.content.clone(),
                transport,
            });
            return;
        }

        // No live prompt/connected transport -> attempt courier / bridge deposit if content fits BLE wire
        let entry = self.outbox.get_mut(key).unwrap();
        entry.failover_deadline_ms = None;
        if transport_can_carry_content(TransportKind::Courier, &entry.content) {
            if self.bridge_courier_enabled && !entry.bridge_deposited {
                entry.bridge_deposited = true;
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
