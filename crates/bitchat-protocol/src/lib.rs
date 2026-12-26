pub mod ble_policies;
pub mod board;
pub mod bridge;
pub mod cashu_wallet;
pub mod commands;
pub mod courier;
pub mod device_linking;
pub mod error;
pub mod graph;
pub mod group_registry;
pub mod groups_delivery;
pub mod history_policy;
pub mod interactions;
pub mod live_voice;
pub mod nicknames;
pub mod peer_registry;
pub mod peer_utilities;
pub mod prekeys;
pub mod privacy;
pub mod relay;
pub mod rich_text;
pub mod router;
pub mod security;
pub mod spam;
pub mod sync_engine;
pub mod triband;
pub mod vouch;

#[cfg(kani)]
mod kani_proofs;

/// Moves stamps ahead of `now_ms` back to it, in an oldest-first queue. They were made before the
/// clock was set back; left alone, they would keep everything behind them from expiring.
fn pull_back_future_stamps(times: &mut std::collections::VecDeque<u64>, now_ms: u64) {
    for at_ms in times.iter_mut().rev() {
        if *at_ms <= now_ms {
            break;
        }
        *at_ms = now_ms;
    }
}

pub use ble_policies::{
    ble_candidate_score, ble_dynamic_rssi_threshold, ble_failure_cooldown_ms,
    ble_fanout_bypasses_subset, ble_fanout_subset_size, ble_is_fringe_rssi,
    evaluate_ble_route_forwarding, is_safe_incoming_media_path, select_ble_fanout_targets,
    select_redundant_links_to_retire, AcceptedMediaReceipt, BleConnectCandidate,
    BleConnectionScheduler, BleDirectedRelaySpool, BleIngressLinkId, BleLinkTarget,
    BleMeshPingTracker, BleNoiseSessionQueues, BleOutboundFragmentTransferScheduler,
    BleOutboundTransferJob, BlePeerLinkSnapshot, BlePrivateMediaReceiptStore,
    BleRedundantLinkDecision, BleRelayPriority, BleRouteForwardDecision, BleScheduledRelayStore,
    BleSourceRouteFailureCache, BleTransferAudience, BleTransferSubmitOutcome, DirectedRelayEntry,
    MediaReceiptLookup, PendingBlePrivateMessage, PendingBleTypedPayload, ScheduledBleRelay,
    TombstoneMediaReceipt, BLE_CONNECT_COOLDOWN_LADDER_MS, BLE_CONNECT_RATE_LIMIT_MS,
    BLE_DIRECTED_RELAY_CAP, BLE_DIRECTED_RELAY_MAX_BYTES, BLE_DIRECTED_RELAY_TTL_MS,
    BLE_FRINGE_RSSI_MAX, BLE_FRINGE_RSSI_MIN, BLE_ISOLATED_RELAX_AFTER_MS, BLE_MAX_CANDIDATES,
    BLE_MAX_CENTRAL_CONNECTIONS, BLE_MAX_CONCURRENT_FRAGMENT_TRANSFERS, BLE_MAX_FAILURE_ENTRIES,
    BLE_MEDIA_MAX_PATHS_PER_DELETION, BLE_MEDIA_RECEIPT_MAX_ACCEPTED,
    BLE_MEDIA_RECEIPT_MAX_TOMBSTONES, BLE_MEDIA_RECEIPT_TTL_MS,
    BLE_PENDING_PRIVATE_MSG_CAP_PER_PEER, BLE_PENDING_PRIVATE_MSG_TTL_MS,
    BLE_PENDING_TYPED_PAYLOAD_CAP_PER_PEER, BLE_PING_RATE_LIMIT_MAX, BLE_PING_RATE_WINDOW_MS,
    BLE_PING_TIMEOUT_MS, BLE_PROTECTED_FRINGE_CANDIDATES, BLE_RESERVED_FRINGE_SLOTS,
    BLE_ROUTE_CONFIRMATION_WINDOW_MS, BLE_ROUTE_PRUNE_AGE_MS, BLE_ROUTE_SUPPRESSION_WINDOW_MS,
    BLE_SCHEDULED_RELAY_CAP, NOISE_PAYLOAD_NOSTR_ROUTE_EXCHANGE,
    NOISE_PAYLOAD_TRIBAND_UWB_HANDSHAKE, NOISE_PAYLOAD_TRIBAND_WIFI_ACCEPT,
    NOISE_PAYLOAD_TRIBAND_WIFI_OFFER, SAFE_INCOMING_MEDIA_DIRS,
};
pub use board::{
    board_post_timestamps_acceptable, board_tombstone_max_retain_ms, find_bridged_copy_note_id,
    is_bridged_board_copy, merge_unified_notices, BoardAlertsState, BoardIngestResult,
    BoardPersistedEntry, BoardStore, BoardUrgentAlert, UnifiedNoticeItem, UnifiedNoticeNostrNote,
    UnifiedNoticeSource, BOARD_ALERT_COLLAPSE_DELAY_MS, BOARD_ALERT_CONTENT_MAX_CHARS,
    BOARD_ALERT_INLINE_RECENCY_MS, BOARD_CLOCK_SKEW_MS, BOARD_MAX_ORPHAN_TOMBSTONES,
    BOARD_MAX_ORPHAN_TOMBSTONES_PER_AUTHOR, BOARD_MAX_POSTS, BOARD_MAX_POSTS_PER_AUTHOR,
    BOARD_MAX_TOMBSTONES, BOARD_MAX_TOMBSTONES_PER_AUTHOR, BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS,
    UNIFIED_NOTICE_BRIDGE_DEDUPE_WINDOW_SECS,
};
pub use bridge::{
    canonicalize_bridge_cell, canonicalize_geohash, classify_bridge_event,
    earliest_nip40_expiration_secs, evaluate_verified_first_uplink, is_carrier_event_fresh,
    is_gateway_event_fresh, is_gateway_supported_kind, is_place_feed_carried_kind,
    parse_nip40_expiration_secs, validate_gateway_event_structure, BoundedIdSet,
    BoundedRateTracker, BridgeCarrierOutcome, BridgeClassifiedEvent, BridgeCounters,
    BridgeOutboundPolicy, BridgeRendezvousAdmission, BridgeRendezvousPreflight, BridgeSessionState,
    BridgeTimelineTracker, BridgedParticipant, CarrierRelayConfig, CarrierRelayState,
    CarrierUplinkAdmission, DownlinkDrainBatch, GatewayCarrierOutcome, GatewayCounters,
    GatewaySessionState, HeldOwnGatewayUplink, InboundBridgeMessage, PendingDownlinkItem,
    QueuedUplinkItem, TokenBucketLimiter, BRIDGE_CELL_PRECISION, BRIDGE_INBOUND_EVENTS_PER_MINUTE,
    BRIDGE_INBOUND_EVENTS_PER_MINUTE_PER_SIGNER, BRIDGE_MAX_CONTENT_BYTES, BRIDGE_MAX_PARTICIPANTS,
    BRIDGE_MAX_RADIO_ALIASES, BRIDGE_MAX_TRACKED_IDS, BRIDGE_PARTICIPANT_FRESHNESS_MS,
    CARRIER_MAX_EVENT_AGE_MS, CARRIER_MAX_GEOHASH_LEN, GATEWAY_MAX_HELD_OWN_UPLINKS,
    GATEWAY_PLACE_FEED_MAX_CONTENT_CHARS, GATEWAY_PLACE_FEED_MAX_DOWNLINK_AGE_MS, RATE_WINDOW_MS,
};
pub use cashu_wallet::{
    cashu_compute_input_fee, cashu_encode_checkstate_request_body,
    cashu_encode_restore_request_body, cashu_encode_swap_request_body, cashu_fee_from_total_ppk,
    cashu_is_definitive_mint_rejection, cashu_merge_check_state,
    cashu_parse_and_normalize_checkstates, cashu_parse_keys_response, cashu_parse_keysets_response,
    cashu_parse_restore_response, cashu_parse_swap_response, cashu_select_exact_subset,
    cashu_select_minimal_cover_with_fees, cashu_swap_recovery_backoff_secs,
    cashu_validated_mint_base_url, CashuKeysetInfo, CashuMintCodecError, CashuMintSelection,
    CashuProofState, CashuSwapOrigin, CashuTxDirection, CashuTxState, CashuWalletSnapshot,
    CashuWalletState, CashuWalletTransaction, PendingSwapIntent, PendingSwapOutput,
    StoredCashuProof, StoredProofStatus, CASHU_SWAP_BACKOFF_BASE_SECS, CASHU_SWAP_BACKOFF_MAX_SECS,
    CASHU_WALLET_DP_TARGET_CAP, CASHU_WALLET_MAX_CLAIMED_INPUT_IDS, CASHU_WALLET_MAX_TRANSACTIONS,
    CASHU_WALLET_MIN_PROTECTED_RECENT_TXS, CASHU_WALLET_SNAPSHOT_VERSION,
};
pub use commands::{
    append_mention_utf16, apply_mention_suggestion, command_suggestions, complete_mention_utf16,
    composer_command_suggestions, extract_mention_query, filter_mention_candidates,
    is_geohash_command_context, is_unannounced_nickname, mention_query_at_utf16,
    parse_extended_slash_command, parse_pay_command_args, parse_slash_command,
    rank_mention_candidates, split_nickname_suffix, CommandSuggestion, ComposerCommandContext,
    ComposerCommandSuggestion, ExtendedSlashCommand, MentionEditResult, MentionQuery,
    ParsedSlashCommand, PayCommandMode,
};
pub use courier::{
    bridge_drop_sender_dedup_key, courier_ciphertext_hash, select_eligible_couriers,
    BridgeCourierEngine, BridgeDropInboundPreflight, BridgeDropQueueOutcome, CourierDepositOutcome,
    CourierDepositorTier, CourierHandoverItem, CourierPeerCandidate, CourierSprayOffer,
    CourierStore, ExpiringIdSet, PendingBridgeDrop, StoredCourierEnvelope,
    BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS, BRIDGE_DROP_EXPIRING_ID_CAP, BRIDGE_DROP_EXPIRING_ID_TTL_MS,
    BRIDGE_DROP_KIND, BRIDGE_DROP_MAX_PAYLOAD_BYTES, BRIDGE_DROP_MAX_PENDING,
    BRIDGE_DROP_MAX_REJECTED_KEYS, BRIDGE_DROP_MAX_WATCHED_PEERS, BRIDGE_DROP_REFRESH_INTERVAL_MS,
    COURIER_BRIDGE_PUBLISH_COOLDOWN_MS, COURIER_INITIAL_COPIES, COURIER_MAX_ENVELOPES,
    COURIER_MAX_EXPIRY_SLACK_MS, COURIER_MAX_HANDED_OVER_LINK_KEYS,
    COURIER_MAX_PER_FAVORITE_DEPOSITOR, COURIER_MAX_PER_MESSAGE,
    COURIER_MAX_PER_VERIFIED_DEPOSITOR, COURIER_MAX_VERIFIED_ENVELOPES,
    COURIER_OPENED_MESSAGE_ID_CAP, COURIER_REMOTE_HANDOVER_COOLDOWN_MS,
    NOSTR_COURIER_FALLBACK_DELAY_MS,
};
pub use device_linking::{
    DeviceLinkingState, LinkedDeviceRecord, PendingLinkOffer, DEVICE_LINK_OFFER_LIFETIME_MS,
};
pub use error::ProtocolError;
pub use graph::{
    GraphEdge, GraphNode, GraphSnapshot, MeshTopologyGraph, PeerIdBytes,
    DEFAULT_MAX_INTERMEDIATE_HOPS, DEFAULT_MAX_TRACKED_NODES, DEFAULT_ROUTE_FAILURE_COOLDOWN_MS,
    DEFAULT_TOPOLOGY_ENTRY_TTL_MS, MAX_NEIGHBORS_PER_PEER,
};
pub use group_registry::{
    GroupRegistry, GroupRegistryRecord, GroupRegistrySnapshot, GroupUpsertOutcome,
    PendingKeyDelivery, VerifiedMemberNostrBinding, GROUP_MAX_DEPARTED,
};
pub use groups_delivery::{
    crew_check_in_expires_at_ms, crew_field_should_accept, crew_location_expires_at_ms,
    group_inbox_retry_delay_ms, group_initial_delivery_status, group_is_valid_message_content,
    group_key_delivery_retry_delay_ms, CrewGroupPinSnapshot, CrewGroupShareEntry, CrewMemberPin,
    CrewRadarState, CrewShare, CrewShareDuration, CrewTimedCheckIn, CrewTimedLocation,
    CrewUwbDirection, CrewUwbSample, GroupDueKeyRetries, GroupInboxBuffer,
    GroupInitialDeliveryStatus, GroupKeyAttempt, GroupKeyDeliveryTracker, GroupKeyRecipient,
    GroupMeshResendCandidate, GroupMeshResendTracker, GroupOutboxEntry, GroupOutboxPruneSpec,
    GroupOutboxQueue, GroupOutboxRelayResult, GroupPendingEpoch, GroupStateAcceptedPlan,
    KeyAttemptGate, KeyAttemptOutcome, OutboxWaitingMember, PendingKeyDeliveryKind,
    CREW_CHECK_IN_TTL_MS, CREW_SHARE_EIGHT_HOURS_MS, CREW_SHARE_ONE_HOUR_MS,
    CREW_SHARE_THREE_HOURS_MS, CREW_UWB_SAMPLE_TTL_MS, GROUP_DELIVERY_RETRY_MS,
    GROUP_INBOX_FIRST_KEY_RETRY_MS, GROUP_INBOX_KEY_SYNC_COOLDOWN_MS,
    GROUP_INBOX_MAX_SEEN_TEXTLESS_CHECK_INS, GROUP_INBOX_MAX_TOTAL_WAITING_BYTES,
    GROUP_INBOX_MAX_WAITING, GROUP_INBOX_MAX_WAITING_BYTES, GROUP_INBOX_WAIT_MS,
    GROUP_KEY_DELIVERY_ANSWER_WINDOW_MS, GROUP_KEY_DELIVERY_FIRST_RETRY_MS,
    GROUP_KEY_DELIVERY_MAX_ANSWERS_PER_WINDOW, GROUP_KEY_DELIVERY_MAX_ATTEMPTS,
    GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS, GROUP_KEY_DELIVERY_MAX_RETRY_MS,
    GROUP_KEY_DELIVERY_REPLAY_INTERVAL_MS, GROUP_MAX_CONTENT_LENGTH, GROUP_MESH_RESEND_INTERVAL_MS,
    GROUP_MESH_RESEND_WINDOW_MS, GROUP_OUTBOX_MAX_AGE_MS, GROUP_OUTBOX_MAX_ATTEMPTS,
    GROUP_OUTBOX_MAX_PER_GROUP, GROUP_OUTBOX_MAX_TOTAL, GROUP_OUTBOX_MAX_TOTAL_BYTES,
};
pub use history_policy::{
    filter_messages_by_timer, merge_history_snapshots, migrate_legacy_location_threads,
    prune_history_snapshot, scoped_nostr_thread_id, DisappearingTimer, HistoryMessageRecord,
    HistoryPolicyState, HistorySnapshot, PrunedHistorySnapshot, ScopedReadReceipt, ThreadTombstone,
    HISTORY_DELETED_TOMBSTONE_TTL_SECS, HISTORY_MAX_DELETED_MESSAGE_IDS,
    HISTORY_MAX_MESSAGES_PER_CONVERSATION, HISTORY_MAX_PENDING_PUSH_HANDOFF_ACKS,
    HISTORY_SEALING_AAD, HISTORY_SNAPSHOT_VERSION,
};
pub use interactions::{
    aggregate_reactions, build_reply_target, can_reply_to_message, find_quoted_message_id,
    is_forbidden_action_name_scalar, is_own_message, is_reaction_removal,
    is_valid_action_name_token, latest_message_id_for_preview, parse_action_emote,
    reaction_target_id, reply_preview_for_message, should_notify_reaction, ActionEmoteKind,
    InteractionMessageKind, MessageReactionCount, ParsedActionEmote, ReactionSummaryPlan,
    ReactionTargetGroup, ReplyPreviewLabels, ReplyTargetPlan, TimelineMessageRef,
    ACTION_NAME_MAX_ACTOR_CHARS, ACTION_NAME_MAX_INTERIOR_ZWNJ, ACTION_NAME_MAX_TARGET_CHARS,
    CASHU_REPLY_PREVIEW, OWN_GEOHASH_SENDER_PREFIX, SYSTEM_SENDER,
};
pub use live_voice::{
    burst_id_from_voice_filename, live_voice_public_frame_fresh, live_voice_rate_within_quota,
    live_voice_sequence_distance, LiveVoiceAction, LiveVoiceActiveTalker, LiveVoiceFinishedSummary,
    LiveVoiceIngestResult, LiveVoiceKey, LiveVoiceNoteAbsorption, LiveVoiceReassembler,
    LiveVoiceScope, LiveVoiceTickResult, LIVE_VOICE_FINISHED_CAP, LIVE_VOICE_FINISHED_TTL_MS,
    LIVE_VOICE_GAP_SKIP_MS, LIVE_VOICE_IDLE_TIMEOUT_MS, LIVE_VOICE_INBOUND_BYTES_PER_SECOND,
    LIVE_VOICE_MAX_BUFFERED_PACKETS, LIVE_VOICE_MAX_BURST_BYTES,
    LIVE_VOICE_MAX_CONCURRENT_ASSEMBLIES, LIVE_VOICE_PUBLIC_FRAME_MAX_AGE_MS,
    LIVE_VOICE_RATE_INITIAL_CREDIT_MS,
};
pub use nicknames::{
    canonical_nickname, canonical_nickname_base, clean_peer_nickname, disambiguated_display_name,
    duplicate_base_names, find_geohash_pubkey_for_block, find_pubkey_by_short_id,
    identity_suffix_4, parse_member_selector, peer_nickname_or_anonymous, resolve_member_selector,
    resolve_peer_id_for_nickname, truncate_nickname_utf16_units, truncate_nickname_utf8_bytes,
    MemberCandidate, MemberSelectionResult, MemberSelector, NamedPeerEntry, NicknameResolution,
    NicknameSuffixMode,
};
pub use peer_registry::{
    evaluate_announce_trust, plan_announce_response, AnnounceResponsePlan, AnnounceTrustDecision,
    LegacyPeerUpdateResult, MeshPeerRecord, MeshPeerRegistry, PeerUpdateResult,
    DYNAMIC_RUNTIME_CAPABILITY_MASK, HISTORICAL_PEER_MAX_AGE_MS,
    LEGACY_DUPLICATE_NICKNAME_STALE_MS, MAX_HISTORICAL_PEERS, MAX_UNREFERENCED_HISTORICAL_PEERS,
    UNREFERENCED_HISTORICAL_PEER_GRACE_MS,
};
pub use peer_utilities::{
    nostr_pubkeys_safe_to_unblock, plan_silent_cross_identity_block, project_unified_peers,
    GeohashChatActivityTracker, GeohashParticipantTracker, SilentCrossIdentityBlockPlan,
    UnifiedPeerFavoriteSource, UnifiedPeerIdentitySource, UnifiedPeerMeshSource,
    UnifiedPeerProjection, GEOHASH_CHAT_ACTIVITY_TTL_MS, GEOHASH_PARTICIPANT_CAP,
    GEOHASH_PARTICIPANT_TTL_MS,
};
pub use prekeys::{
    prekey_clock_skew_safe_elapsed_ms, prekey_next_generated_at, prekey_should_rebroadcast,
    LocalPrekeyRecord, LocalPrekeyStore, PendingPrekeyBundleQueue, PrekeyBundleStore,
    PrekeyBundleStoreOutcome, StoredPeerPrekeyBundle, PREKEY_BATCH_SIZE, PREKEY_BUNDLE_MAX_PEERS,
    PREKEY_CONSUMED_GRACE_MS, PREKEY_MAX_FUTURE_SKEW_MS, PREKEY_PENDING_QUEUE_CAP,
    PREKEY_REBROADCAST_INTERVAL_MS, PREKEY_REPLENISH_THRESHOLD, PREKEY_RESET_FLOOR_OFFSET_MS,
    PREKEY_SNAPSHOT_MAX_BYTES, PREKEY_SNAPSHOT_MAX_RECORDS, PREKEY_STORE_BUNDLE_MAX_AGE_MS,
    PREKEY_UNCONSUMED_RETENTION_MS,
};
pub use privacy::{
    effective_privacy_policy, filter_passive_sampling_targets, filter_presence_targets,
    format_opaque_subscription_id, is_passive_sampling_allowed, is_presence_precision_allowed,
    panic_wipe_next_mode, plan_live_subscription_revocation, remote_media_allows_auto_fetch,
    remote_media_allows_rendering, should_warn_share_precision,
    should_wipe_persisted_state_on_transition, EffectivePrivacyPolicy, GeohashChannelLevel,
    LiveLocationAccessPolicy, LiveLocationTransition, LiveSubscriptionRevocationPlan, PrivacyMode,
    PrivacyUserPreferences, RemoteMediaChannelKind, RemoteMediaKind,
    PASSIVE_SAMPLING_MAX_PRECISION, PRESENCE_ALLOWED_PRECISIONS, PRESENCE_DECORRELATION_MAX_MS,
    PRESENCE_DECORRELATION_MIN_MS, PRESENCE_INTERVAL_MAX_MS, PRESENCE_INTERVAL_MIN_MS,
    SHARE_PRECISION_WARNING_MIN_LEN,
};
pub use relay::{
    adaptive_relay_probability, compute_relay_ttl, compute_relay_ttl_with_urgency,
    is_addressed_to_peer, is_timestamp_within_standard_skew, DropReason, PacketDeduplicator,
    RelayDecision, RelayEngine, DEFAULT_DEDUP_CAPACITY, DEFAULT_DEDUP_TTL_MS,
    FRAGMENT_RELAY_TTL_CAP_DENSE, HIGH_DEGREE_THRESHOLD, MAX_RELAY_TTL, STANDARD_TIMESTAMP_SKEW_MS,
};
pub use rich_text::{
    classify_channel_attention, extract_lightning_tokens, extract_safe_urls,
    find_standalone_geohashes, normalize_lightning_uri, tokenize_rich_text, ChannelAttention,
    LightningToken, LightningTokenKind, RichTextToken, RichTextTokenKind,
    LIGHTNING_MAX_TOKENS_PER_MESSAGE,
};
pub use router::{
    allows_extended_encoding_over_nostr, fits_standard_nip17_plaintext, handshake_retry_backoff_ms,
    outbox_entry_is_due, outbox_entry_is_expired, outbox_retry_backoff_ms, select_dm_route,
    select_receipt_transport, transport_can_carry_content, DeliveryState, DirectMessageDecision,
    ExtendedDeliveryStatus, FailureReason, MessageRouter, NostrRouteKind, PeerReachability,
    PrivateDeliveryAlias, PrivateDeliveryAttemptTracker, RouterCommand, TransportKind,
    DEFAULT_FAILOVER_DELAY_MS, DEFAULT_MAX_COURIERS_PER_MESSAGE, DEFAULT_MAX_SEND_ATTEMPTS,
    DEFAULT_MESSAGE_TTL_MS, HANDSHAKE_RETRY_BACKOFF_MS, MAX_RETIRED_AWAITING_RECEIPT,
    MAX_STANDARD_NIP17_PLAINTEXT_BYTES, NOSTR_OUTBOX_RETRY_BACKOFF_MS, OUTBOX_RETRY_BACKOFF_MS,
};
pub use security::{
    evaluate_private_media_send_policy, is_file_transfer_self_echo,
    is_fresh_direct_announce_duplicate_allowed, packet_requires_signature,
    plan_incoming_file_delivery, plan_private_media_transfer, preflight_announcement_identity,
    private_media_fragments_within_limit, private_media_message_id_for_mode,
    private_media_packet_type, private_media_packet_version, private_media_payload_upper_bound,
    should_drop_bridged_local_noise_packet, validate_announcement_timestamp,
    validate_authenticated_peer_session, validate_packet_timestamp, AnnouncementPreflight,
    IncomingFileDeliveryPlan, LinkAuthState, LinkOwnerRef, NoiseRateLimitConfig, NoiseRateLimiter,
    PeerStateCommitOutcome, PeerStateCoordinatorState, PeerStateCoordinatorStatus,
    PeerStateInstallOutcome, PeerStateProofStatus, PeerStateReceivePreflight,
    PrivateMediaSendDecision, PrivateMediaTransferPlan, PrivateMediaWireMode,
    RevalidationReservation, DEFAULT_HANDSHAKE_RATE_WINDOW_MS, DEFAULT_LINK_REVALIDATION_RETRY_MS,
    DEFAULT_MAX_GLOBAL_HANDSHAKES_PER_WINDOW, DEFAULT_MAX_GLOBAL_MESSAGES_PER_WINDOW,
    DEFAULT_MAX_PEER_HANDSHAKES_PER_WINDOW, DEFAULT_MAX_PEER_MESSAGES_PER_WINDOW,
    DEFAULT_MESSAGE_RATE_WINDOW_MS, DEFAULT_PEER_STATE_PROOF_TIMEOUT_MS,
    IOS_MAX_GLOBAL_HANDSHAKES_PER_WINDOW, IOS_MAX_GLOBAL_MESSAGES_PER_WINDOW, LEAVE_CLOCK_SKEW_MS,
    PACKET_FUTURE_SKEW_MS,
};
pub use spam::{
    align_texts, alignment_upper_bound, char_positions, count_links, cross_similarity,
    is_reaction_control, normalize_text, self_similarity, self_similarity_reaches, trigram_overlap,
    trigrams, AlignmentPeak, RepetitionConfig, SpamFilter, SpamFilterConfig, SpamVerdict,
    TextAlignment, TokenBucketConfig, TokenBucketSchedule,
};
pub use sync_engine::{
    broadcast_max_age_ms, broadcast_packet_expires_at_ms, group_message_has_envelope_shape,
    group_message_is_acceptable, group_message_is_silent_telemetry, is_broadcast_packet,
    is_fresh_broadcast_packet, is_gossip_syncable_type, validate_restored_gossip_archive,
    validate_restored_gossip_archive_with_watermark, GossipArchiveAuthenticatedKey,
    GossipArchivePeerKeys, GossipArchiveRestoreInput, GossipArchiveRestorePlan,
    GossipArchiveSnapshot, GossipPruneResult, GossipResponsePlan, GossipRestoreResult,
    GossipSeenOutcome, GossipSnapshotPayload, GossipSyncEngine, RequestSyncTracker,
    RestoredPeerAnnouncement, RsrValidation, SyncConfig, ANNOUNCE_MAX_CLOCK_SKEW_MS,
    BOARD_POST_CAPACITY, FILE_TRANSFER_CAPACITY, FILE_TRANSFER_MAX_BYTES, FRAGMENT_CAPACITY,
    FRAGMENT_MAX_BYTES, GROUP_MESSAGE_CAPACITY, GROUP_MESSAGE_MAX_AGE_MS, GROUP_MESSAGE_MAX_BYTES,
    HISTORICAL_ANNOUNCE_MAX_AGE_MS, HISTORICAL_ANNOUNCE_ORPHAN_GRACE_MS,
    IOS_FILE_TRANSFER_MAX_BYTES, IOS_FRAGMENT_MAX_BYTES, MAX_ORPHAN_HISTORICAL_ANNOUNCEMENTS,
    MAX_UNANNOUNCED_MESSAGE_RETRIES, MAX_UNANNOUNCED_TRACKING_ENTRIES, PREKEY_BUNDLE_CAPACITY,
    PREKEY_BUNDLE_MAX_AGE_MS, PUBLIC_MESSAGE_MAX_AGE_MS, PUBLIC_MESSAGE_MAX_BYTES,
    RSR_ACTIVITY_WINDOW_MS, RSR_BROADCAST_WINDOW_MS, RSR_MAX_RESPONSE_LIFETIME_MS,
    SHORT_PACKET_MAX_AGE_MS, STALE_PEER_TIMEOUT_MS, SYNC_RESPONSE_MAX_PER_WINDOW,
    SYNC_RESPONSE_RATE_WINDOW_MS,
};
pub use triband::{
    effective_triband_capabilities, evaluate_wifi_bulk_inbound_offer, lora_admission_rule,
    lora_clamp_inbound_ttl, should_attempt_wifi_bulk_upgrade, LoRaOutboundTransmission,
    LoRaRelayEngine, LoRaTrafficPriority, MeshtasticHandshakeAction, MeshtasticSessionHandshake,
    UwbProximitySession, UwbVerificationState, WiFiBulkInboundDecision, LORA_AIRTIME_WINDOW_MS,
    LORA_MAX_BRIDGED_INBOUND_TTL, LORA_MAX_COMPACT_MESSAGE_BYTES, LORA_MAX_COURIER_PAYLOAD_BYTES,
    LORA_MAX_GROUP_PAYLOAD_BYTES, LORA_MAX_PENDING_OUTBOUND_PACKETS, LORA_MAX_TRACKED_PACKET_IDS,
    UWB_CONVERGENCE_WINDOW_MS, UWB_CREW_RADAR_PUBLISH_MIN_INTERVAL_MS, UWB_MAX_ACTIVE_SESSIONS,
    UWB_MAX_VERIFICATION_DISTANCE_METERS, UWB_REQUIRED_CONSECUTIVE_SAMPLES, UWB_SAMPLE_TTL_MS,
    UWB_TOKEN_EXCHANGE_TIMEOUT_MS, WIFI_BULK_MAX_CONCURRENT_TRANSFERS,
    WIFI_BULK_MAX_TOTAL_INBOUND_BYTES, WIFI_BULK_OFFER_TIMEOUT_MS, WIFI_BULK_THRESHOLD_BYTES,
    WIFI_BULK_TRANSFER_TIMEOUT_MS,
};
pub use vouch::{
    resolve_feed_author_trust, resolve_local_wot_trust, FeedAuthorTrust, LocalWotTrustResolution,
    TrustLevel, VouchApplyOutcome, VouchBatchEntry, VouchRecord, VouchStore,
    VouchVerifiedCandidate,
};
