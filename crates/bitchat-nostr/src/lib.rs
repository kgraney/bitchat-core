pub mod bech32;
pub mod blossom;
pub mod contacts;
pub mod crew_invite;
pub mod dm_pipeline;
pub mod embedded;
pub mod error;
pub mod event;
pub mod favorites;
pub mod friend_invite;
pub mod geohash;
pub mod interop;
pub mod keys;
pub mod legacy_v2;
pub mod nip44;
pub mod place_feed;
pub mod place_feed_session;
pub mod policy;
pub mod pow;
pub mod protocol;
pub mod push;
pub mod relay_admission;
pub mod relay_directory;
pub mod relay_reliability;
pub mod relays;
pub mod social;

#[cfg(kani)]
mod kani_proofs;

pub use bech32::{
    decode as bech32_decode, decode_npub, decode_nsec, encode as bech32_encode, encode_npub,
    encode_nsec,
};
pub use blossom::{
    blossom_decrypted_cache_filename, blossom_decrypted_cache_key, blossom_servers_for_pool,
    build_blossom_auth_header, build_blossom_upload_auth_header, create_blossom_auth_event,
    default_blossom_servers, default_public_media_blossom_servers, parse_blossom_upload_response,
    resolve_blossom_upload_targets, BlossomAuthAction, BlossomMediaPool, BlossomServerPool,
    BlossomUploadTargets, BLOSSOM_AUTH_KIND, BLOSSOM_AUTH_LIFETIME_SECS,
    BLOSSOM_HOST_FAILURE_COOLDOWN_SECS, BLOSSOM_MAX_DOWNLOAD_REDIRECTS,
    BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES, DEFAULT_BLOSSOM_SERVERS,
    DEFAULT_PUBLIC_MEDIA_BLOSSOM_SERVERS,
};
pub use contacts::{
    canonical_conversation_id, contact_conversation_id_for_fingerprint,
    contact_conversation_id_for_noise_key, fingerprint_from_contact_conversation_id,
    is_contact_conversation_id, is_mesh_peer_id, is_noise_key_hex, is_nostr_alias,
    nostr_alias_for_pubkey, nostr_pubkey_hex_strict, npub_from_hex,
    order_private_message_ids_by_arrival, peer_id_for_noise_key_hex, resolve_contact,
    resolve_contact_display_name, ContactFavoriteBinding, ContactLivePeer,
    ContactResolutionSnapshot, ResolvedContact, CONTACT_CONVERSATION_PREFIX,
};
pub use crew_invite::{
    crew_invite_binding_digest, crew_invite_ed25519_binding_digest, crew_invite_sign_binding,
    crew_invite_sign_ed25519_binding, crew_invite_verify_binding,
    crew_invite_verify_ed25519_binding, CrewInvite, CREW_INVITE_BINDING_DOMAIN,
    CREW_INVITE_ED25519_BINDING_DOMAIN, CREW_INVITE_PATH, CREW_INVITE_TOKEN_LENGTH,
    CREW_INVITE_UNIVERSAL_HOST, CREW_INVITE_VERSION,
};
pub use dm_pipeline::{
    allows_bitchat_controls_over_nostr, allows_private_media_over_nostr,
    allows_reaction_over_nostr, classify_decrypted_dm, derive_standard_nip17_message_id,
    envelope_format_for_account_peer, is_acceptable_plain_nip17_content,
    is_dm_recent_for_notification, is_plausible_rumor_timestamp_with_lookback,
    plan_outbound_control, plan_outbound_dm, preflight_and_decrypt_dm_gift_wrap, short_npub,
    NostrDmDropReason, NostrDmInboundAction, NostrDmInboundContext, OutboundDmChannel,
    OutboundDmPlan, StandardRumorClock, DM_NOTIFICATION_WINDOW_SECS, DM_OUTBOX_MESSAGE_TTL_MS,
    DM_READ_ACK_INTERVAL_MS, MAX_STANDARD_NIP17_PLAINTEXT_BYTES, MAX_TRACKED_RUMOR_TIMES,
};
pub use embedded::{
    decode_embedded_bitchat, encode_ack_for_nostr, encode_ack_for_nostr_no_recipient,
    encode_group_payload_for_nostr, encode_pm_for_nostr, encode_pm_for_nostr_no_recipient,
    BITCHAT_EMBEDDED_PREFIX, EMBEDDED_DEFAULT_TTL, MAX_EMBEDDED_BITCHAT_DECODED_BYTES,
};
pub use error::NostrError;
pub use event::{
    EventKind, NostrEvent, MAX_EVENT_TAGS, MAX_EVENT_TAG_VALUES, MAX_EVENT_TAG_VALUE_BYTES,
};
pub use favorites::{
    can_bind_nostr_identity_from_unauthenticated_channel, evaluate_inbound_favorite_control,
    evaluate_nostr_route_exchange_inbound, FavoriteControlAdmission, FavoriteControlAdmissionInput,
    FavoriteControlRejectReason, FavoriteControlTransport, FavoriteNotificationQueue,
    FavoritePeerUpdateOutcome, FavoriteRelationship, FavoritesStore, NostrPeerRoute,
    NostrPeerRouteStore, NostrRouteExchangeAdmission, PendingFavoriteNotification,
    UnauthenticatedBindingContext, MAX_NOSTR_PEER_ROUTES,
};
pub use friend_invite::{
    encode_signed_favorite_control, friend_invite_binding_digest,
    friend_invite_ed25519_binding_digest, friend_invite_sign_binding,
    friend_invite_sign_ed25519_binding, friend_invite_verify_binding,
    friend_invite_verify_ed25519_binding, is_favorite_control_content, normalize_nostr_pubkey,
    parse_remote_media_strict_https, FavoriteControlMessage, FriendInvite,
    FRIEND_INVITE_BINDING_DOMAIN, FRIEND_INVITE_ED25519_BINDING_DOMAIN,
    FRIEND_INVITE_MAX_NICKNAME_CHARS, FRIEND_INVITE_PATH, FRIEND_INVITE_UNIVERSAL_HOST,
    FRIEND_INVITE_VERSION, ROUTE_REFRESH_TOKEN,
};
pub use geohash::{
    decode_bounds as geohash_decode_bounds, decode_center as geohash_decode_center,
    encode as geohash_encode, is_valid_geohash, neighbors as geohash_neighbors, GeohashBounds,
    GeohashCenter,
};
pub use interop::{
    dm_relay_list_retry_step, missed_inbox_relays, DmRelayEventOutcome, DmRelayFinishOutcome,
    DmRelayListResolverState, DmRelayListRetrySchedule, DmRelayLookupRequestOutcome,
    DmRelayStartedLookup, NostrDeduplicationStats, NostrEventDeduplicator, NostrPeerInteropState,
    NostrPeerWireMode, DEFAULT_EVENT_DEDUP_CAPACITY, DM_RELAY_RETRY_DEFAULT_INITIAL_MS,
    DM_RELAY_RETRY_DEFAULT_MAX_MS, DM_RESOLVER_DEFAULT_QUERY_COOLDOWN_MS,
    DM_RESOLVER_MAX_CONCURRENT_LOOKUPS, DM_RESOLVER_MAX_PENDING_LOOKUPS,
    DM_RESOLVER_MAX_TRACKED_PUBKEYS, INTEROP_MAX_OWN_OUTGOING_RUMORS, INTEROP_MAX_RELAYS_PER_PEER,
    INTEROP_MAX_TRACKED_PEERS, INTEROP_OWN_OUTGOING_RUMOR_RETENTION_SECS, INTEROP_STORAGE_VERSION,
};
pub use keys::{
    derive_bridge_identity, derive_geohash_identity, derive_xonly_public_key_bytes,
    derive_xonly_public_key_hex, ecdh_compressed_from_sec1, ecdh_compressed_with_parity,
    ecdh_xonly, generate_keypair, is_valid_private_key, is_valid_private_key_hex, sign_schnorr,
    sign_schnorr_with_aux, verify_schnorr, NostrKeypair, GEOHASH_IDENTITY_MAX_ITERATIONS,
};
pub use legacy_v2::{
    decrypt_legacy_v2, decrypt_legacy_v2_with_limit, derive_legacy_v2_key, encrypt_legacy_v2,
    encrypt_legacy_v2_with_limit, encrypt_legacy_v2_with_nonce,
    encrypt_legacy_v2_with_nonce_and_limit, LEGACY_V2_PREFIX, MAX_LEGACY_V2_CIPHERTEXT_BYTES,
    MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
};
pub use nip44::{
    calc_padded_length as nip44_calc_padded_length, conversation_key as nip44_conversation_key,
    decrypt as nip44_decrypt, encrypt as nip44_encrypt,
    encrypt_with_nonce as nip44_encrypt_with_nonce, is_likely_nip44_v2_payload,
    message_keys as nip44_message_keys, pad as nip44_pad, unpad as nip44_unpad, SharedKeyCache,
    NIP44_VERSION, SHARED_KEY_CACHE_CAPACITY,
};
pub use place_feed::{
    clamp_place_feed_created_at, encode_imeta_tag, is_valid_hex_identifier,
    normalize_reaction_content, organize_place_feed_posts, parse_expiration_epoch_secs,
    parse_media_attachments, parse_place_feed_deletion, parse_place_feed_text_note,
    parse_reaction_target, parse_safe_dimensions, parse_thread_reference,
    place_feed_engagement_score, place_feed_normalize_pubkey_hex, sanitize_place_feed_nickname,
    validated_pow_difficulty, ParsedPlaceFeedDeletion, ParsedPlaceFeedNote,
    PlaceFeedDeletionTracker, PlaceFeedFilter, PlaceFeedMediaAttachment, PlaceFeedPostSummary,
    PlaceFeedReactionTarget, PlaceFeedSort, PlaceFeedThreadReference,
    PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS, PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE,
    PLACE_FEED_MAX_COMPOSER_BYTES, PLACE_FEED_MAX_CONTENT_CHARS,
    PLACE_FEED_MAX_DELETION_TAGS_PER_EVENT, PLACE_FEED_MAX_DIM_VALUE,
    PLACE_FEED_MAX_NICKNAME_UTF8_BYTES, PLACE_FEED_MAX_TRACKED_DELETIONS,
    PLACE_FEED_VERIFIED_POW_THRESHOLD_BITS,
};
pub use place_feed_session::{
    place_feed_compute_cells, place_feed_reaction_target_key, PlaceFeedAggregatedReaction,
    PlaceFeedEngagementNotification, PlaceFeedGatewayForward, PlaceFeedIngestOutcome,
    PlaceFeedPost, PlaceFeedReactionToggleAction, PlaceFeedSession, PlaceFeedSessionState,
    PlaceFeedTimelineSnapshot, PLACE_FEED_ENGAGEMENT_BACKLOG_LIMIT,
    PLACE_FEED_GATEWAY_BACKFILL_WINDOW_SECS, PLACE_FEED_GATEWAY_CACHED_ROOT_MAX_AGE_SECS,
    PLACE_FEED_GEO_RELAY_COUNT, PLACE_FEED_LIVE_ENGAGEMENT_NOTIFY_WINDOW_SECS,
    PLACE_FEED_MAX_DELETION_WATCH_IDS, PLACE_FEED_MAX_DELETION_WATCH_NOTES,
    PLACE_FEED_MAX_MISSING_TARGETS_PER_SESSION, PLACE_FEED_MAX_MISSING_TARGET_FETCH,
    PLACE_FEED_MAX_POSTS_IN_MEMORY, PLACE_FEED_MAX_POW_DIFFICULTY,
    PLACE_FEED_MAX_REACTION_ID_RETRIES, PLACE_FEED_MAX_REPLIES_PER_THREAD,
    PLACE_FEED_MAX_TRACKED_REACTION_EVENTS, PLACE_FEED_MAX_TRACKED_REACTION_TARGETS,
    PLACE_FEED_MAX_TRACKED_REPLY_THREADS, PLACE_FEED_NOTES_BACKLOG_LIMIT,
    PLACE_FEED_REACTION_ORPHAN_SWEEP_STEP, PLACE_FEED_REPLY_ORPHAN_SWEEP_STEP,
};
pub use policy::{
    build_dm_relay_list_update, canonical_directory_relay_url, dm_gift_wrap_since_millis,
    dm_relay_list_digest, haversine_meters, is_acceptable_gift_wrap_timestamp,
    is_plausible_rumor_timestamp, parse_relay_directory_csv, relay_reconnect_backoff_ms,
    relay_reconnect_next_attempt, select_closest_relays, select_closest_relays_for_geohash,
    DmRelayListUpdate, GeoRelayEntry, VerifiedEventFilter, DEFAULT_VERIFIED_EVENT_FILTER_CAPACITY,
    DM_GIFT_WRAP_MAX_AGE_SECS, DM_GIFT_WRAP_RANDOMIZATION_SECS, DM_MAX_CLOCK_SKEW_SECS,
    DM_SUBSCRIBE_LOOKBACK_SECS, MAX_DM_RELAYS, RELAY_INITIAL_BACKOFF_MS, RELAY_MAX_BACKOFF_MS,
    RELAY_SATURATION_ATTEMPTS,
};
pub use pow::{
    calculate_difficulty as pow_calculate_difficulty,
    get_committed_difficulty as pow_committed_difficulty, has_nonce as pow_has_nonce,
    mine_event as pow_mine_event, pow_iteration_budget,
    validate_difficulty as pow_validate_difficulty,
};
pub use protocol::{
    build_unsigned_ephemeral_geohash_event, build_unsigned_geohash_text_note,
    create_bitchat_private_message, create_bridge_mesh_event, create_bridge_presence_event,
    create_courier_drop_event, create_delete_event, create_dm_relay_list_event,
    create_ephemeral_geohash_event, create_ephemeral_geohash_event_with_pow,
    create_geohash_presence_event, create_geohash_reaction_event, create_geohash_text_note,
    create_nip17_private_message_with_self_copy, create_nip17_self_copy,
    create_nip17_self_copy_with_wire_mode, create_private_message,
    create_private_message_configured, create_private_message_with_options,
    decrypt_private_message, decrypt_private_message_with_options, geodm_conversation_key,
    is_gift_wrap_addressed_to, nip17_fallback_message_id, parse_dm_relay_list,
    DecryptedPrivateMessage, EnvelopeFormat, GeohashTextNoteOptions, Nip17OutgoingPair,
    PrivateMessageOptions, TimestampRandomization, ANDROID_NIP17_MAX_PAST_SECONDS,
    EPHEMERAL_GEOHASH_POW_MAX_ITERATIONS, LEGACY_V2_JITTER_SECONDS, NIP17_DEFAULT_MAX_PAST_SECONDS,
};
pub use push::{
    blinded_wake_tag, build_nip98_auth_header, build_push_register_request,
    build_push_unregister_request, contains_cashu_bearer_token, decode_push_binary_metadata,
    decrypt_and_classify_push_gift_wrap, derive_push_handoff_sealing_key,
    derive_push_metadata_sealing_key, encode_push_binary_metadata,
    might_contain_cashu_bearer_token, normalize_push_gateway_url, open_push_metadata,
    prepare_panic_revocation, push_registration_needs_refresh, sanitize_push_preview,
    seal_push_metadata, validate_push_gateway_url, DecryptedPushDm, PanicRevocationPlan,
    PresignedPushRequest, PushRegisterRequest, PushUnregisterRequest, SealedExtensionMetadata,
    PUSH_BINARY_METADATA_MAGIC, PUSH_MAX_CASHU_PERCENT_DECODE_BYTES, PUSH_MAX_CIPHERTEXT_BYTES,
    PUSH_MAX_PLAINTEXT_BYTES, PUSH_MAX_RUMOR_CLOCK_SKEW_SECS, PUSH_MAX_RUMOR_LOOKBACK_SECS,
    PUSH_METADATA_MAX_ITEMS, PUSH_PREVIEW_MAX_CHARS, PUSH_REGISTRATION_REFRESH_SECS,
    PUSH_WAKE_TAG_DOMAIN,
};
pub use relay_admission::{
    closed_should_keep_subscription, encode_client_close, encode_client_event, encode_client_req,
    event_verification_fingerprint, parse_relay_message, BoundedRelayFrameQueue,
    InboundPrecheckFence, NostrFilter, RelayEventAdmission, RelayInboundAdmissionGate,
    RelayInboundMessage, RelayQuarantineConfig, RelayQuarantineTracker, RelayStrikeOutcome,
    ScopedInboundCommit, ScopedInboundPrecheck, SubscriptionScopedInboundGate,
    DEFAULT_INVALID_SIG_COOLDOWN_LADDER_MS, DEFAULT_INVALID_SIG_HEALTHY_RESET_MS,
    DEFAULT_INVALID_SIG_STRIKE_THRESHOLD, DEFAULT_INVALID_SIG_STRIKE_WINDOW_MS,
    DEFAULT_MAX_INBOUND_RELAY_MESSAGE_BYTES, RELAY_INBOUND_QUEUE_MAX_BYTES,
    RELAY_INBOUND_QUEUE_MAX_FRAMES, SUBSCRIPTION_DEDUP_MAX_ENTRIES, SUBSCRIPTION_DEDUP_TRIM_TARGET,
};
pub use relay_directory::{
    decide_remote_relay_directory_csv, meets_retention_threshold, relay_directory_hold_elapsed,
    validate_directory_relay_address, validate_relay_directory_csv, HeldRelayDirectory,
    RelayDirectoryError, RelayDirectoryValidationPolicy, RemoteRelayDirectoryDecision,
    RELAY_DIRECTORY_HOLD_PERIOD_MS, RELAY_DIRECTORY_MAX_BYTES, RELAY_DIRECTORY_MAX_ENTRIES,
    RELAY_DIRECTORY_MAX_ROWS, RELAY_DIRECTORY_MIN_LOCAL_ENTRIES,
    RELAY_DIRECTORY_MIN_REMOTE_ENTRIES, RELAY_DIRECTORY_MIN_RETAINED_FRACTION,
};
pub use relay_reliability::{
    effective_reconnect_delay_ms, filter_allowed_relays, normalize_isolation_geohash_token,
    resolve_event_isolation_context, resolve_filter_isolation_context,
    stalled_tor_restart_cooldown_ms, PendingEnqueueResult, PendingEventDelivery, PendingEventQueue,
    PendingGiftWrapTracker, PublishConfirmationTracker, PublishConnectFlush, PublishExpectResult,
    PublishResolution, PublishTimeoutResult, RelayBackoffInterval, RelayBackoffPolicy,
    RelayDisconnectErrorKind, RelayEoseRegistry, RelayEoseTracker, RelayIsolationContext,
    RelayPoolKey, TorFailureWaveTracker, TorWaveDecision, DEFAULT_EOSE_FALLBACK_MS,
    DEFAULT_EOSE_GRACE_MS, DEFAULT_PENDING_SEND_MAX_RETRIES, DEFAULT_PENDING_SEND_TTL_MS,
    DEFAULT_PUBLISH_CONFIRMATION_TIMEOUT_MS, MAX_ISOLATION_GEOHASH_TOKEN_BYTES,
    RELAY_BACKGROUND_DEAD_BACKOFF_MS, RELAY_BACKGROUND_DEAD_MIN_ATTEMPTS,
    RELAY_DEFAULT_BACKOFF_MULTIPLIER, RELAY_DEFAULT_FAILURE_COOLDOWN_MS,
    RELAY_DEFAULT_JITTER_RATIO, RELAY_STABLE_CONNECTION_RESET_MS,
    RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD, RELAY_STALLED_TOR_RESTART_COOLDOWN_MS,
    RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS,
};
pub use relays::{
    default_dm_relays, default_relay_scheme_for_host, normalize_relay_url,
    validate_remote_https_url, validate_remote_https_url_with_options, AddCustomRelayError,
    CustomRelaySettings, BUILT_IN_DM_RELAYS, MAX_CUSTOM_RELAYS,
};
pub use social::{
    create_metadata_event, create_public_text_note, parse_metadata_event, parse_public_text_note,
    CachedProfile, FollowedAuthor, HomeFeedItem, HomeFeedRebuildOutput, HomeFeedScope,
    HomeFeedSession, HomeFeedSubscriptionPlan, MergedFollowContact, NostrFollowsRegistry,
    NostrProfileCache, ProfileMetadata, FOLLOWS_MAX_EXPLICIT, FOLLOWS_MAX_SOURCE_GEOHASHES,
    HOME_FEED_CLOCK_SKEW_SECS, HOME_FEED_MAX_DELETED_FOLLOWING_IDS, HOME_FEED_MAX_FOLLOWING_NOTES,
    HOME_FEED_MAX_FOLLOWING_REPLIES_PER_THREAD, HOME_FEED_MAX_FOLLOWING_REPLY_THREADS,
    HOME_FEED_MAX_REQUESTED_PROFILE_PUBKEYS, HOME_FEED_MAX_SUBSCRIBED_FOLLOWED_PLACES,
    HOME_FEED_MAX_SUBSCRIBED_PLACES, PROFILE_ABOUT_MAX_CHARS, PROFILE_CACHE_MAX_ENTRIES,
    PROFILE_FETCH_BATCH_SIZE, PROFILE_FETCH_COOLDOWN_SECS, PROFILE_METADATA_MAX_BYTES,
    PROFILE_NAME_MAX_CHARS, PROFILE_NIP05_MAX_CHARS,
};
