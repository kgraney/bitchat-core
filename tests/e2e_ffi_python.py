#!/usr/bin/env python3
"""
Standalone end-to-end FFI test suite exercising the compiled `libbitchat_core.so`
through real UniFFI-generated foreign bindings — zero dependency on bitchat-ios
or bitchat-android.
"""

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "target" / "uniffi-python"))

import bitchat_core as core  # noqa: E402


def test_golden_vectors_across_real_ffi():
    vectors = json.loads((ROOT / "spec" / "wire-format-test-vectors.json").read_text())

    # 1. Peer ID & Capabilities across FFI
    pk = bytes.fromhex(vectors["peerID"]["publicKeyHex"])
    assert core.public_key_fingerprint_hex(pk) == vectors["peerID"]["fingerprintHex"]
    assert core.short_peer_id_hex(pk) == vectors["peerID"]["shortPeerID"]
    assert core.short_peer_id_bytes(pk) == bytes.fromhex(vectors["peerID"]["routingDataHex"])

    for cap in vectors["peerCapabilities"]["cases"]:
        enc = core.encode_peer_capabilities(cap["rawValue"])
        assert enc == bytes.fromhex(cap["encodedHex"]), cap["name"]
        assert core.decode_peer_capabilities(enc) == cap["rawValue"]
        assert core.decode_peer_capabilities_canonical(enc) == cap["rawValue"]

    # 2. Outer binary frames (padded + unpadded + expected_frame_length)
    for f in vectors["binaryProtocol"]["frames"]:
        pkt = core.BitchatPacket(
            version=f["version"],
            packet_type=f["type"],
            sender_id=bytes.fromhex(f["senderID"]),
            recipient_id=bytes.fromhex(f["recipientID"]) if f.get("recipientID") else None,
            timestamp=f["timestampMillis"],
            payload=bytes.fromhex(f["payloadHex"]),
            signature=bytes.fromhex(f["signatureHex"]) if f.get("signatureHex") else None,
            ttl=f["ttl"],
            route=[bytes.fromhex(h) for h in f["route"]] if f.get("route") else None,
            is_rsr=f["isRSR"],
            wire_payload=None,
        )
        unpadded = core.encode_packet(pkt, False)
        padded = core.encode_packet(pkt, True)
        assert unpadded == bytes.fromhex(f["unpaddedHex"]), f["name"]
        assert padded == bytes.fromhex(f["paddedHex"]), f["name"]

        check = core.expected_frame_length(unpadded)
        assert isinstance(check, core.FrameLengthCheck.LENGTH)
        assert check.total_bytes == len(unpadded)

        rx = core.decode_packet(padded)
        assert rx.payload == pkt.payload
        assert rx.is_rsr == pkt.is_rsr
        assert core.compute_packet_id(rx) == core.compute_packet_id(pkt)

    # 3. Wire-payload preservation across FFI (decode -> preimage -> relay re-encode)
    for c in vectors["wirePayloadInterop"]["cases"]:
        rx = core.decode_packet(bytes.fromhex(c["wireFrameHex"]))
        assert rx.payload == c["payloadUTF8"].encode("utf-8")
        preimage = core.encode_packet_for_signing(rx)
        assert preimage == bytes.fromhex(c["signingPreimageHex"]), c["name"]
        relayed_pkt = core.BitchatPacket(
            version=rx.version,
            packet_type=rx.packet_type,
            sender_id=rx.sender_id,
            recipient_id=rx.recipient_id,
            timestamp=rx.timestamp,
            payload=rx.payload,
            signature=rx.signature,
            ttl=c["relayTTL"],
            route=rx.route,
            is_rsr=c["relayIsRSR"],
            wire_payload=rx.wire_payload,
        )
        relayed_bytes = core.encode_packet(relayed_pkt, False)
        assert relayed_bytes == bytes.fromhex(c["relayedWireFrameHex"]), c["name"]

    # 4. Inner TLV codecs across FFI
    for a in vectors["announcementPacket"]["cases"]:
        ann = core.AnnouncementPacket(
            nickname=a["nickname"],
            noise_public_key=bytes.fromhex(a["noisePublicKey"]),
            signing_public_key=bytes.fromhex(a["signingPublicKey"]),
            direct_neighbors=(
                [bytes.fromhex(n) for n in a["directNeighbors"]]
                if a.get("directNeighbors")
                else None
            ),
            capabilities_raw=a.get("capabilitiesRawValue"),
            bridge_geohash=a.get("bridgeGeohash"),
            unknown_tlvs=[],
        )
        enc = core.encode_announcement(ann)
        assert enc == bytes.fromhex(a["encodedHex"]), a["name"]
        assert core.decode_announcement(enc) == ann

    # Legacy 0x09 -> 0x20 PrivateFile alias
    legacy = core.decode_noise_payload(
        bytes.fromhex(vectors["noisePayload"]["legacyPrivateFileAliasHex"])
    )
    assert legacy.payload_type == core.NoisePayloadType.PRIVATE_FILE
    assert core.encode_noise_payload(legacy) == bytes.fromhex("20deadbeef")


def test_stateful_fragment_reassembler_and_gcs_sync_e2e_across_ffi():
    # Build a 4 KiB FilePacket -> NoisePayload -> v2 BitchatPacket -> split -> scramble -> reassemble via UniFFI Object
    content = bytes((i * 13) % 251 for i in range(4096))
    fp = core.FilePacket(
        file_name="img_e2e.jpg",
        file_size=len(content),
        mime_type="image/jpeg",
        content=content,
    )
    noise_wire = core.encode_noise_payload(
        core.NoisePayload(
            payload_type=core.NoisePayloadType.PRIVATE_FILE,
            data=core.encode_file_packet(fp),
        )
    )
    outer_frame = core.encode_packet(
        core.BitchatPacket(
            version=2,
            packet_type=0x11,
            sender_id=b"\x11" * 8,
            recipient_id=b"\x22" * 8,
            timestamp=1_764_460_800_000,
            payload=noise_wire,
            signature=None,
            ttl=5,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )

    fid = b"\xde\xad\xbe\xef\x01\x02\x03\x04"
    frags = core.split_frame_into_fragments(outer_frame, 0x11, fid, 300)
    assert len(frags) >= 4

    reassembler = core.FragmentReassembler.canonical()
    # Reverse + duplicate fragment 0
    stream = list(reversed(frags))
    stream.insert(1, stream[0])

    completed = None
    saw_dup = False
    for idx, frag in enumerate(stream):
        wire_frag = core.encode_fragment_payload(frag)
        status = reassembler.insert(core.decode_fragment_payload(wire_frag), 1000 + idx * 10)
        if isinstance(status, core.ReassemblyStatus.DUPLICATE):
            saw_dup = True
        elif isinstance(status, core.ReassemblyStatus.COMPLETED):
            completed = status.frame_bytes

    assert saw_dup
    assert completed == outer_frame
    assert reassembler.active_stream_count() == 0

    rx_outer = core.decode_packet(completed)
    rx_noise = core.decode_noise_payload(rx_outer.payload)
    rx_file = core.decode_file_packet(rx_noise.data)
    assert rx_file == fp

    # GCS filter + RequestSync round-trip across FFI
    ids = [bytes([i] * 16) for i in range(30)]
    params = core.gcs_build_filter(ids[:20], 512, 0.01)
    assert params.included_count == 20
    req_bytes = core.encode_request_sync(
        core.RequestSyncPacket(
            p=params.p,
            m=params.m,
            data=params.data,
            types_raw=0x03,
            since_timestamp=1_764_460_000_000,
            fragment_id_filter=core.encode_fragment_id_filter([fid]),
        )
    )
    rx_req = core.decode_request_sync(req_bytes)
    assert core.decode_fragment_id_filter(rx_req.fragment_id_filter) == [fid]
    decoded_set = core.gcs_decode_to_sorted_set(rx_req.p, rx_req.m, rx_req.data)
    for known_id in ids[:20]:
        assert core.gcs_contains_id(decoded_set, rx_req.m, known_id)

    # Empty message_id rejected on encode_private_message; empty SyncTypeFlags(0) omits TLV 0x04
    try:
        core.encode_private_message(
            core.PrivateMessagePacket(message_id="", content="hello"), False
        )
        raise AssertionError("expected WireError.MissingRequiredField for empty message_id")
    except core.WireError.MissingRequiredField as err:
        assert err.field == "message_id"

    zero_types_req = core.encode_request_sync(
        core.RequestSyncPacket(
            p=params.p,
            m=params.m,
            data=params.data,
            types_raw=0,
            since_timestamp=None,
            fragment_id_filter=None,
        )
    )
    assert core.decode_request_sync(zero_types_req).types_raw is None

    # Sender-scoped insert_packet prevents inner-RSR smuggling & verifies inner type
    pkt_reassembler = core.FragmentReassembler.canonical()
    for idx, frag in enumerate(frags):
        outer_frag_pkt = core.BitchatPacket(
            version=1,
            packet_type=0x20,
            sender_id=b"\x11" * 8,
            recipient_id=b"\x22" * 8,
            timestamp=1_764_460_800_000 + idx,
            payload=core.encode_fragment_payload(frag),
            signature=None,
            ttl=5,
            route=None,
            is_rsr=False,
            wire_payload=None,
        )
        maybe_inner = pkt_reassembler.insert_packet(outer_frag_pkt, 2000 + idx * 10)
        if idx < len(frags) - 1:
            assert maybe_inner is None
        else:
            assert maybe_inner is not None
            assert maybe_inner.packet_type == 0x11
            assert maybe_inner.is_rsr is False
    assert pkt_reassembler.total_buffered_bytes() == 0

    # Error propagation across FFI boundary
    try:
        core.decode_packet(b"\x99" * 30)
        raise AssertionError("expected WireError.InvalidVersion")
    except core.WireError.InvalidVersion as err:
        assert err.version == 0x99


def test_nostr_slice3_fixtures_and_e2e_across_ffi():
    fixtures_dir = ROOT / "spec" / "nostr-fixtures"

    # 1. Decrypt frozen released Android b7f0b33d DM envelope across FFI
    android_evt = core.nostr_event_from_json(
        (fixtures_dir / "AndroidLegacyPrivateEnvelopeB7f0b33d.json").read_text()
    )
    android_meta = json.loads(
        (fixtures_dir / "AndroidLegacyPrivateEnvelopeB7f0b33dMetadata.json").read_text()
    )
    assert core.nostr_verify_event_signature(android_evt)
    dec_android = core.nostr_decrypt_private_message(
        android_evt, android_meta["recipient_private_key"]
    )
    assert dec_android.content == "legacy fixture from Android b7f0b33d"
    assert dec_android.sender_pubkey == android_meta["sender_public_key"]
    assert dec_android.format == core.EnvelopeFormat.LEGACY_V2

    # 2. Decrypt frozen released iOS 733098bb DM envelope across FFI
    ios_evt = core.nostr_event_from_json(
        (fixtures_dir / "LegacyPrivateEnvelope733098bb.json").read_text()
    )
    ios_key = json.loads(
        (fixtures_dir / "LegacyPrivateEnvelope733098bbRecipientKey.json").read_text()
    )["recipient_private_key"]
    assert core.nostr_verify_event_signature(ios_evt)
    dec_ios = core.nostr_decrypt_private_message(ios_evt, ios_key)
    assert dec_ios.format == core.EnvelopeFormat.LEGACY_V2
    assert len(dec_ios.rumor_id) == 64

    # 3. Official NIP-44 v2 spec vector across FFI
    sec1 = bytes.fromhex("00" * 31 + "01")
    sec2 = bytes.fromhex("00" * 31 + "02")
    pub2 = bytes.fromhex(core.nostr_derive_public_key_hex(sec2.hex()))
    conv = core.nostr_nip44_conversation_key(sec1, pub2)
    assert conv.hex() == "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
    nonce = bytes.fromhex("00" * 31 + "01")
    expected = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
    assert core.nostr_nip44_encrypt_with_nonce("a", conv, nonce) == expected
    assert core.nostr_nip44_decrypt(expected, conv) == "a"

    # 4. Strict Bech32 padding rejection across FFI
    assert core.nostr_decode_npub(
        "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqujme"
    ) == (b"\x00" * 32)
    try:
        core.nostr_bech32_decode(
            "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplkg8xt"
        )
        raise AssertionError("expected NostrError.InvalidBech32")
    except core.NostrError.InvalidBech32:
        pass

    # 5. Full Alice <-> Bob NIP-17 DM + bitchat1: embedded PM + self-copy + PoW + geohash + relays
    alice = core.nostr_generate_keypair()
    bob = core.nostr_generate_keypair()
    now = 1_764_460_800

    embedded = core.nostr_encode_pm_embedded_no_recipient(
        "hello from python ffi", "ffi-msg-1", now * 1000, False
    )
    wrap = core.nostr_create_private_message(
        embedded, bob.public_key_hex, alice.private_key_hex, core.EnvelopeFormat.NIP44_V2, now
    )
    dec = core.nostr_decrypt_private_message(wrap, bob.private_key_hex)
    assert dec.sender_pubkey == alice.public_key_hex
    assert dec.format == core.EnvelopeFormat.NIP44_V2
    pkt = core.nostr_decode_embedded_bitchat(dec.content)
    assert pkt.recipient_id is None
    noise = core.decode_noise_payload(pkt.payload)
    pm = core.decode_private_message(noise.data)
    assert pm.message_id == "ffi-msg-1"
    assert pm.content == "hello from python ffi"

    # NIP-13 PoW mining + validation across FFI
    geo = core.nostr_create_ephemeral_geohash_event(
        "hi u4pru", "u4pru", alice.private_key_hex, "alice", False, now
    )
    mined = core.nostr_pow_mine_event(geo, 8, 0, 50_000)
    assert mined is not None
    signed_mined = core.nostr_sign_event(mined, alice.private_key_hex)
    assert core.nostr_verify_event_signature(signed_mined)
    assert core.nostr_pow_validate_difficulty(signed_mined, 8)

    # Geohash & default relays across FFI
    assert core.geohash_encode(57.64911, 10.40744, 11) == "u4pruydqqvj"
    assert len(core.geohash_neighbors("u4pru")) == 8
    assert core.nostr_default_dm_relays() == [
        "wss://relay.damus.io",
        "wss://nos.lol",
        "wss://relay.primal.net",
        "wss://offchain.pub",
    ]
    assert core.nostr_normalize_relay_url("ws://relay.damus.io", None) is None
    assert core.nostr_normalize_relay_url("wss://localhost./", None) is None
    assert core.nostr_normalize_relay_url("wss://192.0.2.1", None) is None
    assert core.nostr_normalize_relay_url("wss://[64:ff9b::10.0.0.1]", None) is None
    assert core.nostr_normalize_relay_url("ws://.onion", None) is None
    assert (
        core.nostr_normalize_relay_url("ws://abc.onion:80/", None) == "ws://abc.onion"
    )


def test_crypto_slice4_noise_xx_replay_binding_and_ed25519_across_ffi():
    alice_noise = core.crypto_generate_x25519_keypair()
    alice_sign = core.crypto_generate_ed25519_keypair()
    bob_noise = core.crypto_generate_x25519_keypair()
    mallory_noise = core.crypto_generate_x25519_keypair()

    alice_id = core.short_peer_id_bytes(alice_noise.public_key)
    bob_id = core.short_peer_id_bytes(bob_noise.public_key)
    t0 = 1_764_460_800_000

    # 1. Signed AnnouncementPacket + peer-ID binding across FFI
    ann = core.AnnouncementPacket(
        nickname="alice",
        noise_public_key=alice_noise.public_key,
        signing_public_key=alice_sign.public_key,
        direct_neighbors=None,
        capabilities_raw=256,
        bridge_geohash=None,
        unknown_tlvs=[],
    )
    signed_pkt = core.crypto_sign_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x01,
            sender_id=alice_id,
            recipient_id=None,
            timestamp=t0,
            payload=core.encode_announcement(ann),
            signature=None,
            ttl=7,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        alice_sign.private_key,
    )
    assert core.crypto_verify_announcement_binding(signed_pkt, ann)
    assert core.crypto_verify_packet_signature(signed_pkt, alice_sign.public_key)

    # 2. Noise XX handshake with strict peer-ID binding across FFI Object handles
    alice_sess = core.NoiseSession.new_xx(
        core.NoiseRole.INITIATOR, alice_noise.private_key, bob_id, t0
    )
    bob_sess = core.NoiseSession.new_xx(
        core.NoiseRole.RESPONDER, bob_noise.private_key, alice_id, t0
    )

    m1 = alice_sess.start_handshake(t0)
    m2 = bob_sess.process_handshake_message(m1, t0 + 1)
    assert m2 is not None
    m3 = alice_sess.process_handshake_message(m2, t0 + 2)
    assert m3 is not None
    assert bob_sess.process_handshake_message(m3, t0 + 3) is None

    assert alice_sess.is_established()
    assert bob_sess.is_established()
    assert alice_sess.handshake_hash() == bob_sess.handshake_hash()
    assert alice_sess.remote_peer_id() == bob_id
    assert bob_sess.remote_peer_id() == alice_id

    # 3. Encrypted DM + replay rejection across FFI
    pm_bytes = core.encode_noise_payload(
        core.NoisePayload(
            payload_type=core.NoisePayloadType.PRIVATE_MESSAGE,
            data=core.encode_private_message(
                core.PrivateMessagePacket(message_id="n-1", content="hello noise ffi"),
                False,
            ),
        )
    )
    ct = alice_sess.encrypt(pm_bytes, t0 + 10)
    pt = bob_sess.decrypt(ct, t0 + 11)
    assert pt == pm_bytes

    try:
        bob_sess.decrypt(ct, t0 + 12)
        raise AssertionError("expected CryptoError.ReplayDetected")
    except core.CryptoError.ReplayDetected:
        pass

    # 4. Impersonation rejected by peer-ID binding across FFI, and NoiseSession.reset restores UNINITIALIZED
    victim = core.NoiseSession.new_xx(
        core.NoiseRole.INITIATOR, alice_noise.private_key, bob_id, t0
    )
    mallory = core.NoiseSession.new_xx(
        core.NoiseRole.RESPONDER, mallory_noise.private_key, alice_id, t0
    )
    vm1 = victim.start_handshake(t0)
    vm2 = mallory.process_handshake_message(vm1, t0 + 1)
    try:
        victim.process_handshake_message(vm2, t0 + 2)
        raise AssertionError("expected CryptoError.PeerIdentityMismatch")
    except core.CryptoError.PeerIdentityMismatch:
        assert not victim.is_established()
        assert victim.state() == core.NoiseSessionState.HANDSHAKING

    alice_sess.reset(t0 + 100)
    assert alice_sess.state() == core.NoiseSessionState.UNINITIALIZED
    assert not alice_sess.is_established()

    # 5. One-way Noise_X + QR freshness vectors across FFI
    sealed = core.crypto_noise_seal_one_way_x(
        alice_noise.private_key, bob_noise.public_key, b"courier", b"drop"
    )
    opened = core.crypto_noise_open_one_way_x(
        bob_noise.private_key, b"courier", sealed
    )
    assert opened.plaintext == b"drop"
    assert opened.sender_static_public_key == alice_noise.public_key

    assert core.crypto_is_qr_timestamp_fresh(1_699_999_700, 1_700_000_000, 300)
    assert not core.crypto_is_qr_timestamp_fresh(1_699_999_699, 1_700_000_000, 300)
    assert not core.crypto_is_qr_timestamp_fresh(-(2**63), 1_700_000_000, 300)


def test_protocol_slice5_routing_sync_and_router_across_ffi():
    alice = b"\x01" * 8
    bob = b"\x02" * 8
    charlie = b"\x03" * 8
    dave = b"\x04" * 8
    t0 = 1_764_460_800_000

    # 1. MeshTopologyGraph: confirmed 2-way edges, v2 gating, source route planning & cooldown
    graph = core.MeshTopologyGraph.with_defaults()
    graph.update_from_announcement(alice, "alice", [bob], True, t0, t0)
    assert not graph.has_confirmed_edge(alice, bob, t0)

    graph.update_from_announcement(bob, "bob", [alice, charlie], True, t0, t0)
    graph.update_from_announcement(charlie, "charlie", [bob, dave], True, t0, t0)
    graph.update_from_announcement(dave, "dave", [charlie], True, t0, t0)

    assert graph.has_confirmed_edge(alice, bob, t0)
    assert graph.is_v2_capable(dave, t0)
    snap = graph.snapshot(t0)
    assert len(snap.nodes) == 4
    assert all(e.is_confirmed for e in snap.edges)

    dm_pkt = core.BitchatPacket(
        version=2,
        packet_type=0x11,
        sender_id=alice,
        recipient_id=dave,
        timestamp=t0,
        payload=b"encrypted-dm",
        signature=None,
        ttl=7,
        route=None,
        is_rsr=False,
        wire_payload=None,
    )
    planned = graph.plan_source_route_for_packet(dm_pkt, alice, [bob], t0)
    assert planned == [bob, charlie]

    # Route failure cooldown suppresses source routing until expiry
    graph.record_route_failure(alice, dave, t0 + 100)
    assert graph.has_recent_route_failure(alice, dave, t0 + 5_000)
    assert graph.plan_source_route_for_packet(dm_pkt, alice, [bob], t0 + 5_000) is None

    # Malformed neighbor IDs are sanitized individually rather than rejecting the whole announcement,
    # and update_local_neighbors allows same-ms local refreshes
    assert graph.update_from_announcement(alice, "alice", [bob, b"\x99\x99"], True, t0 + 1, t0 + 1) is False
    assert graph.update_local_neighbors(alice, [bob], t0 + 1) is False

    # Invalid peer ID surfaces typed ProtocolError across FFI
    try:
        graph.mark_v2_capable(b"\x01\x02", t0)
        raise AssertionError("expected ProtocolError.InvalidPeerId")
    except core.ProtocolError.InvalidPeerId:
        pass

    # 2. RelayEngine: source-routed unicast forwarding, dedup, loop detection & helpers
    bob_relay = core.RelayEngine(bob)
    routed_pkt = core.BitchatPacket(
        version=2,
        packet_type=0x11,
        sender_id=alice,
        recipient_id=dave,
        timestamp=t0,
        payload=b"encrypted-dm",
        signature=None,
        ttl=7,
        route=[bob, charlie],
        is_rsr=False,
        wire_payload=None,
    )
    dec1 = bob_relay.evaluate_relay(routed_pkt, 12, t0 + 10, 0.0)
    assert isinstance(dec1, core.RelayDecision.FORWARD_UNICAST)
    assert dec1.next_hop == charlie
    assert dec1.packet.ttl == 6
    assert dec1.fallback_flood is True
    assert bob_relay.dedup_len() == 1

    # Duplicate packet dropped
    dec_dup = bob_relay.evaluate_relay(routed_pkt, 12, t0 + 20, 0.0)
    assert isinstance(dec_dup, core.RelayDecision.DROP)
    assert dec_dup.reason == core.DropReason.DUPLICATE_PACKET

    # Route loop rejected
    loop_pkt = core.BitchatPacket(
        version=2,
        packet_type=0x11,
        sender_id=alice,
        recipient_id=dave,
        timestamp=t0 + 1,
        payload=b"loop-dm",
        signature=None,
        ttl=7,
        route=[bob, charlie, bob],
        is_rsr=False,
        wire_payload=None,
    )
    dec_loop = bob_relay.evaluate_relay(loop_pkt, 12, t0 + 30, 0.0)
    assert isinstance(dec_loop, core.RelayDecision.DROP)
    assert dec_loop.reason == core.DropReason.ROUTE_LOOP_DETECTED

    assert core.protocol_is_timestamp_within_standard_skew(t0, t0 + 120_000)
    assert not core.protocol_is_timestamp_within_standard_skew(t0, t0 + 120_001)
    assert core.protocol_adaptive_relay_probability(2, 120) == 0.40
    assert core.protocol_compute_relay_ttl(0x02, 1, False, 2) is None
    assert core.protocol_compute_relay_ttl(0x02, 255, False, 6) == 4
    assert core.protocol_compute_relay_ttl(0x10, 7, True, 50) == 6

    # 3. GossipSyncEngine: full sync diff + RSR validation + targeted fragment resync
    sync_a = core.GossipSyncEngine.with_defaults(alice)
    sync_b = core.GossipSyncEngine.with_defaults(bob)
    assert core.protocol_default_sync_config().gcs_max_bytes == 400
    assert core.protocol_is_gossip_syncable_type(0x02)
    assert not core.protocol_is_gossip_syncable_type(0x11)

    ann_pkt = core.BitchatPacket(
        version=1,
        packet_type=0x01,
        sender_id=alice,
        recipient_id=None,
        timestamp=t0,
        payload=b"ann-payload",
        signature=None,
        ttl=5,
        route=None,
        is_rsr=False,
        wire_payload=None,
    )
    msg1 = core.BitchatPacket(
        version=1,
        packet_type=0x02,
        sender_id=alice,
        recipient_id=None,
        timestamp=t0 + 100,
        payload=b"msg-1",
        signature=None,
        ttl=5,
        route=None,
        is_rsr=False,
        wire_payload=None,
    )
    msg2 = core.BitchatPacket(
        version=1,
        packet_type=0x02,
        sender_id=alice,
        recipient_id=None,
        timestamp=t0 + 200,
        payload=b"msg-2",
        signature=None,
        ttl=5,
        route=None,
        is_rsr=False,
        wire_payload=None,
    )
    assert sync_a.on_public_packet_seen(ann_pkt)
    assert sync_a.on_public_packet_seen(msg1)
    assert sync_a.on_public_packet_seen(msg2)
    assert sync_b.on_public_packet_seen(msg1)

    # Also archive a 3-fragment public file stream on A, only fragment 0 on B
    stream_id = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
    raw_frags = core.split_frame_into_fragments(b"X" * 700, 0x22, stream_id, 250)
    assert len(raw_frags) == 3
    for i, f in enumerate(raw_frags):
        fpkt = core.BitchatPacket(
            version=1,
            packet_type=0x20,
            sender_id=alice,
            recipient_id=None,
            timestamp=t0 + 300 + i,
            payload=core.encode_fragment_payload(f),
            signature=None,
            ttl=5,
            route=None,
            is_rsr=False,
            wire_payload=None,
        )
        assert sync_a.on_public_packet_seen(fpkt)
        if i == 0:
            assert sync_b.on_public_packet_seen(fpkt)

    # Legacy types=None defaults strictly to PUBLIC_MESSAGES (Announce | Message)
    legacy_req_pkt = sync_b.build_sync_request(alice, None, None, t0 + 1_000)
    assert legacy_req_pkt.ttl == 0
    legacy_served = sync_a.handle_sync_request(
        bob, core.decode_request_sync(legacy_req_pkt.payload), t0 + 1_010
    )
    assert len(legacy_served) == 2
    assert legacy_served[0].packet_type == 0x01
    assert legacy_served[1].packet_type == 0x02

    # Requesting ANNOUNCE (0x01) | MESSAGE (0x02) | FRAGMENT (0x20) = 0x23 returns all 4 missing packets
    req_pkt = sync_b.build_sync_request(alice, 0x23, None, t0 + 1_500)
    assert req_pkt.ttl == 0
    served = sync_a.handle_sync_request(bob, core.decode_request_sync(req_pkt.payload), t0 + 1_510)
    # Expect ann_pkt, msg2, and fragments 1 & 2 (4 missing packets)
    assert len(served) == 4
    assert served[0].packet_type == 0x01
    for s in served:
        assert s.is_rsr is True
        assert s.ttl == 0
        orig_type = (
            core.decode_fragment_payload(s.payload).original_type
            if s.packet_type == 0x20
            else None
        )
        assert (
            sync_b.validate_rsr(alice, s, orig_type, t0 + 1_520)
            == core.RsrValidation.ACCEPTED
        )

    # Unsolicited responder, non-RSR packet, & disallowed type rejected
    assert (
        sync_b.validate_rsr(charlie, msg2, None, t0 + 1_520)
        == core.RsrValidation.UNSOLICITED
    )
    assert (
        sync_b.validate_rsr(alice, msg2, None, t0 + 1_520)
        == core.RsrValidation.UNSOLICITED
    )
    assert (
        sync_b.validate_rsr(alice, dm_pkt, None, t0 + 1_520)
        == core.RsrValidation.DISALLOWED_TYPE
    )

    # Targeted fragment resync (types=FRAGMENT=0x20) skips invalid fragment IDs and returns [1, 2]
    frag_req_pkt = sync_b.build_sync_request(
        alice, 0x20, [stream_id, b"\x01\x02"], t0 + 2_000
    )
    frag_served = sync_a.handle_sync_request(
        bob, core.decode_request_sync(frag_req_pkt.payload), t0 + 2_010
    )
    assert [core.decode_fragment_payload(p.payload).index for p in frag_served] == [1, 2]

    # 4. MessageRouter: BLE -> 4s failover -> Nostr -> OK -> receipt + courier & TTL expiry
    router = core.MessageRouter.with_defaults()
    ble_and_nostr = [
        core.PeerReachability(
            transport=core.TransportKind.BLE_MESH,
            connected=True,
            reachable=True,
            prompt=True,
            secure=True,
        ),
        core.PeerReachability(
            transport=core.TransportKind.NOSTR,
            connected=False,
            reachable=True,
            prompt=True,
            secure=True,
        ),
    ]
    assert (
        core.protocol_select_receipt_transport(ble_and_nostr, True)
        == core.TransportKind.BLE_MESH
    )
    # Plain text >255B rejected on ALL transports; structured media marker accepted on Nostr only
    assert not core.protocol_allows_extended_encoding_over_nostr("a" * 1000)
    assert not core.protocol_transport_can_carry_content(
        core.TransportKind.NOSTR, "a" * 1000
    )
    media_marker = "[bitchat-media:v1:" + ("a" * 981) + "]"
    assert core.protocol_allows_extended_encoding_over_nostr(media_marker)
    assert core.protocol_transport_can_carry_content(
        core.TransportKind.NOSTR, media_marker
    )
    assert not core.protocol_transport_can_carry_content(
        core.TransportKind.BLE_MESH, media_marker
    )

    router.update_peer_reachability("bob-key", ble_and_nostr, t0)
    cmds = router.send_private("bob-key", "m-1", "hello over router", t0)
    assert len(cmds) == 1
    assert isinstance(cmds[0], core.RouterCommand.SEND_VIA_TRANSPORT)
    assert cmds[0].transport == core.TransportKind.BLE_MESH
    assert router.pending_count() == 1

    # 4s failover -> Nostr
    failover = router.tick(t0 + 4_000)
    assert len(failover) == 1
    assert isinstance(failover[0], core.RouterCommand.SEND_VIA_TRANSPORT)
    assert failover[0].transport == core.TransportKind.NOSTR

    # Nostr OK marks SENT and suppresses courier fallback
    sent_cmds = router.on_transport_sent(
        "bob-key", "m-1", core.TransportKind.NOSTR, "npub1bob"
    )
    assert sent_cmds == [
        core.RouterCommand.UPDATE_STATUS(
            peer_key="bob-key", message_id="m-1", state=core.DeliveryState.SENT
        )
    ]
    assert router.tick(t0 + 20_000) == []

    # Read receipt retires outbox
    rcpt = router.on_receipt("bob-key", "m-1", True)
    assert rcpt == [
        core.RouterCommand.UPDATE_STATUS(
            peer_key="bob-key", message_id="m-1", state=core.DeliveryState.READ
        )
    ]
    assert router.pending_count() == 0

    # Offline peer -> Courier deposit -> TTL expiry after 24h
    offline_cmds = router.send_private("offline-peer", "m-2", "store-and-forward", t0)
    assert len(offline_cmds) == 1
    assert isinstance(offline_cmds[0], core.RouterCommand.DEPOSIT_TO_COURIER)
    assert offline_cmds[0].via_bridge is False

    ttl_cmds = router.tick(t0 + 86_400_001)
    assert ttl_cmds == [
        core.RouterCommand.DROP_MESSAGE(
            peer_key="offline-peer",
            message_id="m-2",
            reason=core.FailureReason.TTL_EXPIRED,
        )
    ]

    # Oversized message rejected with typed ProtocolError.ContentTooLarge
    try:
        router.send_private("bob-key", "m-huge", "x" * 16_001, t0)
        raise AssertionError("expected ProtocolError.ContentTooLarge")
    except core.ProtocolError.ContentTooLarge:
        pass

    # Standalone legacy v2 encrypt/decrypt and X25519 public-key validation across FFI
    alice_nostr = core.nostr_generate_keypair()
    bob_nostr = core.nostr_generate_keypair()
    ct_v2 = core.nostr_encrypt_legacy_v2(
        "legacy-v2-ffi-roundtrip",
        bytes.fromhex(alice_nostr.private_key_hex),
        bytes.fromhex(bob_nostr.public_key_hex),
    )
    assert ct_v2.startswith("v2:")
    pt_v2 = core.nostr_decrypt_legacy_v2(
        ct_v2,
        bytes.fromhex(bob_nostr.private_key_hex),
        bytes.fromhex(alice_nostr.public_key_hex),
    )
    assert pt_v2 == "legacy-v2-ffi-roundtrip"

    x_kp = core.crypto_generate_x25519_keypair()
    assert core.crypto_validate_x25519_public_key(x_kp.public_key) is True
    assert core.crypto_validate_x25519_public_key(b"\x00" * 32) is False
    assert core.crypto_validate_x25519_public_key(b"\xff" * 32) is False
    assert core.crypto_validate_x25519_public_key(b"\x01" * 31) is False


def test_ios_feature_stacks_1_1_through_1_7_across_ffi():
    import hashlib

    # ------------------------------------------------------------------
    # 1.3 Bulletin Board (wire, Ed25519 signatures, urgency TTL, BoardStore)
    # ------------------------------------------------------------------
    ed_kp = core.crypto_generate_ed25519_keypair()
    post_id_hex = "a1" * 16
    now_ms = 1_764_460_800_000
    signed_post = json.loads(
        core.board_wire_op_json(
            "sign_post",
            json.dumps(
                {
                    "post_id_hex": post_id_hex,
                    "geohash": "9q8yy",
                    "content": "Emergency water station open at Civic Center",
                    "author_nickname": "alice",
                    "created_at_ms": now_ms,
                    "expires_at_ms": now_ms + 3_600_000,
                    "is_urgent": True,
                    "signing_private_key_hex": ed_kp.private_key.hex(),
                }
            ),
        )
    )
    post_wire = bytes.fromhex(signed_post["wire_hex"])
    assert core.board_wire_urgent_flag(post_wire) is True

    verified = json.loads(
        core.board_wire_op_json(
            "decode_verify", json.dumps({"wire_hex": signed_post["wire_hex"]})
        )
    )
    assert verified["kind"] == "post"
    assert verified["geohash"] == "9q8yy"
    assert verified["is_urgent"] is True

    # Urgent BoardPost (0x23) receives Announce TTL headroom at medium peer degree (3..=5)
    ttl_normal = core.protocol_compute_relay_ttl_with_urgency(0x23, 7, False, False, 4)
    ttl_urgent = core.protocol_compute_relay_ttl_with_urgency(0x23, 7, False, True, 4)
    assert ttl_normal == 5 and ttl_urgent == 6

    board_pkt = core.encode_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x23,
            sender_id=b"\x33" * 8,
            recipient_id=None,
            timestamp=now_ms,
            payload=post_wire,
            signature=None,
            ttl=7,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )
    board_store = core.BoardStore()
    r1 = json.loads(
        board_store.command_json(
            json.dumps(
                {
                    "op": "ingest_raw_packet",
                    "raw_packet_hex": board_pkt.hex(),
                    "now_ms": now_ms + 1_000,
                }
            )
        )
    )
    assert r1 == {"ok": True, "result": "accepted"}
    r_dup = json.loads(
        board_store.command_json(
            json.dumps(
                {
                    "op": "ingest_raw_packet",
                    "raw_packet_hex": board_pkt.hex(),
                    "now_ms": now_ms + 2_000,
                }
            )
        )
    )
    assert r_dup == {"ok": True, "result": "duplicate"}
    active = json.loads(
        board_store.command_json(
            json.dumps(
                {"op": "active_posts", "geohash": "9q8yy", "now_ms": now_ms + 2_000}
            )
        )
    )
    assert len(active["posts"]) == 1
    assert active["posts"][0]["post_id_hex"] == post_id_hex

    tomb = json.loads(
        core.board_wire_op_json(
            "sign_tombstone",
            json.dumps(
                {
                    "post_id_hex": post_id_hex,
                    "deleted_at_ms": now_ms + 3_000,
                    "signing_private_key_hex": ed_kp.private_key.hex(),
                }
            ),
        )
    )
    tomb_pkt = core.encode_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x23,
            sender_id=b"\x33" * 8,
            recipient_id=None,
            timestamp=now_ms + 3_000,
            payload=bytes.fromhex(tomb["wire_hex"]),
            signature=None,
            ttl=7,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )
    r_tomb = json.loads(
        board_store.command_json(
            json.dumps(
                {
                    "op": "ingest_raw_packet",
                    "raw_packet_hex": tomb_pkt.hex(),
                    "now_ms": now_ms + 3_500,
                }
            )
        )
    )
    assert r_tomb == {"ok": True, "result": "accepted"}
    after_del = json.loads(
        board_store.command_json(
            json.dumps(
                {"op": "active_posts", "geohash": "9q8yy", "now_ms": now_ms + 4_000}
            )
        )
    )
    assert after_del["posts"] == []
    assert json.loads(board_store.command_json(json.dumps({"op": "wipe"})))["ok"] is True

    # ------------------------------------------------------------------
    # 1.4 Encrypted Identity Backup (RFC 7914 scrypt v2) & Device Linking
    # ------------------------------------------------------------------
    backup_plain = b'{"version":2,"nickname":"alice","seed":"deadbeef"}'
    sealed_backup = core.identity_seal_backup_v2(backup_plain, "correct horse battery staple")
    assert sealed_backup.startswith("bitchat-backup-v2:")
    assert core.identity_open_backup(sealed_backup, "correct horse battery staple") == backup_plain
    try:
        core.identity_open_backup(sealed_backup, "wrong passphrase here")
        raise AssertionError("expected CryptoError.DecryptionFailed")
    except core.CryptoError.DecryptionFailed:
        pass

    sec_res = json.loads(core.identity_device_link_op_json("generate_secret", "{}"))
    pairing_secret = sec_res["pairing_secret"]
    link_res = json.loads(
        core.identity_device_link_op_json(
            "seal_v2",
            json.dumps(
                {
                    "envelope_json": '{"device":"ipad"}',
                    "pairing_secret": pairing_secret,
                    "expires_at_epoch": 1_800_000_000,
                }
            ),
        )
    )
    opened_link = json.loads(
        core.identity_device_link_op_json(
            "open_v2",
            json.dumps(
                {
                    "link_url": link_res["link_url"],
                    "pairing_secret": pairing_secret,
                    "now_epoch": 1_799_999_900,
                }
            ),
        )
    )
    assert opened_link["envelope_json"] == '{"device":"ipad"}'

    linking = core.DeviceLinkingState()
    st1 = json.loads(
        linking.command_json(
            json.dumps(
                {
                    "op": "record",
                    "id": "dev-1",
                    "name": "iPad",
                    "platform": "iPadOS",
                    "linked_at_ms": now_ms,
                }
            )
        )
    )
    assert st1["has_linked_devices"] is True
    st2 = json.loads(linking.command_json(json.dumps({"op": "remove", "id": "dev-1"})))
    assert st2["has_linked_devices"] is False
    assert st2["implicit_relink_blocked"] is True
    # Explicit unlink blocks implicit relink
    st3 = json.loads(
        linking.command_json(
            json.dumps(
                {"op": "implicit", "id": "dev-2", "platform": "macOS", "now_ms": now_ms + 500}
            )
        )
    )
    assert st3["changed"] is False
    assert st3["has_linked_devices"] is False
    st4 = json.loads(linking.command_json(json.dumps({"op": "reset_for_panic"})))
    assert st4["implicit_relink_blocked"] is False

    # ------------------------------------------------------------------
    # 1.5 Zero-Knowledge Push Gateway & Inline Push Decryptor
    # ------------------------------------------------------------------
    alice_nostr = core.nostr_generate_keypair()
    bob_nostr = core.nostr_generate_keypair()
    now_secs = 1_764_460_800

    wake = json.loads(
        core.push_op_json(
            "blinded_wake_tag",
            json.dumps(
                {"nostr_privkey_hex": alice_nostr.private_key_hex, "unix_secs": now_secs}
            ),
        )
    )
    assert len(wake["wake_tag"]) == 64

    reg = json.loads(
        core.push_op_json(
            "register",
            json.dumps(
                {
                    "gateway_url": "https://push.bitchat.free",
                    "allow_onion": False,
                    "platform": "ios",
                    "device_token_hex": "deadbeef" * 8,
                    "bundle_id": "chat.bitchat",
                    "sandbox": False,
                    "silent_only": True,
                    "nostr_privkey_hex": alice_nostr.private_key_hex,
                    "now_secs": now_secs,
                }
            ),
        )
    )
    assert reg["url"] == "https://push.bitchat.free/v1/register"
    assert reg["authorization_header"].startswith("Nostr ")
    assert wake["wake_tag"] in reg["body_json"]

    # Panic revocation is fail-closed without Tor, enabled with Tor
    rev_no_tor = json.loads(
        core.push_op_json(
            "panic_revoke",
            json.dumps(
                {
                    "gateway_url": "https://push.bitchat.free",
                    "tor_enabled": False,
                    "device_token_hex": "deadbeef" * 8,
                    "nostr_privkey_hex": alice_nostr.private_key_hex,
                    "now_secs": now_secs,
                }
            ),
        )
    )
    assert rev_no_tor["suppressed"] is True
    rev_tor = json.loads(
        core.push_op_json(
            "panic_revoke",
            json.dumps(
                {
                    "gateway_url": "https://push.bitchat.free",
                    "tor_enabled": True,
                    "device_token_hex": "deadbeef" * 8,
                    "nostr_privkey_hex": alice_nostr.private_key_hex,
                    "now_secs": now_secs,
                }
            ),
        )
    )
    assert rev_tor["suppressed"] is False
    assert rev_tor["url"].endswith("/v1/unregister")

    # Lock-screen Cashu bearer token redaction
    prev = json.loads(
        core.push_op_json(
            "sanitize_preview",
            json.dumps({"raw": "Here is ecash: cashuBo2F0gaJhaUgAbcdef1234567890"}),
        )
    )
    assert prev["preview"] == "Cashu ecash"

    # Sealed NSE metadata round-trip
    sealed_meta = json.loads(
        core.push_op_json(
            "seal_metadata",
            json.dumps(
                {
                    "nostr_privkey_hex": alice_nostr.private_key_hex,
                    "nonce_hex": "0102030405060708090a0b0c",
                    "metadata": {
                        "peer_names": {bob_nostr.public_key_hex: "Bob"},
                        "peer_ids": {bob_nostr.public_key_hex: "peer-bob"},
                        "blocked_pubkeys": [],
                        "muted_pubkeys": [],
                        "ephemeral_pubkeys": [bob_nostr.public_key_hex],
                    },
                }
            ),
        )
    )
    opened_meta = json.loads(
        core.push_op_json(
            "open_metadata",
            json.dumps(
                {
                    "nostr_privkey_hex": alice_nostr.private_key_hex,
                    "sealed_hex": sealed_meta["sealed_hex"],
                }
            ),
        )
    )
    assert opened_meta["peer_names"][bob_nostr.public_key_hex] == "Bob"
    assert opened_meta["ephemeral_pubkeys"] == [bob_nostr.public_key_hex]

    # ------------------------------------------------------------------
    # 1.6 Nostr Social Layer & 1.7 Disappearing Messages / History Policy
    # ------------------------------------------------------------------
    prof_ev = core.social_and_history_op_json(
        "create_profile_metadata",
        json.dumps(
            {
                "metadata": {
                    "name": "alice",
                    "display_name": "Alice Mesh",
                    "about": "Off-grid",
                },
                "signing_privkey_hex": alice_nostr.private_key_hex,
                "created_at_secs": now_secs,
            }
        ),
    )
    parsed_prof = json.loads(
        core.social_and_history_op_json(
            "parse_profile_metadata", json.dumps({"event_json": prof_ev})
        )
    )
    assert parsed_prof["display_name"] == "Alice Mesh"

    note_ev_json = core.social_and_history_op_json(
        "create_public_text_note",
        json.dumps(
            {
                "content": "Hello home feed!",
                "signing_privkey_hex": alice_nostr.private_key_hex,
                "nickname": "alice",
                "created_at_secs": now_secs,
            }
        ),
    )
    note_id = json.loads(note_ev_json)["id"]

    home = core.HomeFeedSession()
    src_plan = json.loads(
        home.command_json(
            json.dumps(
                {
                    "op": "update_sources",
                    "bookmarks": ["9q8yy"],
                    "followed_pubkeys": [alice_nostr.public_key_hex],
                }
            )
        )
    )
    assert src_plan["ok"] is True
    assert alice_nostr.public_key_hex in src_plan["default_relay_authors"]
    assert (
        json.loads(
            home.command_json(
                json.dumps(
                    {
                        "op": "ingest_following_event",
                        "event_json": note_ev_json,
                        "now_secs": now_secs + 10,
                    }
                )
            )
        )["ok"]
        is True
    )
    rebuilt = json.loads(
        home.command_json(json.dumps({"op": "rebuild_items", "now_secs": now_secs + 10}))
    )
    assert len(rebuilt["items"]) == 1
    assert rebuilt["items"][0]["id"] == note_id
    assert rebuilt["items"][0]["is_from_followed_author"] is True
    home.command_json(json.dumps({"op": "mark_deleted", "event_id": note_id}))
    rebuilt2 = json.loads(
        home.command_json(json.dumps({"op": "rebuild_items", "now_secs": now_secs + 20}))
    )
    assert rebuilt2["items"] == []

    # 1.7 Disappearing Messages & Fail-Closed History Policy
    hp = core.HistoryPolicyState()
    hp.command_json(json.dumps({"op": "set_load_state", "in_flight": True, "unavailable": False}))
    assert (
        json.loads(
            hp.command_json(json.dumps({"op": "requires_memory_only_media", "peer_id": "p1"}))
        )["requires_memory_only_media"]
        is True
    )
    hp.command_json(json.dumps({"op": "set_load_state", "in_flight": False, "unavailable": False}))
    assert (
        json.loads(
            hp.command_json(json.dumps({"op": "requires_memory_only_media", "peer_id": "p1"}))
        )["requires_memory_only_media"]
        is False
    )
    t_res = json.loads(
        hp.command_json(json.dumps({"op": "set_timer", "peer_id": "p1", "timer_code": 3}))
    )
    assert t_res["became_ephemeral"] is True
    assert (
        json.loads(
            hp.command_json(json.dumps({"op": "requires_memory_only_media", "peer_id": "p1"}))
        )["requires_memory_only_media"]
        is True
    )
    # Thread-isolated tombstones for geohash DMs
    hp.command_json(
        json.dumps(
            {
                "op": "record_deleted",
                "peer_id": "nostr_geo_9q8yy_1122334455667788",
                "message_id": "msg-42",
                "deleted_at_secs": now_secs,
            }
        )
    )
    assert (
        json.loads(
            hp.command_json(
                json.dumps(
                    {
                        "op": "is_deleted",
                        "message_id": "msg-42",
                        "peer_id": "nostr_geo_9q8yy_1122334455667788",
                        "timestamp_secs": now_secs + 1,
                    }
                )
            )
        )["deleted"]
        is True
    )
    assert (
        json.loads(
            hp.command_json(
                json.dumps(
                    {
                        "op": "is_deleted",
                        "message_id": "msg-42",
                        "peer_id": "nostr_geo_9q8yz_1122334455667788",
                        "timestamp_secs": now_secs + 1,
                    }
                )
            )
        )["deleted"]
        is False
    )
    # Snapshot reconciliation merges stricter timer lattice (hours24 > days7)
    disk_snap = json.dumps({"version": 1, "timers_by_peer_id": {"p1": "days7"}})
    live_snap = json.dumps({"version": 1, "timers_by_peer_id": {"p1": "hours24"}})
    rec = json.loads(
        core.social_and_history_op_json(
            "reconcile_history_snapshots",
            json.dumps({"disk_json": disk_snap, "live_json": live_snap, "now_secs": now_secs}),
        )
    )
    assert rec["snapshot"]["timers_by_peer_id"]["p1"] == "hours24"

    # ------------------------------------------------------------------
    # 1.2 Tri-Band Radio (UWB Proximity, Wi-Fi Bulk AEAD, LoRa Fabric)
    # ------------------------------------------------------------------
    assert core.triband_effective_capabilities(True, True, True, True, True, False) != 0
    assert core.triband_effective_capabilities(True, True, True, True, True, True) == 0

    sas_a = json.loads(
        core.triband_op_json(
            "uwb_sas",
            json.dumps(
                {
                    "local_fingerprint": "aa" * 32,
                    "remote_fingerprint": "bb" * 32,
                    "local_nonce_hex": "11" * 16,
                    "remote_nonce_hex": "22" * 16,
                    "local_token_hex": "33" * 8,
                    "remote_token_hex": "44" * 8,
                }
            ),
        )
    )["sas_code"]
    sas_b = json.loads(
        core.triband_op_json(
            "uwb_sas",
            json.dumps(
                {
                    "local_fingerprint": "bb" * 32,
                    "remote_fingerprint": "aa" * 32,
                    "local_nonce_hex": "22" * 16,
                    "remote_nonce_hex": "11" * 16,
                    "local_token_hex": "44" * 8,
                    "remote_token_hex": "33" * 8,
                }
            ),
        )
    )["sas_code"]
    assert len(sas_a) == 7 and sas_a[3] == " " and sas_a == sas_b

    bulk_payload = b"Tri-Band Wi-Fi bulk payload data" * 16
    bulk_key = "55" * 32
    bulk_sha = hashlib.sha256(bulk_payload).hexdigest()
    auth_proof = json.loads(
        core.triband_op_json(
            "wifi_bulk_auth_proof",
            json.dumps(
                {
                    "transfer_key_hex": bulk_key,
                    "transfer_id": "xfer-1",
                    "service_token": "tok-1",
                }
            ),
        )
    )
    assert len(auth_proof["proof_hex"]) == 64
    sealed_bulk = json.loads(
        core.triband_op_json(
            "wifi_bulk_seal",
            json.dumps(
                {
                    "payload_hex": bulk_payload.hex(),
                    "transfer_key_hex": bulk_key,
                    "transfer_id": "xfer-1",
                    "payload_sha256_hex": bulk_sha,
                    "chunk_size": 128,
                }
            ),
        )
    )
    opened_bulk = json.loads(
        core.triband_op_json(
            "wifi_bulk_open",
            json.dumps(
                {
                    "stream_hex": sealed_bulk["stream_hex"],
                    "transfer_key_hex": bulk_key,
                    "transfer_id": "xfer-1",
                    "expected_sha256_hex": bulk_sha,
                    "expected_size": len(bulk_payload),
                }
            ),
        )
    )
    assert bytes.fromhex(opened_bulk["payload_hex"]) == bulk_payload

    kiss = json.loads(
        core.triband_op_json(
            "lora_kiss_encode", json.dumps({"payload_hex": "c0db0102", "command": 0})
        )
    )
    assert kiss["frame_hex"].startswith("c0") and kiss["frame_hex"].endswith("c0")
    mesh_enc = json.loads(
        core.triband_op_json(
            "lora_meshtastic_encode",
            json.dumps(
                {"payload_hex": "deadbeef", "packet_id": 7, "channel": 0, "hop_limit": 3}
            ),
        )
    )
    # ToRadio wraps MeshPacket in field 1 (0x0A); FromRadio wraps MeshPacket in field 2 (0x12)
    to_radio_bytes = bytes.fromhex(mesh_enc["frame_hex"])
    assert to_radio_bytes[0] == 0x0A
    from_radio_bytes = bytes([0x12]) + to_radio_bytes[1:]
    mesh_dec = json.loads(
        core.triband_op_json(
            "lora_meshtastic_decode", json.dumps({"frame_hex": from_radio_bytes.hex()})
        )
    )
    assert mesh_dec["payload_hex"] == "deadbeef"

    uwb = core.UwbProximitySession()
    uwb.command_json(
        json.dumps(
            {
                "op": "begin",
                "peer_id": "peer-uwb",
                "remote_fingerprint": "bb" * 32,
                "local_nonce_hex": "11" * 16,
            }
        )
    )
    assert (
        json.loads(
            uwb.command_json(
                json.dumps(
                    {
                        "op": "accepts_reply",
                        "peer_id": "peer-uwb",
                        "reply_nonce_hex": "11" * 16,
                    }
                )
            )
        )["accepted"]
        is True
    )
    assert (
        json.loads(
            uwb.command_json(
                json.dumps(
                    {"op": "token_exchanged", "peer_id": "peer-uwb", "sas_code": sas_a}
                )
            )
        )["ok"]
        is True
    )
    for step in range(3):
        d = json.loads(
            uwb.command_json(
                json.dumps(
                    {
                        "op": "distance",
                        "peer_id": "peer-uwb",
                        "distance_meters": 0.25,
                        "now_ms": now_ms + step * 500,
                    }
                )
            )
        )
    assert d["state"] == "ready_to_confirm" and d["sas_code"] == sas_a
    conf = json.loads(uwb.command_json(json.dumps({"op": "confirm_sas", "sas_code": sas_a})))
    assert conf["ok"] is True and conf["verified_fingerprint"] == "bb" * 32

    lora_tx = core.LoRaRelayEngine(0, 0)
    lora_rx = core.LoRaRelayEngine(0, 0)
    # Non-allowlisted Announce (0x01) is rejected; Message (0x02) is admitted and TTL-clamped <= 3
    ann_pkt = core.encode_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x01,
            sender_id=b"\x44" * 8,
            recipient_id=None,
            timestamp=now_ms,
            payload=b"\x01\x05alice",
            signature=None,
            ttl=7,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )
    assert (
        json.loads(
            lora_tx.command_json(
                json.dumps(
                    {"op": "enqueue", "raw_packet_hex": ann_pkt.hex(), "now_ms": now_ms}
                )
            )
        )["ok"]
        is False
    )
    msg_pkt = core.encode_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x02,
            sender_id=b"\x44" * 8,
            recipient_id=None,
            timestamp=now_ms,
            payload=b"Emergency LoRa relay message",
            signature=None,
            ttl=7,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )
    assert (
        json.loads(
            lora_tx.command_json(
                json.dumps(
                    {"op": "enqueue", "raw_packet_hex": msg_pkt.hex(), "now_ms": now_ms}
                )
            )
        )["ok"]
        is True
    )
    drained = json.loads(
        lora_tx.command_json(json.dumps({"op": "drain", "now_ms": now_ms + 100}))
    )
    assert len(drained["chunks_hex"]) >= 1
    reassembled_hex = None
    for chunk_hex in drained["chunks_hex"]:
        ing = json.loads(
            lora_rx.command_json(
                json.dumps(
                    {
                        "op": "ingest_chunk",
                        "chunk_hex": chunk_hex,
                        "now_ms": now_ms + 200,
                    }
                )
            )
        )
        if ing["ok"]:
            reassembled_hex = ing["raw_packet_hex"]
    assert reassembled_hex is not None
    rx_lora_pkt = core.decode_packet(bytes.fromhex(reassembled_hex))
    assert rx_lora_pkt.ttl <= 3

    # ------------------------------------------------------------------
    # 1.1 Cashu Pocket Wallet (BDHKE, DLEQ, V4 CBOR, Swap/Checkstate, State)
    # ------------------------------------------------------------------
    mint_sk = "00" * 31 + "01"
    mint_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    keyset_id = "00ad268c4d1f5826"
    draft = json.loads(
        core.cashu_wallet_op_json(
            "blind", json.dumps({"amount": 8, "keyset_id": keyset_id})
        )
    )
    c_blind = json.loads(
        core.cashu_wallet_op_json(
            "sign",
            json.dumps(
                {"B_": draft["blinded_message"]["B_"], "mint_privkey_hex": mint_sk}
            ),
        )
    )["C_"]
    dleq = json.loads(
        core.cashu_wallet_op_json(
            "create_dleq",
            json.dumps(
                {
                    "B_": draft["blinded_message"]["B_"],
                    "C_": c_blind,
                    "mint_privkey_hex": mint_sk,
                }
            ),
        )
    )
    proof = json.loads(
        core.cashu_wallet_op_json(
            "unblind_verified",
            json.dumps(
                {
                    "draft": draft,
                    "blind_signature": {
                        "amount": 8,
                        "id": keyset_id,
                        "C_": c_blind,
                        "dleq": dleq,
                    },
                    "mint_pubkey_hex": mint_pk,
                }
            ),
        )
    )
    assert (
        json.loads(
            core.cashu_wallet_op_json(
                "verify_dleq",
                json.dumps(
                    {
                        "secret": proof["secret"],
                        "C": proof["C"],
                        "dleq": proof["dleq"],
                        "mint_pubkey_hex": mint_pk,
                    }
                ),
            )
        )["valid"]
        is True
    )
    v4_tok = json.loads(
        core.cashu_wallet_op_json(
            "encode_v4",
            json.dumps(
                {
                    "token": {
                        "mint_url": "https://mint.example.com",
                        "unit": "sat",
                        "proofs": [proof],
                    }
                }
            ),
        )
    )["token"]
    assert v4_tok.startswith("cashuB")
    dec_toks = json.loads(
        core.cashu_wallet_op_json("decode_full", json.dumps({"raw": v4_tok}))
    )
    assert len(dec_toks) == 1 and dec_toks[0]["proofs"][0]["amount"] == 8

    # NUT-03 swap strips DLEQ & blinding factor r; NUT-07 checkstate conflict fails closed to PENDING
    swap_body = core.cashu_wallet_op_json(
        "encode_swap",
        json.dumps({"inputs": [proof], "outputs": [draft["blinded_message"]]}),
    )
    assert '"dleq"' not in swap_body
    y_hex = json.loads(
        core.cashu_wallet_op_json("secret_y", json.dumps({"secret": proof["secret"]}))
    )["Y"]
    conflict_states = json.loads(
        core.cashu_wallet_op_json(
            "parse_checkstate",
            json.dumps(
                {
                    "requested_ys": [y_hex],
                    "body": json.dumps(
                        {
                            "states": [
                                {"Y": y_hex, "state": "UNSPENT"},
                                {"Y": y_hex, "state": "SPENT"},
                            ]
                        }
                    ),
                }
            ),
        )
    )
    assert conflict_states[y_hex] == "PENDING"

    val_mint = json.loads(
        core.cashu_wallet_op_json(
            "validate_mint_url",
            json.dumps({"url": "https://mint.example.com/", "tor_enabled": False}),
        )
    )
    assert val_mint["mint_url"] == "https://mint.example.com"

    wallet = core.CashuWalletState()
    snap = {
        "version": 1,
        "proofs": [
            {
                "id": "p8",
                "mint_url": "https://mint.example.com",
                "unit": "sat",
                "proof": {
                    "id": keyset_id,
                    "amount": 8,
                    "secret": proof["secret"],
                    "C": proof["C"],
                },
                "status": "unspent",
                "received_at_secs": now_secs,
                "offline_dleq_verified": True,
            },
            {
                "id": "p4",
                "mint_url": "https://mint.example.com",
                "unit": "sat",
                "proof": {"id": keyset_id, "amount": 4, "secret": "s4", "C": mint_pk},
                "status": "unspent",
                "received_at_secs": now_secs,
                "offline_dleq_verified": False,
            },
            {
                "id": "p2",
                "mint_url": "https://mint.example.com",
                "unit": "sat",
                "proof": {"id": keyset_id, "amount": 2, "secret": "s2", "C": mint_pk},
                "status": "unspent",
                "received_at_secs": now_secs,
                "offline_dleq_verified": False,
            },
        ],
        "transactions": [
            {
                "id": "tx1",
                "direction": "received",
                "state": "confirmed",
                "amount": 14,
                "unit": "sat",
                "mint_url": "https://mint.example.com",
                "peer_label": "Alice",
                "timestamp_secs": now_secs,
                "proof_ids": ["p8", "p4", "p2"],
            }
        ],
        "cached_keysets": {},
        "trusted_mints": ["https://mint.example.com"],
        "pending_swaps": [],
        "claimed_input_proof_ids": [],
    }
    assert (
        json.loads(
            wallet.command_json(
                json.dumps({"op": "load_snapshot", "snapshot_json": json.dumps(snap)})
            )
        )["ok"]
        is True
    )
    assert (
        json.loads(
            wallet.command_json(json.dumps({"op": "spendable_balance", "unit": "sat"}))
        )["balance"]
        == 14
    )
    sel = json.loads(
        wallet.command_json(
            json.dumps({"op": "select_mint_for_send", "amount": 10, "unit": "sat"})
        )
    )
    assert sel["ok"] is True
    assert sel["supports_offline_exact"] is True
    assert sorted(sel["selected_proof_ids"]) == ["p2", "p8"]
    # Stealth scrub wipes tx metadata while preserving ecash balance
    wallet.command_json(json.dumps({"op": "scrub_for_stealth"}))
    assert (
        json.loads(
            wallet.command_json(json.dumps({"op": "spendable_balance", "unit": "sat"}))
        )["balance"]
        == 14
    )
    exported = json.loads(
        json.loads(wallet.command_json(json.dumps({"op": "export_snapshot"})))["snapshot_json"]
    )
    assert exported["transactions"] == []
    # Panic wipe destroys proofs
    wallet.command_json(json.dumps({"op": "wipe"}))
    assert (
        json.loads(
            wallet.command_json(json.dumps({"op": "spendable_balance", "unit": "sat"}))
        )["balance"]
        == 0
    )


def test_prekey_backup_and_pending_bundles_across_ffi():
    t0 = 1_767_225_600_000

    def run(coordinator, op, **args):
        return json.loads(coordinator.command_json(op, json.dumps({**args, "now_ms": t0})))

    owner = core.crypto_generate_x25519_keypair()
    signer = core.crypto_generate_ed25519_keypair()
    impostor = core.crypto_generate_ed25519_keypair()
    device = core.CourierPrekeyCoordinator()
    assert run(device, "local_prekey_replenish")["unconsumed"] == 8

    # A backup restores the same private keys on another device.
    snapshot = run(device, "local_prekey_export")["snapshot_json"]
    restored = core.CourierPrekeyCoordinator()
    assert run(restored, "local_prekey_import", snapshot_json=snapshot)["unconsumed"] == 8
    key_ids = [r["id"] for r in json.loads(snapshot)["records"]]
    for key_id in key_ids:
        first = run(device, "local_prekey_private_key_for", id=key_id)
        assert first["private_key_hex"] is not None
        assert first == run(restored, "local_prekey_private_key_for", id=key_id)
    try:
        run(restored, "local_prekey_import", snapshot_json="{}")
        raise AssertionError("an invalid snapshot was imported")
    except core.CryptoError:
        pass
    assert run(restored, "local_prekey_replenish")["unconsumed"] == 8

    # A forged bundle queued after the genuine one does not displace it.
    def signed_by(keypair):
        return run(
            device,
            "local_prekey_sign_bundle",
            noise_static_public_key_hex=owner.public_key.hex(),
            ed25519_seed_hex=keypair.private_key.hex(),
        )["bundle_hex"]

    peer = core.CourierPrekeyCoordinator()
    for keypair in (signer, impostor):
        assert run(peer, "remote_prekey_pending_push", bundle_hex=signed_by(keypair))["queued"]
    authenticated = dict(
        noise_static_public_key_hex=owner.public_key.hex(),
        signing_public_key_hex=signer.public_key.hex(),
    )
    assert run(peer, "remote_prekey_owner_authenticated", **authenticated)["outcome"] == "stored"
    assigned = run(
        peer,
        "remote_prekey_assign",
        message_id="m1",
        recipient_noise_key_hex=owner.public_key.hex(),
    )
    assert assigned["id"] in key_ids
    again = run(peer, "remote_prekey_owner_authenticated", **authenticated)
    assert again == {**again, "invalidated": False, "outcome": None}
    authenticated["signing_public_key_hex"] = impostor.public_key.hex()
    assert run(peer, "remote_prekey_owner_authenticated", **authenticated)["invalidated"]


def test_ios_parity_courier_prekeys_ble_and_utilities_across_ffi():
    t0 = 1_750_000_000_000

    # 1. Stateless ios_parity_op_json (Section 3 drifts + Courier/Prekey Noise_X + Section 4 utilities)
    mtu_v1 = json.loads(
        core.ios_parity_op_json(
            "fragment_chunk_size_mtu",
            json.dumps({"mtu": 200, "has_recipient": False, "route_hops": None}),
        )
    )["chunk_size"]
    mtu_v1_rec = json.loads(
        core.ios_parity_op_json(
            "fragment_chunk_size_mtu",
            json.dumps({"mtu": 200, "has_recipient": True, "route_hops": None}),
        )
    )["chunk_size"]
    mtu_v2_routed = json.loads(
        core.ios_parity_op_json(
            "fragment_chunk_size_mtu",
            json.dumps({"mtu": 200, "has_recipient": True, "route_hops": 2}),
        )
    )["chunk_size"]
    assert mtu_v1 == 149 and mtu_v1_rec == 141 and mtu_v2_routed == 122

    norm_slot = json.loads(
        core.ios_parity_op_json(
            "noise_normalize_slot_key",
            json.dumps({"peer_id": "noise:" + "ab" * 32}),
        )
    )["slot_key"]
    assert len(norm_slot) == 16

    assert (
        json.loads(
            core.ios_parity_op_json("custom_relay_scheme", json.dumps({"raw": "abc123.onion"}))
        )["scheme"]
        == "ws"
    )
    assert (
        json.loads(
            core.ios_parity_op_json("custom_relay_scheme", json.dumps({"raw": "relay.damus.io"}))
        )["scheme"]
        == "wss"
    )

    drop_filter = json.loads(
        core.ios_parity_op_json(
            "nostr_filter_named",
            json.dumps(
                {
                    "filter": "courier_drops",
                    "recipient_tags_hex": ["aa" * 16],
                    "since": 1_750_000_000,
                    "limit": 25,
                }
            ),
        )
    )
    assert drop_filter["kinds"] == [1401] and drop_filter["#x"] == ["aa" * 16]

    # Courier v1 & Prekey v2 Noise_X roundtrips
    alice = core.crypto_generate_x25519_keypair()
    bob = core.crypto_generate_x25519_keypair()
    bob_prekey = core.crypto_generate_x25519_keypair()
    c_sealed = json.loads(
        core.ios_parity_op_json(
            "courier_seal_v1",
            json.dumps(
                {
                    "sender_private_key_hex": alice.private_key.hex(),
                    "recipient_static_key_hex": bob.public_key.hex(),
                    "plaintext_hex": b"hello courier v1".hex(),
                }
            ),
        )
    )["ciphertext_hex"]
    c_opened = json.loads(
        core.ios_parity_op_json(
            "courier_open_v1",
            json.dumps(
                {
                    "recipient_private_key_hex": bob.private_key.hex(),
                    "ciphertext_hex": c_sealed,
                }
            ),
        )
    )
    assert bytes.fromhex(c_opened["plaintext_hex"]) == b"hello courier v1"
    assert c_opened["sender_static_key_hex"] == alice.public_key.hex()

    prologue_hex = json.loads(
        core.ios_parity_op_json(
            "prekey_prologue",
            json.dumps({"prekey_id": 7, "recipient_static_key_hex": bob.public_key.hex()}),
        )
    )["prologue_hex"]
    assert len(bytes.fromhex(prologue_hex)) == 53

    pk_sealed = json.loads(
        core.ios_parity_op_json(
            "prekey_seal_v2",
            json.dumps(
                {
                    "sender_private_key_hex": alice.private_key.hex(),
                    "recipient_prekey_public_key_hex": bob_prekey.public_key.hex(),
                    "recipient_static_key_hex": bob.public_key.hex(),
                    "prekey_id": 7,
                    "plaintext_hex": b"hello prekey v2".hex(),
                }
            ),
        )
    )["ciphertext_hex"]
    pk_opened = json.loads(
        core.ios_parity_op_json(
            "prekey_open_v2",
            json.dumps(
                {
                    "recipient_prekey_private_key_hex": bob_prekey.private_key.hex(),
                    "recipient_static_key_hex": bob.public_key.hex(),
                    "prekey_id": 7,
                    "ciphertext_hex": pk_sealed,
                }
            ),
        )
    )
    assert bytes.fromhex(pk_opened["plaintext_hex"]) == b"hello prekey v2"
    assert pk_opened["sender_static_key_hex"] == alice.public_key.hex()

    dedup_key = json.loads(
        core.ios_parity_op_json(
            "bridge_drop_dedup_key",
            json.dumps({"message_id": "msg-42", "recipient_static_key_hex": bob.public_key.hex()}),
        )
    )["dedup_key"]
    assert dedup_key.startswith("v2:")

    # Section 4 utilities: UnifiedPeerId, SealedEnvelope + AAD fallback, XChaCha20, Blossom cache key,
    # extended commands, Lightning tokens, anti-spoof action emotes, silent cross-identity block
    parsed_grp = json.loads(
        core.ios_parity_op_json("peer_id_parse", json.dumps({"raw": "group_" + "11" * 16}))
    )
    assert parsed_grp["prefix"] == "group_" and parsed_grp["is_group"] is True

    env_key = "33" * 32
    env_magic = b"BCENV1".hex()
    env_legacy = json.loads(
        core.ios_parity_op_json(
            "sealed_envelope_seal",
            json.dumps(
                {
                    "magic_hex": env_magic,
                    "key_hex": env_key,
                    "aad_hex": "",
                    "plaintext_hex": b"at-rest secret".hex(),
                }
            ),
        )
    )["blob_hex"]
    env_open = json.loads(
        core.ios_parity_op_json(
            "sealed_envelope_open",
            json.dumps(
                {
                    "magic_hex": env_magic,
                    "key_hex": env_key,
                    "aad_hex": b"migrated-aad".hex(),
                    "blob_hex": env_legacy,
                    "fallback_to_empty_aad": True,
                }
            ),
        )
    )
    assert bytes.fromhex(env_open["plaintext_hex"]) == b"at-rest secret"

    xblob = json.loads(
        core.ios_parity_op_json(
            "xchacha20_seal",
            json.dumps(
                {
                    "key_hex": env_key,
                    "aad_hex": b"hdr".hex(),
                    "plaintext_hex": b"xchacha payload".hex(),
                }
            ),
        )
    )["blob_hex"]
    xopen = json.loads(
        core.ios_parity_op_json(
            "xchacha20_open",
            json.dumps({"key_hex": env_key, "aad_hex": b"hdr".hex(), "blob_hex": xblob}),
        )
    )
    assert bytes.fromhex(xopen["plaintext_hex"]) == b"xchacha payload"

    fn_a = json.loads(
        core.ios_parity_op_json(
            "blossom_cache_filename",
            json.dumps(
                {
                    "sha256_hex": "aa" * 32,
                    "url_or_path": "https://blossom.example/blob",
                    "key_hex": "11" * 32,
                    "extension": "jpg",
                }
            ),
        )
    )["filename"]
    fn_b = json.loads(
        core.ios_parity_op_json(
            "blossom_cache_filename",
            json.dumps(
                {
                    "sha256_hex": "aa" * 32,
                    "url_or_path": "https://blossom.example/blob",
                    "key_hex": "22" * 32,
                    "extension": "jpg",
                }
            ),
        )
    )["filename"]
    assert fn_a != fn_b and fn_a.endswith(".jpg")

    pay_cmd = json.loads(
        core.ios_parity_op_json(
            "parse_extended_command", json.dumps({"raw": "/pay 500 coffee public"})
        )
    )
    assert (
        pay_cmd["kind"] == "pay"
        and pay_cmd["pay_mode"] == "pocket_wallet"
        and pay_cmd["amount_sats"] == 500
        and pay_cmd["public_confirmed"] is True
    )
    ping_cmd = json.loads(
        core.ios_parity_op_json("parse_extended_command", json.dumps({"raw": "/ping @alice"}))
    )
    assert ping_cmd["kind"] == "ping" and ping_cmd["target"] == "alice"

    ln_toks = json.loads(
        core.ios_parity_op_json(
            "extract_lightning_tokens",
            json.dumps(
                {
                    "text": "Tip me lnbc10u1p0qpzry9x8gf2tvdw0s3jn54khce6mua7l or lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhwm30d3h82unvwqhhw6r0"
                }
            ),
        )
    )["tokens"]
    assert len(ln_toks) == 2

    emote = json.loads(
        core.ios_parity_op_json(
            "parse_action_emote",
            json.dumps({"content": "* alice hugs bob *", "is_private": False}),
        )
    )
    assert emote["matched"] is True and emote["kind"] == "hug" and emote["actor"] == "alice"
    assert (
        json.loads(
            core.ios_parity_op_json(
                "is_valid_action_name", json.dumps({"token": "bad\u202ename", "max_chars": 32})
            )
        )["valid"]
        is False
    )

    block_plan = json.loads(
        core.ios_parity_op_json(
            "plan_silent_block",
            json.dumps(
                {
                    "fingerprint": "aa" * 32,
                    "nickname": "Mallory",
                    "associated_nostr_pubkeys": ["11" * 32, "22" * 32],
                }
            ),
        )
    )
    assert block_plan["send_unfavorited_notification"] is False
    safe_unblock = json.loads(
        core.ios_parity_op_json(
            "safe_unblock_nostr",
            json.dumps(
                {"candidates": ["11" * 32, "22" * 32], "still_blocked": ["22" * 32]}
            ),
        )
    )["safe_pubkeys"]
    assert safe_unblock == ["11" * 32]

    # 2. Stateful CourierPrekeyCoordinator
    cpc = core.CourierPrekeyCoordinator()
    rec_tag = "cc" * 16
    dep_res = json.loads(
        cpc.command_json(
            "courier_deposit",
            json.dumps(
                {
                    "recipient_tag_hex": rec_tag,
                    "expiry_ms": t0 + 3_600_000,
                    "ciphertext_hex": c_sealed,
                    "copies": 8,
                    "depositor_key_hex": alice.public_key.hex(),
                    "tier": "favorite",
                    "now_ms": t0,
                }
            ),
        )
    )
    assert dep_res["outcome"] == "accepted" and dep_res["len"] == 1

    spray = json.loads(
        cpc.command_json(
            "courier_plan_spray",
            json.dumps(
                {
                    "peer_key_hex": "44" * 32,
                    "peer_candidate_tags_hex": ["dd" * 16],
                    "now_ms": t0 + 1_000,
                }
            ),
        )
    )["offers"]
    assert len(spray) == 1 and spray[0]["offered_copies"] == 4
    assert (
        json.loads(
            cpc.command_json(
                "courier_commit_spray",
                json.dumps(
                    {
                        "ciphertext_hash_hex": spray[0]["ciphertext_hash_hex"],
                        "peer_key_hex": "44" * 32,
                        "sent_copies": 4,
                    }
                ),
            )
        )["committed"]
        is True
    )

    handover = json.loads(
        cpc.command_json(
            "courier_plan_direct_handover",
            json.dumps({"candidate_tags_hex": [rec_tag], "now_ms": t0 + 2_000}),
        )
    )["items"]
    assert len(handover) == 1
    assert (
        json.loads(
            cpc.command_json(
                "courier_commit_direct_handover",
                json.dumps(
                    {
                        "ciphertext_hash_hex": handover[0]["ciphertext_hash_hex"],
                        "retain_prekey_copy": False,
                        "now_ms": t0 + 2_001,
                    }
                ),
            )
        )["len"]
        == 0
    )

    # Bridge drop enqueue + inbound preflight + dedup
    enq = json.loads(
        cpc.command_json(
            "bridge_enqueue_drop",
            json.dumps(
                {
                    "message_id": "br-1",
                    "recipient_static_key_hex": bob.public_key.hex(),
                    "recipient_tag_hex": rec_tag,
                    "expiry_ms": t0 + 3_600_000,
                    "ciphertext_hex": c_sealed,
                    "copies": 1,
                    "now_ms": t0,
                }
            ),
        )
    )
    assert enq["outcome"] == "enqueued" and enq["pending"] == 1

    def bridge(op, **args):
        return json.loads(cpc.command_json(op, json.dumps({"now_ms": t0 + 1, **args})))

    drop = bridge("bridge_begin_next_drop")["drop"]
    assert drop["message_id"] == "br-1" and drop["recipient_tag_hex"] == rec_tag
    assert bridge("bridge_begin_next_drop")["drop"] is None
    assert bridge("bridge_finish_drop", drop=drop, result="retry")["finished"] is True
    assert bridge("bridge_release_held_drops")["released"] == 1
    again = bridge("bridge_begin_next_drop")["drop"]
    assert again["envelope_hex"] == drop["envelope_hex"] and again["token"] != drop["token"]
    assert bridge("bridge_finish_drop", drop=drop, result="published")["finished"] is False
    assert bridge("bridge_finish_drop", drop=again, result="published")["finished"] is True

    # Local + Remote Prekeys lifecycle across FFI
    bob_ed = core.crypto_generate_ed25519_keypair()
    rep = json.loads(cpc.command_json("local_prekey_replenish", json.dumps({"now_ms": t0})))
    assert rep["replenished"] is True and rep["unconsumed"] == 8
    signed_bundle = json.loads(
        cpc.command_json(
            "local_prekey_sign_bundle",
            json.dumps(
                {
                    "noise_static_public_key_hex": bob.public_key.hex(),
                    "ed25519_seed_hex": bob_ed.private_key.hex(),
                }
            ),
        )
    )
    assert signed_bundle["prekey_count"] == 8
    stored = json.loads(
        cpc.command_json(
            "remote_prekey_store_verified",
            json.dumps(
                {
                    "bundle_hex": signed_bundle["bundle_hex"],
                    "signing_public_key_hex": bob_ed.public_key.hex(),
                    "now_ms": t0 + 500,
                }
            ),
        )
    )
    assert stored["outcome"] == "stored"
    assigned_1 = json.loads(
        cpc.command_json(
            "remote_prekey_assign",
            json.dumps(
                {
                    "message_id": "m-pk-1",
                    "recipient_noise_key_hex": bob.public_key.hex(),
                    "now_ms": t0 + 600,
                }
            ),
        )
    )
    assigned_1_again = json.loads(
        cpc.command_json(
            "remote_prekey_assign",
            json.dumps(
                {
                    "message_id": "m-pk-1",
                    "recipient_noise_key_hex": bob.public_key.hex(),
                    "now_ms": t0 + 700,
                }
            ),
        )
    )
    assert assigned_1["id"] == assigned_1_again["id"] and assigned_1["id"] is not None
    assert (
        json.loads(
            cpc.command_json(
                "local_prekey_mark_consumed",
                json.dumps({"id": assigned_1["id"], "now_ms": t0 + 800}),
            )
        )["consumed"]
        is True
    )
    # Still decryptable during 48h grace window
    assert (
        json.loads(
            cpc.command_json(
                "local_prekey_private_key_for",
                json.dumps({"id": assigned_1["id"], "now_ms": t0 + 900}),
            )
        )["private_key_hex"]
        is not None
    )
    cpc.command_json("wipe_all", json.dumps({}))

    # 3. Stateful BleTransportPolicyEngine
    ble = core.BleTransportPolicyEngine()
    sample_pkt = core.encode_packet(
        core.BitchatPacket(
            version=1,
            packet_type=0x02,
            sender_id=b"\x11" * 8,
            recipient_id=None,
            timestamp=t0,
            payload=b"streamed ble frame",
            signature=None,
            ttl=5,
            route=None,
            is_rsr=False,
            wire_payload=None,
        ),
        False,
    )
    half = len(sample_pkt) // 2
    r1 = json.loads(
        ble.command_json(
            "stream_append_chunk",
            json.dumps({"chunk_hex": sample_pkt[:half].hex(), "now_ms": t0}),
        )
    )
    assert r1["frames_hex"] == [] and r1["buffered_len"] == half
    r2 = json.loads(
        ble.command_json(
            "stream_append_chunk",
            json.dumps({"chunk_hex": sample_pkt[half:].hex(), "now_ms": t0 + 50}),
        )
    )
    assert r2["frames_hex"] == [sample_pkt.hex()]

    ble.command_json(
        "ping_record_probe",
        json.dumps({"nonce_hex": "0102030405060708", "peer_id": "peer-a", "now_ms": t0}),
    )
    assert (
        json.loads(
            ble.command_json(
                "ping_match_pong",
                json.dumps(
                    {"nonce_hex": "0102030405060708", "peer_id": "peer-a", "now_ms": t0 + 42}
                ),
            )
        )["rtt_ms"]
        == 42
    )
    assert (
        json.loads(
            ble.command_json(
                "transfer_submit",
                json.dumps(
                    {
                        "job_id": 1,
                        "content_key": "k1",
                        "audience_kind": "broadcast",
                    }
                ),
            )
        )["outcome"]
        == "start_now"
    )
    assert (
        json.loads(
            ble.command_json(
                "transfer_submit",
                json.dumps(
                    {
                        "job_id": 2,
                        "content_key": "k1",
                        "audience_kind": "broadcast",
                    }
                ),
            )
        )["outcome"]
        == "deduplicated"
    )
    ble.command_json(
        "relay_schedule",
        json.dumps({"id": "lo", "priority": "low", "due_at_ms": t0 + 10, "payload_hex": "aa"}),
    )
    ble.command_json(
        "relay_schedule",
        json.dumps({"id": "hi", "priority": "high", "due_at_ms": t0 + 10, "payload_hex": "bb"}),
    )
    assert json.loads(
        ble.command_json("relay_drain_due", json.dumps({"now_ms": t0 + 20}))
    )["ids"] == ["hi", "lo"]

    assert (
        json.loads(
            ble.command_json(
                "media_receipt_record",
                json.dumps({"message_id": "img-bad", "relative_path": "../evil.jpg", "now_ms": t0}),
            )
        )["recorded"]
        is False
    )
    assert (
        json.loads(
            ble.command_json(
                "media_receipt_record",
                json.dumps(
                    {
                        "message_id": "img-1",
                        "relative_path": "images/incoming/a.jpg",
                        "now_ms": t0,
                    }
                ),
            )
        )["recorded"]
        is True
    )
    assert (
        json.loads(
            ble.command_json("media_receipt_lookup", json.dumps({"message_id": "img-1"}))
        )["status"]
        == "accepted"
    )
    ble.command_json(
        "media_receipt_mark_deleted",
        json.dumps(
            {
                "message_id": "img-1",
                "paths": ["images/incoming/a.jpg"],
                "now_ms": t0 + 100,
            }
        ),
    )
    assert (
        json.loads(
            ble.command_json("media_receipt_lookup", json.dumps({"message_id": "img-1"}))
        )["status"]
        == "tombstoned"
    )

    # 4. Stateful UtilitiesStateStore + NoiseSessionManager iOS quarantine mode
    util = core.UtilitiesStateStore()
    add1 = json.loads(
        util.command_json("custom_relay_add", json.dumps({"url": "abcdef1234567890.onion"}))
    )
    assert add1["ok"] is True and add1["url"].startswith("ws://")
    add_dup = json.loads(
        util.command_json("custom_relay_add", json.dumps({"url": "abcdef1234567890.onion"}))
    )
    assert add_dup["ok"] is False and add_dup["error"] == "already_present"

    nk_a = core.nostr_generate_keypair()
    nk_b = core.nostr_generate_keypair()
    sk1 = json.loads(
        util.command_json(
            "shared_key_get_or_derive",
            json.dumps(
                {
                    "private_key_hex": nk_a.private_key_hex,
                    "peer_pubkey_hex": nk_b.public_key_hex,
                }
            ),
        )
    )
    cleared = json.loads(util.command_json("shared_key_clear", json.dumps({})))
    assert cleared["generation"] == sk1["generation"] + 1

    util.command_json(
        "geo_activity_record",
        json.dumps({"geohash": "9q8yy", "author_pubkey": nk_a.public_key_hex, "now_ms": t0}),
    )
    assert (
        json.loads(
            util.command_json(
                "geo_activity_most_active",
                json.dumps({"candidates": ["9q8yy", "u4pru"], "now_ms": t0 + 1000}),
            )
        )["geohash"]
        == "9q8yy"
    )
    util.command_json("panic_reset", json.dumps({}))

    # NoiseSessionManager iOS quarantine mode flag exposed over FFI
    nsm = core.NoiseSessionManager(
        alice.private_key, core.short_peer_id_bytes(alice.public_key).hex()
    )
    nsm.set_ios_quarantine_mode(True)


if __name__ == "__main__":
    test_golden_vectors_across_real_ffi()
    test_stateful_fragment_reassembler_and_gcs_sync_e2e_across_ffi()
    test_nostr_slice3_fixtures_and_e2e_across_ffi()
    test_crypto_slice4_noise_xx_replay_binding_and_ed25519_across_ffi()
    test_protocol_slice5_routing_sync_and_router_across_ffi()
    test_ios_feature_stacks_1_1_through_1_7_across_ffi()
    test_ios_parity_courier_prekeys_ble_and_utilities_across_ffi()
    test_prekey_backup_and_pending_bundles_across_ffi()
    print(f"OK: all standalone FFI E2E tests passed against bitchat_core v{core.core_version()}")
