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
        assert victim.state() == core.NoiseSessionState.UNINITIALIZED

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


if __name__ == "__main__":
    test_golden_vectors_across_real_ffi()
    test_stateful_fragment_reassembler_and_gcs_sync_e2e_across_ffi()
    test_nostr_slice3_fixtures_and_e2e_across_ffi()
    test_crypto_slice4_noise_xx_replay_binding_and_ed25519_across_ffi()
    test_protocol_slice5_routing_sync_and_router_across_ffi()
    print(f"OK: all standalone FFI E2E tests passed against bitchat_core v{core.core_version()}")
