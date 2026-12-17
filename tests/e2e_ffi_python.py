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

    # Error propagation across FFI boundary
    try:
        core.decode_packet(b"\x99" * 30)
        raise AssertionError("expected WireError.InvalidVersion")
    except core.WireError.InvalidVersion as err:
        assert err.version == 0x99


if __name__ == "__main__":
    test_golden_vectors_across_real_ffi()
    test_stateful_fragment_reassembler_and_gcs_sync_e2e_across_ffi()
    print(f"OK: all standalone FFI E2E tests passed against bitchat_core v{core.core_version()}")
