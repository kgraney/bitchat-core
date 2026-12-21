@file:JvmName("E2eFfiKotlin")

package com.bitchat.core

fun main() {
    // 1. Core metadata & Wire round-trip (Slices 1–2)
    val version = coreVersion()
    check(version.isNotEmpty()) { "coreVersion must not be empty" }

    val aliceId = ByteArray(8) { 0x01 }
    val bobId = ByteArray(8) { 0x02 }
    val payload = "hello kotlin ffi".toByteArray(Charsets.UTF_8)
    val pkt = BitchatPacket(
        version = 2u,
        packetType = 0x11u,
        senderId = aliceId,
        recipientId = bobId,
        timestamp = 1_764_460_800_000uL,
        payload = payload,
        signature = null,
        ttl = 7u,
        route = null,
        isRsr = false,
        wirePayload = null
    )
    val encoded = encodePacket(pkt, true)
    val decoded = decodePacket(encoded)
    check(decoded.payload.contentEquals(payload)) { "wire payload mismatch" }
    check(decoded.ttl == 7u.toUByte()) { "ttl mismatch" }

    // 2. Nostr NIP-17 private message round-trip (Slice 3)
    val aliceNostr = nostrGenerateKeypair()
    val bobNostr = nostrGenerateKeypair()
    val wrap = nostrCreatePrivateMessage(
        content = "hello nostr kotlin",
        recipientPubkeyHex = bobNostr.publicKeyHex,
        senderPrivateKeyHex = aliceNostr.privateKeyHex,
        format = EnvelopeFormat.NIP44_V2,
        nowUnixSecs = 1_764_460_800L
    )
    val dec = nostrDecryptPrivateMessage(wrap, bobNostr.privateKeyHex)
    check(dec.content == "hello nostr kotlin") { "nostr plaintext mismatch" }
    check(dec.senderPubkey == aliceNostr.publicKeyHex) { "nostr sender mismatch" }

    // 3. Noise XX handshake + transport encryption with peer-ID binding (Slice 4)
    val aNoise = cryptoGenerateX25519Keypair()
    val bNoise = cryptoGenerateX25519Keypair()
    val aPeerId = shortPeerIdBytes(aNoise.publicKey)
    val bPeerId = shortPeerIdBytes(bNoise.publicKey)
    val t0 = 1_764_460_800_000uL

    NoiseSession.newXx(NoiseRole.INITIATOR, aNoise.privateKey, bPeerId, t0).use { aSess ->
        NoiseSession.newXx(NoiseRole.RESPONDER, bNoise.privateKey, aPeerId, t0).use { bSess ->
            val m1 = aSess.startHandshake(t0)
            val m2 = requireNotNull(bSess.processHandshakeMessage(m1, t0 + 1uL))
            val m3 = requireNotNull(aSess.processHandshakeMessage(m2, t0 + 2uL))
            val m4 = bSess.processHandshakeMessage(m3, t0 + 3uL)
            check(m4 == null) { "XX should finish after msg 3" }
            check(aSess.isEstablished() && bSess.isEstablished()) { "sessions must be established" }

            val ct = aSess.encrypt("secret kotlin".toByteArray(), t0 + 10uL)
            val pt = bSess.decrypt(ct, t0 + 11uL)
            check(pt.decodeToString() == "secret kotlin") { "noise plaintext mismatch" }
        }
    }

    // 4. Protocol MessageRouter failover (Slice 5)
    MessageRouter.withDefaults().use { router ->
        router.updatePeerReachability(
            peerKey = "bob",
            reachability = listOf(
                PeerReachability(TransportKind.BLE_MESH, connected = true, reachable = true, prompt = true, secure = true),
                PeerReachability(TransportKind.NOSTR, connected = false, reachable = true, prompt = true, secure = true)
            ),
            nowMs = t0
        )
        val initial = router.sendPrivate("bob", "kt-1", "hi", t0)
        check(initial.size == 1 && (initial[0] as RouterCommand.SendViaTransport).transport == TransportKind.BLE_MESH)
        val failover = router.tick(t0 + 4_000uL)
        check(failover.size == 1 && (failover[0] as RouterCommand.SendViaTransport).transport == TransportKind.NOSTR)
        check(router.pendingCount() == 1uL)
    }

    println("OK: Kotlin/JVM FFI E2E passed against bitchat_core v$version")
}
