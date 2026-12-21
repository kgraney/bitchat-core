import Foundation

@main
enum SwiftFfiSmokeTest {
    static func main() throws {
        // 1. Core metadata & Wire round-trip (Slices 1–2)
        let version = coreVersion()
        precondition(!version.isEmpty, "coreVersion must not be empty")

        let aliceId = Data(repeating: 0x01, count: 8)
        let bobId = Data(repeating: 0x02, count: 8)
        let pkt = BitchatPacket(
            version: 2,
            packetType: 0x11,
            senderId: aliceId,
            recipientId: bobId,
            timestamp: 1_764_460_800_000,
            payload: Data("hello swift ffi".utf8),
            signature: nil,
            ttl: 7,
            route: nil,
            isRsr: false,
            wirePayload: nil
        )
        let encoded = try encodePacket(packet: pkt, padding: true)
        let decoded = try decodePacket(data: encoded)
        precondition(decoded.payload == pkt.payload, "wire payload mismatch")
        precondition(decoded.ttl == 7, "ttl mismatch")

        // 2. Nostr NIP-17 private message round-trip (Slice 3)
        let aliceNostr = try nostrGenerateKeypair()
        let bobNostr = try nostrGenerateKeypair()
        let wrap = try nostrCreatePrivateMessage(
            content: "hello nostr swift",
            recipientPubkeyHex: bobNostr.publicKeyHex,
            senderPrivateKeyHex: aliceNostr.privateKeyHex,
            format: .nip44V2,
            nowUnixSecs: 1_764_460_800
        )
        let dec = try nostrDecryptPrivateMessage(
            giftWrap: wrap,
            recipientPrivateKeyHex: bobNostr.privateKeyHex
        )
        precondition(dec.content == "hello nostr swift", "nostr plaintext mismatch")
        precondition(dec.senderPubkey == aliceNostr.publicKeyHex, "nostr sender mismatch")

        // 3. Noise XX handshake + transport encryption with peer-ID binding (Slice 4)
        let aNoise = try cryptoGenerateX25519Keypair()
        let bNoise = try cryptoGenerateX25519Keypair()
        let aPeerId = shortPeerIdBytes(publicKey: aNoise.publicKey)
        let bPeerId = shortPeerIdBytes(publicKey: bNoise.publicKey)
        let t0: UInt64 = 1_764_460_800_000

        let aSess = try NoiseSession.newXx(
            role: .initiator,
            localStaticPrivateKey: aNoise.privateKey,
            expectedRemotePeerId: bPeerId,
            nowMs: t0
        )
        let bSess = try NoiseSession.newXx(
            role: .responder,
            localStaticPrivateKey: bNoise.privateKey,
            expectedRemotePeerId: aPeerId,
            nowMs: t0
        )
        let m1 = try aSess.startHandshake(nowMs: t0)
        let m2 = try bSess.processHandshakeMessage(message: m1, nowMs: t0 + 1)!
        let m3 = try aSess.processHandshakeMessage(message: m2, nowMs: t0 + 2)!
        let m4 = try bSess.processHandshakeMessage(message: m3, nowMs: t0 + 3)
        precondition(m4 == nil, "XX should finish after msg 3")
        precondition(aSess.isEstablished() && bSess.isEstablished(), "sessions must be established")

        let ct = try aSess.encrypt(plaintext: Data("secret swift".utf8), nowMs: t0 + 10)
        let pt = try bSess.decrypt(ciphertext: ct, nowMs: t0 + 11)
        precondition(pt == Data("secret swift".utf8), "noise plaintext mismatch")

        // 4. Protocol MessageRouter failover (Slice 5)
        let router = MessageRouter.withDefaults()
        _ = router.updatePeerReachability(
            peerKey: "bob",
            reachability: [
                PeerReachability(transport: .bleMesh, connected: true, reachable: true, prompt: true, secure: true),
                PeerReachability(transport: .nostr, connected: false, reachable: true, prompt: true, secure: true),
            ],
            nowMs: t0
        )
        let initial = try router.sendPrivate(peerKey: "bob", messageId: "sw-1", content: "hi", nowMs: t0)
        precondition(initial.count == 1, "expected 1 initial send command")
        let failover = router.tick(nowMs: t0 + 4_000)
        precondition(failover.count == 1, "expected 1 failover command")
        precondition(router.pendingCount() == 1, "expected 1 pending message")

        print("OK: Swift 6 strict-concurrency FFI E2E passed against bitchat_core v\(version)")
    }
}
