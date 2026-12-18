import Foundation
import Testing
import X448Decaf

private let scalarLMinus2Hex =
    "f14458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarLMinus1Hex =
    "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarLHex =
    "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarLPlus1Hex =
    "f44458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarPow446Hex =
    "00000000000000000000000000000000000000000000000000000000" +
    "00000000000000000000000000000000000000000000000000000040"
private let fieldPHex =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
    "feffffffffffffffffffffffffffffffffffffffffffffffffffffff"

// RFC 9496 Appendix B.1 generator multiples.
private let rfc9496B1Hex =
    "66666666666666666666666666666666666666666666666666666666" +
    "33333333333333333333333333333333333333333333333333333333"
private let rfc9496B2Hex =
    "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a" +
    "c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"
private let rfc9496B3Hex =
    "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7" +
    "f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"
private let rfc9496B5Hex =
    "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a" +
    "20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"
private let rfc9496B6Hex =
    "86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8" +
    "779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c"

// All 21 invalid RFC 9496 Appendix B.2 encodings.
private let rfc9496B2Invalid: [String] = [
    // Non-canonical field encodings (>= p).
    "8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "866d54bd4c4ff41a55d4eefdbeca73cbd653c7bd3135b383708ec0bdffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "4a380ccdab9c86364a89e77a464d64f9157538cfdfa686adc0d5ece4ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "f22d9d4c945dd44d11e0b1d3d3d358d959b4844d83b08c44e659d79fffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "8cdffc681aa99e9c818c8ef4c3808b58e86acdef1ab68c8477af185bffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0e1c12ac7b5920effbd044e897c57634e2d05b5c27f8fa3df8a086a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    // Negative field elements (LSB == 1).
    "15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795",
    "455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93",
    "810b1d8e8bf3a9c023294bbfd3d905a97531709bdc0f42390feedd7010f77e98686d400c9c86ed250ceecd9de0a18888ffecda0f4ea1c60d",
    "d3af9cc41be0e5de83c0c6273bedcb9351970110044a9a41c7b9b2267cdb9d7bf4dc9c2fdb8bed32878184604f1d9944305a8df4274ce301",
    "9312bcab09009e4330ff89c4bc1e9e000d863efc3c863d3b6c507a40fd2cdefde1bf0892b4b5ed9780b91ed1398fb4a7344c605aa5efda74",
    "53d11bce9e62a29d63ed82ae93761bdd76e38c21e2822d6ebee5eb1c5b8a03eaf9df749e2490eda9d8ac27d1f71150de93668074d18d1c3a",
    "697c1aed3cd8858515d4be8ac158b229fe184d79cb2b06e49210a6f3a7cd537bcd9bd390d96c4ab6a4406da5d93640726285370cfa95df80",
    // Non-square x^2.
    "58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0",
    "8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1",
    "982c0ec7f43d9f97c0a74b36db0abd9ca6bfb98123a90782787242c8a523cdc76df14a910d54471127e7662a1059201f902940cd39d57af5",
    "baa9ab82d07ca282b968a911a6c3728d74bf2fe258901925787f03ee4be7e3cb6684fd1bcfe5071a9a974ad249a4aaa8ca81264216c68574",
    "2ed9ffe2ded67a372b181ac524996402c42970629db03f5e8636cbaf6074b523d154a7a8c4472c4c353ab88cd6fec7da7780834cc5bd5242",
    "f063769e4241e76d815800e4933a3a144327a30ec40758ad3723a788388399f7b3f5d45b6351eb8eddefda7d5bff4ee920d338a8b89d8b63",
    "5a0104f1f55d152ceb68bc138182499891d90ee8f09b40038ccc1e07cb621fd462f781d045732a4f0bda73f0b2acf94355424ff0388d4b9c",
]

private func scalarFromU8(_ v: UInt8) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 56)
    out[0] = v
    return out
}

private func deterministicSeed(mulStep: Int, addBias: Int) -> [UInt8] {
    (0..<112).map { UInt8(truncatingIfNeeded: $0 * mulStep + addBias) }
}

private func deterministicScalarBytes(mulStep: Int, addBias: Int, msb: UInt8) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 56)
    for i in 0..<55 {
        out[i] = UInt8(truncatingIfNeeded: i * mulStep + addBias)
    }
    out[55] = msb
    return out
}

@Suite("X448Decaf ECDH, Reference Vectors, Decaf448 Interop, Tweaking, and Hygiene")
struct X448DecafTests {
    @Test("Re-exported Decaf448 type identity and dual-archive linking")
    func decaf448TypeIdentityAndDualLinking() throws {
        #expect(domainTag == "x448decaf-v1")
        #expect(sharedKeyLength == 32)
        #expect(SharedKey.byteCount == 32)
        #expect(secretKeyLength == 56)
        #expect(publicKeyLength == 56)
        #expect(tweakLength == 56)
        #expect(wideScalarLength == 112)
        #expect(scalarLength == 56)
        #expect(elementLength == 56)

        #expect(ObjectIdentifier(SecretKey.self) == ObjectIdentifier(Decaf448.SecretKey.self))
        #expect(ObjectIdentifier(PublicKey.self) == ObjectIdentifier(Decaf448.PublicKey.self))
        #expect(ObjectIdentifier(Tweak.self) == ObjectIdentifier(Decaf448.Tweak.self))
        #expect(ObjectIdentifier(Scalar.self) == ObjectIdentifier(Decaf448.Scalar.self))
        #expect(ObjectIdentifier(Element.self) == ObjectIdentifier(Decaf448.Element.self))
        #expect(ObjectIdentifier(Decaf448Error.self) == ObjectIdentifier(Decaf448.Decaf448Error.self))
        #expect(ObjectIdentifier(KeyPair.self) == ObjectIdentifier(Keypair.self))

        // Exercise symbols from both `libdecaf448.a` and `libx448decaf.a` side-by-side.
        let s2 = Scalar(2)
        let s3 = Scalar(3)
        let sk2 = try SecretKey(scalar: s2)
        let dkp2 = Decaf448.KeyPair(secretKey: sk2)
        let pk3 = try PublicKey(element: Element.generator * s3)
        #expect(pk3.hexString() == rfc9496B3Hex)

        let shared = try exchange(secretKey: sk2, peerPublicKey: pk3)
        #expect(shared == (try exchangeKeyPair(dkp2, peerPublicKey: pk3)))
        #expect(shared == (try dkp2.exchange(peerPublicKey: pk3)))

        let wrapped = KeyPair.fromDecaf(dkp2)
        #expect(wrapped == dkp2.x448KeyPair)
        #expect(wrapped.decafKeyPair == dkp2)
        #expect(wrapped.toDecaf() == dkp2)
        #expect(shared == (try wrapped.exchange(peerPublicKey: pk3)))

        var dkBuf = [UInt8](repeating: 0, count: 32)
        try deriveKeyPair(dkp2, peerPublicKey: pk3, into: &dkBuf)
        #expect(constantTimeEqual(dkBuf, shared.bytes))
        #expect(!constantTimeIsZero(dkBuf))
        #expect(try dkp2.deriveKey(peerPublicKey: pk3, length: 32) == dkBuf)

        let (lo, hi) = orderPublicKeys(dkp2.publicKey, pk3)
        #expect(lo == pk3 && hi == dkp2.publicKey)
        var sorted = [dkp2.publicKey, pk3]
        sortPublicKeys(&sorted)
        #expect(sorted == [pk3, dkp2.publicKey])

        #expect(shared.hexString() == "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9")
    }

    @Test("Deterministic reference vectors match Zig, C, Rust, and Python")
    func deterministicReferenceVectors() throws {
        let sk2 = try SecretKey(bytes: scalarFromU8(2))
        let sk3 = try SecretKey(bytes: scalarFromU8(3))
        let sk5 = try SecretKey(bytes: scalarFromU8(5))
        let pk2 = try PublicKey(hex: rfc9496B2Hex)
        let pk3 = try PublicKey(hex: rfc9496B3Hex)
        let pk5 = try PublicKey(hex: rfc9496B5Hex)
        let b6 = try decodeHex(rfc9496B6Hex, expectedByteLength: 56)

        #expect(sk2.publicKey == pk2)
        #expect(sk3.publicKey == pk3)
        #expect(sk5.publicKey == pk5)

        // Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
        let expectedV1 = try decodeHex(
            "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
            expectedByteLength: 32
        )
        let v1AB = try exchange(secretKey: sk2, peerPublicKey: pk3)
        let v1BA = try exchange(secretKey: sk3, peerPublicKey: pk2, context: Data())
        #expect(v1AB == v1BA)
        #expect(v1AB.bytes == expectedV1)
        #expect(v1AB.toBytes() == expectedV1)
        #expect(v1AB.bytes != Array(b6[0..<32]))
        #expect(try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 32) == expectedV1)

        // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32 (non-prefix independence).
        let ctx2 = Data("x448decaf-test-context".utf8)
        let expectedV2_64 = try decodeHex(
            "7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657" +
            "78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e",
            expectedByteLength: 64
        )
        let expectedV2_32 = try decodeHex(
            "18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7",
            expectedByteLength: 32
        )
        let out64AB = try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 64, context: ctx2)
        let out64BA = try deriveKey(secretKey: sk3, peerPublicKey: pk2, length: 64, context: Array(ctx2))
        #expect(out64AB == expectedV2_64)
        #expect(out64BA == expectedV2_64)

        let v2_32 = try exchange(secretKey: sk2, peerPublicKey: pk3, context: ctx2)
        #expect(v2_32.bytes == expectedV2_32)
        #expect(v2_32.bytes != Array(out64AB[0..<32]))

        // Vector 3 (Self-DH): sk = 3, peer_pk = B[3], ctx = "self-dh", out_len = 32.
        let expectedV3 = try decodeHex(
            "b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f",
            expectedByteLength: 32
        )
        let v3 = try exchange(secretKey: sk3, peerPublicKey: pk3, context: Data("self-dh".utf8))
        #expect(v3.bytes == expectedV3)

        // Vector 4 (Multi-block absorb & squeeze > 136B SHAKE256 rate):
        // sk_A = 3, sk_B = 5, 200B context `(i*37+11)&0xff`, out_len = 150.
        let ctx4: [UInt8] = (0..<200).map { UInt8(($0 * 37 + 11) & 0xff) }
        let expectedV4 = try decodeHex(
            "3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b" +
            "bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795" +
            "2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa" +
            "8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b" +
            "57f8002482b168893bf842e19502dfa415135e472229",
            expectedByteLength: 150
        )
        let out150AB = try deriveKey(secretKey: sk3, peerPublicKey: pk5, length: 150, context: ctx4)
        var out150BA = [UInt8](repeating: 0, count: 150)
        try deriveKey(secretKey: sk5, peerPublicKey: pk3, context: ctx4, into: &out150BA)
        #expect(out150AB == expectedV4)
        #expect(out150BA == expectedV4)

        // Output-length boundary vectors: 1B (`0x74`), 136B, 137B, 512B.
        #expect(try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 1) == [0x74])

        let expected136 = try decodeHex(
            "3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd" +
            "cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592" +
            "2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2" +
            "326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005" +
            "ad8cfcd338ecb279",
            expectedByteLength: 136
        )
        let expected137 = try decodeHex(
            "00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c" +
            "653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647" +
            "cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a" +
            "f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1" +
            "88bd86f408247857c",
            expectedByteLength: 137
        )
        let out136 = try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 136)
        let out137 = try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 137)
        #expect(out136 == expected136)
        #expect(out137 == expected137)
        #expect(out136 != Array(out137[0..<136]))

        var out512AB = try deriveKey(secretKey: sk2, peerPublicKey: pk3, length: 512, context: ctx2)
        var out512BA = [UInt8](repeating: 0, count: 512)
        try out512BA.withUnsafeMutableBytes { rawBuf in
            try deriveKey(secretKey: sk3, peerPublicKey: pk2, context: ctx2, into: rawBuf)
        }
        #expect(out512AB == out512BA)
        zeroize(&out512AB)
        x448decaf_zeroize(&out512BA)
        #expect(constantTimeIsZero(out512AB))
        #expect(constantTimeIsZero(out512BA))
    }

    @Test("Commutativity, KeyPair constructors, ContiguousBytes slices, and boundary scalars")
    func commutativityKeyPairAndBoundaries() throws {
        let seedA = deterministicSeed(mulStep: 43, addBias: 19)
        let seedB = deterministicSeed(mulStep: 71, addBias: 103)

        let kpA = try KeyPair.fromWideBytes(seedA)
        let kpB = try Keypair.fromBytesWide(Data(seedB))
        #expect(kpA != kpB)
        #expect(kpA.publicKey != kpB.publicKey)
        #expect(kpA == KeyPair(secretKey: kpA.secretKey))
        #expect(kpA == (try KeyPair(bytes: kpA.secretKey.bytes)))
        #expect(kpA == (try KeyPair(hex: kpA.secretKey.hexString())))

        // Exercise sliced ArraySlice<UInt8> and Data as ContiguousBytes context.
        let paddedCtx: [UInt8] = [0xAA, 0xBB] + Array("p2p-session".utf8) + [0xCC]
        let ctxSlice: ArraySlice<UInt8> = paddedCtx[2..<(paddedCtx.count - 1)]

        let statelessAB = try exchange(secretKey: kpA.secretKey, peerPublicKey: kpB.publicKey, context: ctxSlice)
        let statelessBA = try exchange(secretKey: kpB.secretKey, peerPublicKey: kpA.publicKey, context: Data("p2p-session".utf8))
        let methodAB = try kpA.exchange(peerPublicKey: kpB.publicKey, context: Array("p2p-session".utf8))
        let methodBA = try kpB.exchange(peerPublicKey: kpA.publicKey, context: ctxSlice)
        #expect(statelessAB == statelessBA)
        #expect(statelessAB == methodAB)
        #expect(statelessAB == methodBA)

        let dk96A = try kpA.deriveKey(peerPublicKey: kpB.publicKey, length: 96, context: ctxSlice)
        var dk96B = [UInt8](repeating: 0, count: 96)
        try kpB.deriveKey(peerPublicKey: kpA.publicKey, context: Data("p2p-session".utf8), into: &dk96B)
        var dk96Raw = [UInt8](repeating: 0, count: 96)
        try dk96Raw.withUnsafeMutableBytes { rawBuf in
            try kpA.deriveKey(peerPublicKey: kpB.publicKey, context: ctxSlice, into: rawBuf)
        }
        #expect(dk96A == dk96B)
        #expect(dk96A == dk96Raw)

        // Boundary scalars: (l - 1) and (l - 2).
        let kpLm1 = try KeyPair(hex: scalarLMinus1Hex)
        let kpLm2 = try KeyPair(hex: scalarLMinus2Hex)
        #expect(
            try kpLm1.exchange(peerPublicKey: kpLm2.publicKey, context: Data("boundary".utf8))
                == kpLm2.exchange(peerPublicKey: kpLm1.publicKey, context: Data("boundary".utf8))
        )
    }

    @Test("Homomorphic additive tweaking interoperates with ECDH")
    func homomorphicTweaking() throws {
        // 1. Anchored RFC 9496 vector check: sk = 1 + tweak 1 == 2, peer = B[3] -> Vector 1.
        let expectedV1 = try decodeHex(
            "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
            expectedByteLength: 32
        )
        let sk1 = try SecretKey(bytes: scalarFromU8(1))
        let pk1 = try PublicKey(hex: rfc9496B1Hex)
        let sk3 = try SecretKey(bytes: scalarFromU8(3))
        let pk3 = try PublicKey(hex: rfc9496B3Hex)
        let tOne = try Tweak(bytes: scalarFromU8(1))

        #expect(try exchange(secretKey: sk1.tweakAdd(tOne), peerPublicKey: pk3).bytes == expectedV1)
        #expect(try exchange(secretKey: sk3, peerPublicKey: pk1.tweakAdd(tOne)).bytes == expectedV1)

        // 2. Full 446-bit keys: single-sided and double-sided tweaking.
        let kpA = try KeyPair.fromWideBytes(deterministicSeed(mulStep: 31, addBias: 17))
        let kpB = try KeyPair.fromWideBytes(deterministicSeed(mulStep: 67, addBias: 211))
        let t1 = try Tweak(bytes: deterministicScalarBytes(mulStep: 47, addBias: 5, msb: 0x2d))
        let t2 = try Tweak(bytes: deterministicScalarBytes(mulStep: 83, addBias: 13, msb: 0x3a))

        let kpATw = try kpA.tweakAdd(t1)
        let kpBTw = try kpB.tweakAdd(t2)
        let pkATw = try kpA.publicKey.tweakAdd(t1)
        #expect(kpATw.secretKey == (try kpA.secretKey.tweakAdd(t1)))
        #expect(kpATw.publicKey == pkATw)

        let sAlice = try kpATw.exchange(peerPublicKey: kpB.publicKey, context: Data("tweaked-ecdh".utf8))
        let sBob = try kpB.exchange(peerPublicKey: pkATw, context: Data("tweaked-ecdh".utf8))
        #expect(sAlice == sBob)

        // Double-sided tweaking.
        #expect(
            try kpATw.exchange(peerPublicKey: kpBTw.publicKey, context: Data("both-tweaked".utf8))
                == kpBTw.exchange(peerPublicKey: kpATw.publicKey, context: Data("both-tweaked".utf8))
        )

        // Zero tweak is identity.
        #expect(try kpA.tweakAdd(.zero) == kpA)

        // Wrap-around modulo l: (l - 1) + 2 == 1 -> B[1].
        let kpLm1 = try KeyPair(hex: scalarLMinus1Hex)
        let tTwo = try Tweak(bytes: scalarFromU8(2))
        let kpWrapped = try kpLm1.tweakAdd(tTwo)
        #expect(kpWrapped.secretKey == sk1)
        #expect(kpWrapped.publicKey == pk1)
        #expect(
            try kpWrapped.exchange(peerPublicKey: pk3, context: Data("wrap".utf8))
                == exchange(secretKey: sk3, peerPublicKey: pk1, context: Data("wrap".utf8))
        )

        // Tweak cancellation (-sk mod l) throws `.decaf448(.invalidSecretKey)`.
        let cancelTweak = Tweak(scalar: -kpA.secretKey.toScalar())
        #expect(throws: X448DecafError.decaf448(.invalidSecretKey)) {
            _ = try kpA.tweakAdd(cancelTweak)
        }
    }

    @Test("Context separation, output-length validation, invalid keys, and RFC 9496 B.2 rejection")
    func contextSeparationAndValidationErrors() throws {
        let kpA = try KeyPair(bytes: deterministicScalarBytes(mulStep: 37, addBias: 13, msb: 0x2a))
        let kpB = try KeyPair(bytes: deterministicScalarBytes(mulStep: 59, addBias: 29, msb: 0x31))

        // Distinct contexts ("", "\0", 8 zero bytes, "ctx-a", "ctx-b") produce distinct keys.
        let contexts: [[UInt8]] = [
            [],
            [0x00],
            [UInt8](repeating: 0, count: 8),
            Array("ctx-a".utf8),
            Array("ctx-b".utf8),
        ]
        let derived = try contexts.map { try kpA.exchange(peerPublicKey: kpB.publicKey, context: $0) }
        for i in 0..<derived.count {
            for j in (i + 1)..<derived.count {
                #expect(derived[i] != derived[j])
            }
        }

        // Non-positive output lengths fail with `.invalidOutputLength`.
        for badLen in [0, -1, -1024] {
            #expect(throws: X448DecafError.invalidOutputLength) {
                _ = try deriveKey(secretKey: kpA.secretKey, peerPublicKey: kpB.publicKey, length: badLen)
            }
            #expect(throws: X448DecafError.invalidOutputLength) {
                _ = try kpA.deriveKey(peerPublicKey: kpB.publicKey, length: badLen)
            }
        }
        var emptyArr: [UInt8] = []
        #expect(throws: X448DecafError.invalidOutputLength) {
            try deriveKey(secretKey: kpA.secretKey, peerPublicKey: kpB.publicKey, into: &emptyArr)
        }
        #expect(emptyArr.isEmpty)
        #expect(throws: X448DecafError.invalidOutputLength) {
            try deriveKey(
                secretKey: kpA.secretKey,
                peerPublicKey: kpB.publicKey,
                into: UnsafeMutableRawBufferPointer(start: nil, count: 0)
            )
        }

        // Invalid secret keys rejected by KeyPair constructors.
        let invalidSks: [[UInt8]] = [
            [UInt8](repeating: 0, count: 56),
            try decodeHex(scalarLHex, expectedByteLength: 56),
            try decodeHex(scalarLPlus1Hex, expectedByteLength: 56),
            try decodeHex(scalarPow446Hex, expectedByteLength: 56),
            [UInt8](repeating: 0xFF, count: 56),
        ]
        for badSk in invalidSks {
            #expect(throws: X448DecafError.decaf448(.invalidSecretKey)) {
                _ = try KeyPair(bytes: badSk)
            }
        }
        #expect(throws: X448DecafError.decaf448(.invalidLength(expected: 56, actual: 55))) {
            _ = try KeyPair(bytes: [UInt8](repeating: 1, count: 55))
        }
        #expect(throws: X448DecafError.decaf448(.invalidLength(expected: 112, actual: 64))) {
            _ = try KeyPair.fromWideBytes([UInt8](repeating: 1, count: 64))
        }
        #expect(throws: X448DecafError.decaf448(.invalidHex)) {
            _ = try KeyPair(hex: "zz")
        }

        // Wide seeds reducing to 0 mod l rejected.
        #expect(throws: X448DecafError.decaf448(.invalidSecretKey)) {
            _ = try KeyPair.fromWideBytes([UInt8](repeating: 0, count: 112))
        }
        var lSeed = [UInt8](repeating: 0, count: 112)
        let lBytes = try decodeHex(scalarLHex, expectedByteLength: 56)
        lSeed.replaceSubrange(0..<56, with: lBytes)
        #expect(throws: X448DecafError.decaf448(.invalidSecretKey)) {
            _ = try KeyPair.fromWideBytes(lSeed)
        }

        // Invalid public keys (identity, p, 0xFF..FF, and all 21 RFC 9496 Appendix B.2 vectors).
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try PublicKey(bytes: [UInt8](repeating: 0, count: 56))
        }
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try PublicKey(hex: fieldPHex)
        }
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try PublicKey(bytes: [UInt8](repeating: 0xFF, count: 56))
        }
        for badHex in rfc9496B2Invalid {
            #expect(throws: Decaf448Error.invalidPublicKey) {
                _ = try PublicKey(hex: badHex)
            }
        }

        // Error descriptions and Hashable coverage.
        let allErrors: [X448DecafError] = [
            .invalidSecretKey,
            .invalidPublicKey,
            .invalidOutputLength,
            .identitySharedSecret,
            X448DecafError(.invalidTweak),
        ]
        for err in allErrors {
            #expect(!err.description.isEmpty)
        }
        #expect(Set(allErrors).count == allErrors.count)
        #expect(X448DecafError(.invalidTweak).description == Decaf448Error.invalidTweak.description)
    }

    @Test("SharedKey and KeyPair debug redaction, hex formatting, and in-place zeroization")
    func redactionHexAndZeroization() throws {
        let kpA = try KeyPair(bytes: deterministicScalarBytes(mulStep: 41, addBias: 17, msb: 0x25))
        let kpB = try KeyPair(bytes: deterministicScalarBytes(mulStep: 73, addBias: 19, msb: 0x1e))

        let shared1 = try kpA.exchange(peerPublicKey: kpB.publicKey, context: Data("hygiene".utf8))
        let shared2 = try kpB.exchange(peerPublicKey: kpA.publicKey, context: Data("hygiene".utf8))
        #expect(!shared1.isZero)
        #expect(shared1 == shared2)

        // Redacted debugDescription never leaks secret bytes.
        #expect(String(reflecting: shared1) == "SharedKey([REDACTED])")
        let kpDebug = String(reflecting: kpA)
        #expect(kpDebug.contains("SecretKey([REDACTED])"))
        #expect(!kpDebug.contains(kpA.secretKey.hexString()))

        // Explicit hex formatting and withUnsafeBytes.
        let lowerHex = shared1.hexString()
        let upperHex = shared1.hexString(uppercase: true)
        #expect(lowerHex.count == 64)
        #expect(lowerHex.uppercased() == upperHex)
        #expect(try decodeHex(lowerHex, expectedByteLength: 32) == shared1.bytes)
        let rawCopy = shared1.withUnsafeBytes { Array($0) }
        #expect(rawCopy == shared1.bytes)

        // SharedKey.zeroize() wipes underlying SecretBox storage in place via x448decaf_zeroize.
        shared1.zeroize()
        #expect(shared1.isZero)
        #expect(shared1.bytes == [UInt8](repeating: 0, count: 32))
        #expect(shared1 != shared2)
        #expect(!shared2.isZero)

        // Top-level x448decaf_zeroize overloads ([UInt8], Data, interior UnsafeMutableRawBufferPointer).
        var buf = [UInt8](repeating: 0xCC, count: 40)
        buf.withUnsafeMutableBytes { raw in
            let slice = UnsafeMutableRawBufferPointer(rebasing: raw[4..<36])
            x448decaf_zeroize(slice)
        }
        #expect(Array(buf[0..<4]) == [UInt8](repeating: 0xCC, count: 4))
        #expect(Array(buf[4..<36]) == [UInt8](repeating: 0x00, count: 32))
        #expect(Array(buf[36..<40]) == [UInt8](repeating: 0xCC, count: 4))

        var secretData = Data([0x11, 0x22, 0x33, 0x44])
        x448decaf_zeroize(&secretData)
        #expect(constantTimeIsZero(secretData))
    }
}
