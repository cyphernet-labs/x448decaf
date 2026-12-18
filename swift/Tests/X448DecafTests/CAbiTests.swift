import Foundation
import Testing
import _CX448Decaf
@testable import X448Decaf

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

private let rfc9496B3Hex =
    "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7" +
    "f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"
private let rfc9496B5Hex =
    "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a" +
    "20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"

private let rfc9496B2InvalidSubset: [String] = [
    // Non-canonical field encodings (>= p).
    "8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    // Negative field elements (LSB == 1).
    "15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795",
    "455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93",
    // Non-square x^2.
    "58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0",
    "8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1",
]

private func makeSeckey(_ bytes: [UInt8]) -> decaf448_seckey_t {
    precondition(bytes.count == 56)
    var sk = decaf448_seckey_t()
    withUnsafeMutableBytes(of: &sk) { dst in
        dst.copyBytes(from: bytes)
    }
    return sk
}

private func makePubkey(_ bytes: [UInt8]) -> decaf448_pubkey_t {
    precondition(bytes.count == 56)
    var pk = decaf448_pubkey_t()
    withUnsafeMutableBytes(of: &pk) { dst in
        dst.copyBytes(from: bytes)
    }
    return pk
}

private func makeSharedKey(repeating byte: UInt8) -> x448decaf_shared_key_t {
    var out = x448decaf_shared_key_t()
    withUnsafeMutableBytes(of: &out) { dst in
        for i in 0..<dst.count {
            dst[i] = byte
        }
    }
    return out
}

private func sharedKeyBytes(_ key: x448decaf_shared_key_t) -> [UInt8] {
    var copy = key
    return withUnsafeBytes(of: &copy) { Array($0) }
}

private func scalarFromU8(_ v: UInt8) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 56)
    out[0] = v
    return out
}

@Suite("X448Decaf C ABI Layout, Null Guards, Error Atomicity, and Pointer Aliasing")
struct CAbiTests {
    @Test("C header constants, status codes, and struct layouts match Zig ABI")
    func layoutAndConstants() {
        #expect(X448DECAF_SHARED_KEY_LEN == 32)
        #expect(DECAF448_SCALAR_LEN == 56)
        #expect(DECAF448_PUBKEY_LEN == 56)
        #expect(DECAF448_ELEMENT_LEN == 56)
        #expect(DECAF448_WIDE_SCALAR_LEN == 112)

        #expect(X448DECAF_OK.rawValue == 0)
        #expect(X448DECAF_ERR_NULL_PTR.rawValue == -1)
        #expect(X448DECAF_ERR_INVALID_SECRET_KEY.rawValue == -2)
        #expect(X448DECAF_ERR_INVALID_PUBLIC_KEY.rawValue == -3)
        #expect(X448DECAF_ERR_INVALID_OUTPUT_LEN.rawValue == -4)
        #expect(X448DECAF_ERR_IDENTITY_SECRET.rawValue == -5)

        #expect(MemoryLayout<x448decaf_shared_key_t>.size == 32)
        #expect(MemoryLayout<x448decaf_shared_key_t>.stride == 32)
        #expect(MemoryLayout<x448decaf_shared_key_t>.alignment == 1)

        #expect(MemoryLayout<decaf448_seckey_t>.size == 56)
        #expect(MemoryLayout<decaf448_seckey_t>.stride == 56)
        #expect(MemoryLayout<decaf448_seckey_t>.alignment == 1)

        #expect(MemoryLayout<decaf448_pubkey_t>.size == 56)
        #expect(MemoryLayout<decaf448_pubkey_t>.stride == 56)
        #expect(MemoryLayout<decaf448_pubkey_t>.alignment == 1)

        #expect(X448DecafError.fromStatus(X448DECAF_ERR_INVALID_SECRET_KEY.rawValue) == .invalidSecretKey)
        #expect(X448DecafError.fromStatus(X448DECAF_ERR_INVALID_PUBLIC_KEY.rawValue) == .invalidPublicKey)
        #expect(X448DecafError.fromStatus(X448DECAF_ERR_INVALID_OUTPUT_LEN.rawValue) == .invalidOutputLength)
        #expect(X448DecafError.fromStatus(X448DECAF_ERR_IDENTITY_SECRET.rawValue) == .identitySharedSecret)
    }

    @Test("C ABI null pointer guards, zero output length, and empty context equivalence")
    func nullGuardsAndZeroOutputLength() throws {
        var sk = makeSeckey(scalarFromU8(2))
        var pk = makePubkey(try decodeHex(rfc9496B3Hex, expectedByteLength: 56))
        var badSk = makeSeckey([UInt8](repeating: 0, count: 56))
        var badPk = makePubkey([UInt8](repeating: 0, count: 56))
        let ctx: [UInt8] = Array("ctx".utf8)

        let ok = X448DECAF_OK.rawValue
        let nullErr = X448DECAF_ERR_NULL_PTR.rawValue
        let outLenErr = X448DECAF_ERR_INVALID_OUTPUT_LEN.rawValue

        let sentinel32 = [UInt8](repeating: 0xA5, count: 32)
        var outEx = makeSharedKey(repeating: 0xA5)

        // x448decaf_exchange null pointer guards.
        ctx.withUnsafeBufferPointer { ctxBuf in
            #expect(x448decaf_exchange(nil, &sk, &pk, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
            #expect(x448decaf_exchange(nil, &sk, &pk, nil, 0) == nullErr)
            #expect(x448decaf_exchange(&outEx, nil, &pk, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
            #expect(sharedKeyBytes(outEx) == sentinel32)
            #expect(x448decaf_exchange(&outEx, &sk, nil, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
            #expect(sharedKeyBytes(outEx) == sentinel32)
            #expect(x448decaf_exchange(&outEx, &sk, &pk, nil, 1) == nullErr)
            #expect(sharedKeyBytes(outEx) == sentinel32)
            #expect(x448decaf_exchange(&outEx, &sk, &pk, nil, 200) == nullErr)
            #expect(sharedKeyBytes(outEx) == sentinel32)
        }

        // x448decaf_derive_key null pointer guards & zero output length.
        let sentinel48 = [UInt8](repeating: 0x5A, count: 48)
        var outDk = sentinel48
        ctx.withUnsafeBufferPointer { ctxBuf in
            #expect(x448decaf_derive_key(nil, 32, &sk, &pk, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
            #expect(x448decaf_derive_key(nil, 0, &sk, &pk, nil, 0) == nullErr)
            outDk.withUnsafeMutableBufferPointer { outBuf in
                #expect(x448decaf_derive_key(outBuf.baseAddress, 32, nil, &pk, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
                #expect(Array(outBuf) == sentinel48)
                #expect(x448decaf_derive_key(outBuf.baseAddress, 32, &sk, nil, ctxBuf.baseAddress, ctxBuf.count) == nullErr)
                #expect(Array(outBuf) == sentinel48)
                #expect(x448decaf_derive_key(outBuf.baseAddress, 32, &sk, &pk, nil, 1) == nullErr)
                #expect(Array(outBuf) == sentinel48)
                #expect(x448decaf_derive_key(outBuf.baseAddress, 0, &sk, &pk, nil, 5) == nullErr)
                #expect(Array(outBuf) == sentinel48)
                #expect(x448decaf_derive_key(outBuf.baseAddress, 0, &sk, &pk, nil, 0) == outLenErr)
                #expect(Array(outBuf) == sentinel48)
                #expect(x448decaf_derive_key(outBuf.baseAddress, 0, &badSk, &badPk, ctxBuf.baseAddress, ctxBuf.count) == outLenErr)
                #expect(Array(outBuf) == sentinel48)
            }
        }

        // Empty context equivalence (`nil, 0` vs `non-null, 0`) vs single NUL byte.
        var kNullEmpty = x448decaf_shared_key_t()
        var kPtrEmpty = x448decaf_shared_key_t()
        var kZeroByte = x448decaf_shared_key_t()
        let zeroByte: [UInt8] = [0]
        #expect(x448decaf_exchange(&kNullEmpty, &sk, &pk, nil, 0) == ok)
        ctx.withUnsafeBufferPointer { ctxBuf in
            #expect(x448decaf_exchange(&kPtrEmpty, &sk, &pk, ctxBuf.baseAddress, 0) == ok)
        }
        zeroByte.withUnsafeBufferPointer { zBuf in
            #expect(x448decaf_exchange(&kZeroByte, &sk, &pk, zBuf.baseAddress, 1) == ok)
        }
        #expect(sharedKeyBytes(kNullEmpty) == sharedKeyBytes(kPtrEmpty))
        #expect(sharedKeyBytes(kNullEmpty) != sharedKeyBytes(kZeroByte))
    }

    @Test("C ABI invalid keys return documented status codes and leave output untouched")
    func invalidKeysLeaveOutputUntouched() throws {
        var validSk = makeSeckey(scalarFromU8(2))
        var validPk = makePubkey(try decodeHex(rfc9496B3Hex, expectedByteLength: 56))
        let ctx: [UInt8] = Array("err-check".utf8)

        let sentinel32 = [UInt8](repeating: 0xE7, count: 32)
        let sentinel64 = [UInt8](repeating: 0x7E, count: 64)

        let invalidSks: [[UInt8]] = [
            [UInt8](repeating: 0, count: 56),
            try decodeHex(scalarLHex, expectedByteLength: 56),
            try decodeHex(scalarLPlus1Hex, expectedByteLength: 56),
            try decodeHex(scalarPow446Hex, expectedByteLength: 56),
            [UInt8](repeating: 0xFF, count: 56),
        ]

        for badSkBytes in invalidSks {
            var badSk = makeSeckey(badSkBytes)
            var outEx = makeSharedKey(repeating: 0xE7)
            var outDk = sentinel64

            ctx.withUnsafeBufferPointer { ctxBuf in
                #expect(
                    x448decaf_exchange(&outEx, &badSk, &validPk, ctxBuf.baseAddress, ctxBuf.count)
                        == X448DECAF_ERR_INVALID_SECRET_KEY.rawValue
                )
                #expect(sharedKeyBytes(outEx) == sentinel32)

                outDk.withUnsafeMutableBufferPointer { outBuf in
                    #expect(
                        x448decaf_derive_key(
                            outBuf.baseAddress,
                            outBuf.count,
                            &badSk,
                            &validPk,
                            ctxBuf.baseAddress,
                            ctxBuf.count
                        ) == X448DECAF_ERR_INVALID_SECRET_KEY.rawValue
                    )
                }
                #expect(outDk == sentinel64)
            }
        }

        var invalidPks: [[UInt8]] = [
            [UInt8](repeating: 0, count: 56),
            try decodeHex(fieldPHex, expectedByteLength: 56),
            [UInt8](repeating: 0xFF, count: 56),
        ]
        for hex in rfc9496B2InvalidSubset {
            invalidPks.append(try decodeHex(hex, expectedByteLength: 56))
        }

        for badPkBytes in invalidPks {
            var badPk = makePubkey(badPkBytes)
            var outEx = makeSharedKey(repeating: 0xE7)
            var outDk = sentinel64

            ctx.withUnsafeBufferPointer { ctxBuf in
                #expect(
                    x448decaf_exchange(&outEx, &validSk, &badPk, ctxBuf.baseAddress, ctxBuf.count)
                        == X448DECAF_ERR_INVALID_PUBLIC_KEY.rawValue
                )
                #expect(sharedKeyBytes(outEx) == sentinel32)

                outDk.withUnsafeMutableBufferPointer { outBuf in
                    #expect(
                        x448decaf_derive_key(
                            outBuf.baseAddress,
                            outBuf.count,
                            &validSk,
                            &badPk,
                            ctxBuf.baseAddress,
                            ctxBuf.count
                        ) == X448DECAF_ERR_INVALID_PUBLIC_KEY.rawValue
                    )
                }
                #expect(outDk == sentinel64)
            }
        }
    }

    @Test("C ABI pointer aliasing across sk, peer_pk, context, and odd-offset arenas")
    func pointerAliasingSafety() throws {
        let skBytes = scalarFromU8(3)
        let pkBytes = try decodeHex(rfc9496B5Hex, expectedByteLength: 56)
        var skRef = makeSeckey(skBytes)
        var pkRef = makePubkey(pkBytes)
        let ctxLong: [UInt8] = (0..<200).map { UInt8(truncatingIfNeeded: $0 * 37 + 11) }
        let ok = X448DECAF_OK.rawValue

        var refEx = x448decaf_shared_key_t()
        var ref56 = [UInt8](repeating: 0, count: 56)
        var ref200 = [UInt8](repeating: 0, count: 200)
        var ref312 = [UInt8](repeating: 0, count: 312)
        ctxLong.withUnsafeBufferPointer { ctxBuf in
            #expect(x448decaf_exchange(&refEx, &skRef, &pkRef, ctxBuf.baseAddress, ctxBuf.count) == ok)
            ref56.withUnsafeMutableBufferPointer { b in
                #expect(x448decaf_derive_key(b.baseAddress, 56, &skRef, &pkRef, ctxBuf.baseAddress, ctxBuf.count) == ok)
            }
            ref200.withUnsafeMutableBufferPointer { b in
                #expect(x448decaf_derive_key(b.baseAddress, 200, &skRef, &pkRef, ctxBuf.baseAddress, ctxBuf.count) == ok)
            }
            ref312.withUnsafeMutableBufferPointer { b in
                #expect(x448decaf_derive_key(b.baseAddress, 312, &skRef, &pkRef, ctxBuf.baseAddress, ctxBuf.count) == ok)
            }
        }
        let refExBytes = sharedKeyBytes(refEx)

        // Allocate a raw byte arena to test exact, partial, and unaligned overlaps cleanly.
        let arenaSize = 360
        let arena = UnsafeMutableRawPointer.allocate(byteCount: arenaSize, alignment: 8)
        defer { arena.deallocate() }

        func fillArena(_ byte: UInt8) {
            arena.initializeMemory(as: UInt8.self, repeating: byte, count: arenaSize)
        }
        func writeSlice(_ offset: Int, _ src: [UInt8]) {
            src.withUnsafeBytes { raw in
                arena.advanced(by: offset).copyMemory(from: raw.baseAddress!, byteCount: raw.count)
            }
        }
        func readSlice(_ offset: Int, _ len: Int) -> [UInt8] {
            Array(UnsafeRawBufferPointer(start: arena.advanced(by: offset), count: len))
        }

        // 1. x448decaf_exchange: `out` overlaps `sk` (start and partial tail), preserving canaries.
        fillArena(0xCC)
        writeSlice(16, skBytes)
        ctxLong.withUnsafeBufferPointer { ctxBuf in
            let outPtr = arena.advanced(by: 16).assumingMemoryBound(to: x448decaf_shared_key_t.self)
            let skPtr = UnsafePointer(arena.advanced(by: 16).assumingMemoryBound(to: decaf448_seckey_t.self))
            #expect(x448decaf_exchange(outPtr, skPtr, &pkRef, ctxBuf.baseAddress, ctxBuf.count) == ok)
        }
        #expect(readSlice(16, 32) == refExBytes)
        #expect(readSlice(0, 16) == [UInt8](repeating: 0xCC, count: 16))
        #expect(readSlice(72, 24) == [UInt8](repeating: 0xCC, count: 24))

        // 2. x448decaf_exchange: `out` overlaps `peer_pk`.
        fillArena(0xDD)
        writeSlice(16, pkBytes)
        ctxLong.withUnsafeBufferPointer { ctxBuf in
            let outPtr = arena.advanced(by: 4).assumingMemoryBound(to: x448decaf_shared_key_t.self)
            let pkPtr = UnsafePointer(arena.advanced(by: 16).assumingMemoryBound(to: decaf448_pubkey_t.self))
            #expect(x448decaf_exchange(outPtr, &skRef, pkPtr, ctxBuf.baseAddress, ctxBuf.count) == ok)
        }
        #expect(readSlice(4, 32) == refExBytes)
        #expect(readSlice(0, 4) == [UInt8](repeating: 0xDD, count: 4))

        // 3. x448decaf_derive_key: `out` == `context` (200 bytes > 136B SHAKE256 rate).
        fillArena(0xAA)
        writeSlice(20, ctxLong)
        do {
            let outPtr = arena.advanced(by: 20).assumingMemoryBound(to: UInt8.self)
            let ctxPtr = UnsafePointer(outPtr)
            #expect(x448decaf_derive_key(outPtr, 200, &skRef, &pkRef, ctxPtr, 200) == ok)
        }
        #expect(readSlice(20, 200) == ref200)
        #expect(readSlice(0, 20) == [UInt8](repeating: 0xAA, count: 20))
        #expect(readSlice(220, 40) == [UInt8](repeating: 0xAA, count: 40))

        // 4. x448decaf_derive_key: `out` overwrites contiguous `[sk | peer_pk | context]` (312 bytes).
        fillArena(0xBB)
        writeSlice(16, skBytes)
        writeSlice(72, pkBytes)
        writeSlice(128, ctxLong)
        do {
            let outPtr = arena.advanced(by: 16).assumingMemoryBound(to: UInt8.self)
            let skPtr = UnsafePointer(arena.advanced(by: 16).assumingMemoryBound(to: decaf448_seckey_t.self))
            let pkPtr = UnsafePointer(arena.advanced(by: 72).assumingMemoryBound(to: decaf448_pubkey_t.self))
            let ctxPtr = UnsafePointer(arena.advanced(by: 128).assumingMemoryBound(to: UInt8.self))
            #expect(x448decaf_derive_key(outPtr, 312, skPtr, pkPtr, ctxPtr, 200) == ok)
        }
        #expect(readSlice(16, 312) == ref312)
        #expect(readSlice(0, 16) == [UInt8](repeating: 0xBB, count: 16))
        #expect(readSlice(328, 32) == [UInt8](repeating: 0xBB, count: 32))

        // 5. Odd-offset unaligned overlap AND aliased error atomicity.
        let badSkBytes = try decodeHex(scalarLHex, expectedByteLength: 56)
        for off in [1, 3, 5, 7] {
            fillArena(0xC5)
            writeSlice(off, skBytes)
            writeSlice(off + 56, pkBytes)
            writeSlice(off + 112, ctxLong)
            let outPtr = arena.advanced(by: off).assumingMemoryBound(to: UInt8.self)
            let skPtr = UnsafePointer(arena.advanced(by: off).assumingMemoryBound(to: decaf448_seckey_t.self))
            let pkPtr = UnsafePointer(arena.advanced(by: off + 56).assumingMemoryBound(to: decaf448_pubkey_t.self))
            let ctxPtr = UnsafePointer(arena.advanced(by: off + 112).assumingMemoryBound(to: UInt8.self))
            #expect(x448decaf_derive_key(outPtr, 312, skPtr, pkPtr, ctxPtr, 200) == ok)
            #expect(readSlice(off, 312) == ref312)
            #expect(readSlice(0, off) == [UInt8](repeating: 0xC5, count: off))

            // Aliased error path leaves the entire arena byte-for-byte untouched.
            fillArena(0x69)
            writeSlice(off, badSkBytes)
            writeSlice(off + 56, pkBytes)
            writeSlice(off + 112, ctxLong)
            let snapshot = readSlice(0, arenaSize)
            #expect(
                x448decaf_derive_key(outPtr, 312, skPtr, pkPtr, ctxPtr, 200)
                    == X448DECAF_ERR_INVALID_SECRET_KEY.rawValue
            )
            #expect(readSlice(0, arenaSize) == snapshot)
        }
    }

    @Test("C ABI x448decaf_zeroize wipes exact range and handles NULL or zero length")
    func zeroizeSafety() {
        _CX448Decaf.x448decaf_zeroize(nil, 0)
        _CX448Decaf.x448decaf_zeroize(nil, 64)

        var buf = [UInt8](repeating: 0xCC, count: 64)
        buf.withUnsafeMutableBytes { raw in
            _CX448Decaf.x448decaf_zeroize(raw.baseAddress, 0)
        }
        #expect(buf == [UInt8](repeating: 0xCC, count: 64))

        buf.withUnsafeMutableBytes { raw in
            _CX448Decaf.x448decaf_zeroize(raw.baseAddress!.advanced(by: 8), 32)
        }
        #expect(Array(buf[0..<8]) == [UInt8](repeating: 0xCC, count: 8))
        #expect(Array(buf[8..<40]) == [UInt8](repeating: 0x00, count: 32))
        #expect(Array(buf[40..<64]) == [UInt8](repeating: 0xCC, count: 24))

        var shared = makeSharedKey(repeating: 0x5A)
        _CX448Decaf.x448decaf_zeroize(&shared, MemoryLayout<x448decaf_shared_key_t>.size)
        #expect(sharedKeyBytes(shared) == [UInt8](repeating: 0, count: 32))
    }
}
