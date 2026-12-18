@_exported import Decaf448
import Foundation
import _CX448Decaf

/// Domain separation tag absorbed as the prefix of every `x448decaf-v1` SHAKE256 transcript.
public let domainTag: String = "x448decaf-v1"

/// Default derived symmetric shared key length in bytes (`32` bytes / `256` bits).
public let sharedKeyLength: Int = Int(X448DECAF_SHARED_KEY_LEN)

/// Securely overwrites all bytes in `buffer` with zeros via `x448decaf_zeroize`
/// (compiler-barriered wipe resistant to dead-store elimination).
public func x448decaf_zeroize(_ buffer: UnsafeMutableRawBufferPointer) {
    guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
    _CX448Decaf.x448decaf_zeroize(base, buffer.count)
}

/// Securely overwrites all bytes in `bytes` with zeros in place via `x448decaf_zeroize`.
public func x448decaf_zeroize(_ bytes: inout [UInt8]) {
    guard !bytes.isEmpty else { return }
    bytes.withUnsafeMutableBytes { buf in
        x448decaf_zeroize(buf)
    }
}

/// Securely overwrites all bytes in `data` with zeros in place via `x448decaf_zeroize`.
public func x448decaf_zeroize(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.withUnsafeMutableBytes { buf in
        x448decaf_zeroize(buf)
    }
}

/// Performs a symmetric `x448decaf-v1` Diffie-Hellman key exchange and returns a 32-byte ``SharedKey``.
///
/// Always derives `pk_self = secretKey * G` internally so both public keys are authentically
/// bound into the sorted SHAKE256 transcript. Passes `secretKey` and `peerPublicKey` pointers
/// directly into `libx448decaf` without staging extra secret copies on the Swift stack.
/// If the FFI call fails, `outBox` is wiped automatically on `deinit`.
public func exchange(
    secretKey: SecretKey,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8]()
) throws(X448DecafError) -> SharedKey {
    let outBox = SecretBox<x448decaf_shared_key_t>()
    let rc: Int32 = secretKey.withUnsafeBytes { skRaw in
        peerPublicKey.withUnsafeBytes { pkRaw in
            context.withUnsafeBytes { ctxRaw in
                precondition(skRaw.count == secretKeyLength)
                precondition(pkRaw.count == publicKeyLength)
                return skRaw.withMemoryRebound(to: decaf448_seckey_t.self) { skBuf in
                    pkRaw.withMemoryRebound(to: decaf448_pubkey_t.self) { pkBuf in
                        if ctxRaw.isEmpty {
                            return x448decaf_exchange(
                                outBox.pointer,
                                skBuf.baseAddress!,
                                pkBuf.baseAddress!,
                                nil,
                                0
                            )
                        }
                        return ctxRaw.withMemoryRebound(to: UInt8.self) { ctxBuf in
                            x448decaf_exchange(
                                outBox.pointer,
                                skBuf.baseAddress!,
                                pkBuf.baseAddress!,
                                ctxBuf.baseAddress!,
                                ctxBuf.count
                            )
                        }
                    }
                }
            }
        }
    }
    guard rc == X448DECAF_OK.rawValue else {
        throw X448DecafError.fromStatus(rc)
    }
    return SharedKey(takingValidBox: outBox)
}

/// Performs a symmetric `x448decaf-v1` key exchange and fills `output` (`output.count >= 1`)
/// with domain-separated SHAKE256 key material.
///
/// Distinct output lengths are bound into the transcript via `u64_le(output.count)` and produce
/// cryptographically independent streams (never prefixes of one another).
///
/// Throws ``X448DecafError/invalidOutputLength`` if `output.isEmpty`. On any error, `output` is
/// left completely untouched.
public func deriveKey(
    secretKey: SecretKey,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8](),
    into output: UnsafeMutableRawBufferPointer
) throws(X448DecafError) {
    guard output.baseAddress != nil, !output.isEmpty else {
        throw .invalidOutputLength
    }
    let rc: Int32 = output.withMemoryRebound(to: UInt8.self) { outBuf in
        secretKey.withUnsafeBytes { skRaw in
            peerPublicKey.withUnsafeBytes { pkRaw in
                context.withUnsafeBytes { ctxRaw in
                    precondition(skRaw.count == secretKeyLength)
                    precondition(pkRaw.count == publicKeyLength)
                    return skRaw.withMemoryRebound(to: decaf448_seckey_t.self) { skBuf in
                        pkRaw.withMemoryRebound(to: decaf448_pubkey_t.self) { pkBuf in
                            if ctxRaw.isEmpty {
                                return x448decaf_derive_key(
                                    outBuf.baseAddress!,
                                    outBuf.count,
                                    skBuf.baseAddress!,
                                    pkBuf.baseAddress!,
                                    nil,
                                    0
                                )
                            }
                            return ctxRaw.withMemoryRebound(to: UInt8.self) { ctxBuf in
                                x448decaf_derive_key(
                                    outBuf.baseAddress!,
                                    outBuf.count,
                                    skBuf.baseAddress!,
                                    pkBuf.baseAddress!,
                                    ctxBuf.baseAddress!,
                                    ctxBuf.count
                                )
                            }
                        }
                    }
                }
            }
        }
    }
    guard rc == X448DECAF_OK.rawValue else {
        throw X448DecafError.fromStatus(rc)
    }
}

/// Performs a symmetric `x448decaf-v1` key exchange and fills `output` (`output.count >= 1`)
/// with domain-separated SHAKE256 key material.
///
/// Throws ``X448DecafError/invalidOutputLength`` if `output.isEmpty`. On any error, `output` is
/// left completely untouched.
public func deriveKey(
    secretKey: SecretKey,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8](),
    into output: inout [UInt8]
) throws(X448DecafError) {
    guard !output.isEmpty else {
        throw .invalidOutputLength
    }
    var statusError: X448DecafError?
    output.withUnsafeMutableBytes { outBuf in
        do throws(X448DecafError) {
            try deriveKey(
                secretKey: secretKey,
                peerPublicKey: peerPublicKey,
                context: context,
                into: outBuf
            )
        } catch {
            statusError = error
        }
    }
    if let statusError {
        throw statusError
    }
}

/// Performs a symmetric `x448decaf-v1` key exchange and returns `length` (`>= 1`) bytes of
/// domain-separated SHAKE256 key material.
///
/// Callers should wipe the returned array via ``zeroize(_:)-([UInt8])`` once no longer needed.
public func deriveKey(
    secretKey: SecretKey,
    peerPublicKey: PublicKey,
    length: Int,
    context: some ContiguousBytes = [UInt8]()
) throws(X448DecafError) -> [UInt8] {
    guard length > 0 else {
        throw .invalidOutputLength
    }
    var out = [UInt8](repeating: 0, count: length)
    do {
        try deriveKey(secretKey: secretKey, peerPublicKey: peerPublicKey, context: context, into: &out)
        return out
    } catch {
        Decaf448.zeroize(&out)
        throw error
    }
}

/// Performs a symmetric `x448decaf-v1` key exchange directly on a ``Decaf448/KeyPair``.
@inlinable
public func exchangeKeyPair(
    _ keyPair: Decaf448.KeyPair,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8]()
) throws(X448DecafError) -> SharedKey {
    try exchange(secretKey: keyPair.secretKey, peerPublicKey: peerPublicKey, context: context)
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a ``Decaf448/KeyPair``.
@inlinable
public func deriveKeyPair(
    _ keyPair: Decaf448.KeyPair,
    peerPublicKey: PublicKey,
    length: Int,
    context: some ContiguousBytes = [UInt8]()
) throws(X448DecafError) -> [UInt8] {
    try deriveKey(secretKey: keyPair.secretKey, peerPublicKey: peerPublicKey, length: length, context: context)
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a ``Decaf448/KeyPair`` into `output`.
@inlinable
public func deriveKeyPair(
    _ keyPair: Decaf448.KeyPair,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8](),
    into output: UnsafeMutableRawBufferPointer
) throws(X448DecafError) {
    try deriveKey(secretKey: keyPair.secretKey, peerPublicKey: peerPublicKey, context: context, into: output)
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a ``Decaf448/KeyPair`` into `output`.
@inlinable
public func deriveKeyPair(
    _ keyPair: Decaf448.KeyPair,
    peerPublicKey: PublicKey,
    context: some ContiguousBytes = [UInt8](),
    into output: inout [UInt8]
) throws(X448DecafError) {
    try deriveKey(secretKey: keyPair.secretKey, peerPublicKey: peerPublicKey, context: context, into: &output)
}
