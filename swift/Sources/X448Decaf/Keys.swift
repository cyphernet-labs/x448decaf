import Decaf448
import Foundation
import _CX448Decaf

/// Default 32-byte (`256`-bit) symmetric shared key derived by ``exchange(secretKey:peerPublicKey:context:)``
/// or ``KeyPair/exchange(peerPublicKey:context:)``.
///
/// Backed by ``SecretBox`` from `Decaf448` so the heap-allocated 32-byte key buffer is
/// automatically wiped on `deinit` (or explicitly in place via ``zeroize()``), compared in
/// constant time via `==`, and redacted in `debugDescription`.
public struct SharedKey: Equatable, Sendable, CustomDebugStringConvertible {
    /// Derived shared key byte length (`32`).
    public static let byteCount: Int = sharedKeyLength

    internal let storage: SecretBox<x448decaf_shared_key_t>

    internal init(takingValidBox box: SecretBox<x448decaf_shared_key_t>) {
        self.storage = box
    }

    /// Invokes `body` with a read-only raw buffer view over the 32 derived key bytes.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    /// Returns a copy of the 32 derived key bytes.
    ///
    /// Callers are responsible for wiping the returned array when no longer needed
    /// (for example via ``zeroize(_:)-([UInt8])``).
    public var bytes: [UInt8] {
        storage.toBytes()
    }

    /// Alias for ``bytes`` matching Rust and Python naming.
    @inlinable
    public func toBytes() -> [UInt8] {
        bytes
    }

    /// Formats this shared key as a 64-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        var raw = storage.toBytes()
        defer { Decaf448.zeroize(&raw) }
        return encodeHex(raw, uppercase: uppercase)
    }

    /// Returns `true` if all 32 bytes equal zero in constant time.
    public var isZero: Bool {
        storage.withUnsafeBytes { buf in
            constantTimeIsZero(buf)
        }
    }

    /// Explicitly overwrites the underlying 32-byte `SecretBox` buffer with zeros in place
    /// via `x448decaf_zeroize`.
    public func zeroize() {
        _CX448Decaf.x448decaf_zeroize(storage.pointer, Self.byteCount)
    }

    public static func == (lhs: SharedKey, rhs: SharedKey) -> Bool {
        lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                constantTimeEqual(a, b)
            }
        }
    }

    public var debugDescription: String {
        "SharedKey([REDACTED])"
    }
}

/// Validated Decaf448 key pair wrapping ``Decaf448/KeyPair`` with `x448decaf-v1`
/// Diffie-Hellman key exchange and SHAKE256 key derivation methods.
///
/// Key validation, 112-byte wide-seed reduction, homomorphic additive tweaking,
/// constant-time equality, `SecretBox` zeroization, and debug redaction are delegated
/// directly to ``Decaf448/KeyPair``.
public struct KeyPair: Equatable, Sendable, CustomDebugStringConvertible {
    /// The underlying validated `Decaf448` key pair.
    public let decafKeyPair: Decaf448.KeyPair

    /// Wraps an existing ``Decaf448/KeyPair`` without copying or re-deriving keys.
    public init(decaf: Decaf448.KeyPair) {
        self.decafKeyPair = decaf
    }

    /// Wraps an existing ``Decaf448/KeyPair`` without copying or re-deriving keys.
    @inlinable
    public static func fromDecaf(_ decaf: Decaf448.KeyPair) -> KeyPair {
        KeyPair(decaf: decaf)
    }

    /// Returns the underlying ``Decaf448/KeyPair``.
    @inlinable
    public func toDecaf() -> Decaf448.KeyPair {
        decafKeyPair
    }

    /// Constructs a ``KeyPair`` from an already-validated ``SecretKey`` by deriving `publicKey = secretKey * G`.
    public init(secretKey: SecretKey) {
        self.decafKeyPair = Decaf448.KeyPair(secretKey: secretKey)
    }

    /// Validates 56 canonical little-endian secret key bytes in `[1, l - 1]` and derives the paired ``PublicKey``.
    public init(bytes: some ContiguousBytes) throws(X448DecafError) {
        do {
            self.decafKeyPair = try Decaf448.KeyPair(bytes: bytes)
        } catch {
            throw X448DecafError(error)
        }
    }

    /// Parses a 112-character hexadecimal secret key string and derives the paired ``PublicKey``.
    public init(hex: String) throws(X448DecafError) {
        do {
            self.decafKeyPair = try Decaf448.KeyPair(hex: hex)
        } catch {
            throw X448DecafError(error)
        }
    }

    /// Uniformly reduces 112 seed bytes modulo `l` (RFC 9496 §5.4) into a validated ``KeyPair``.
    public static func fromWideBytes(_ wideBytes: some ContiguousBytes) throws(X448DecafError) -> KeyPair {
        do {
            return KeyPair(decaf: try Decaf448.KeyPair.fromWideBytes(wideBytes))
        } catch {
            throw X448DecafError(error)
        }
    }

    /// Alias for ``fromWideBytes(_:)`` matching Rust and Python naming.
    @inlinable
    public static func fromBytesWide(_ wideBytes: some ContiguousBytes) throws(X448DecafError) -> KeyPair {
        try fromWideBytes(wideBytes)
    }

    /// Validated 56-byte canonical Decaf448 secret key.
    public var secretKey: SecretKey {
        decafKeyPair.secretKey
    }

    /// Derived 56-byte canonical non-identity Decaf448 public key.
    public var publicKey: PublicKey {
        decafKeyPair.publicKey
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, pk + tweak * G)`.
    ///
    /// Throws ``X448DecafError/decaf448(_:)`` wrapping ``Decaf448Error/invalidSecretKey`` if
    /// `(sk + tweak) mod l == 0`.
    public func tweakAdd(_ tweak: Tweak) throws(X448DecafError) -> KeyPair {
        do {
            return KeyPair(decaf: try decafKeyPair.tweakAdd(tweak))
        } catch {
            throw X448DecafError(error)
        }
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and returns a 32-byte ``SharedKey``.
    public func exchange(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(X448DecafError) -> SharedKey {
        try X448Decaf.exchange(secretKey: secretKey, peerPublicKey: peerPublicKey, context: context)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and derives `length` (`>= 1`) bytes.
    public func deriveKey(
        peerPublicKey: PublicKey,
        length: Int,
        context: some ContiguousBytes = [UInt8]()
    ) throws(X448DecafError) -> [UInt8] {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            length: length,
            context: context
        )
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and fills `output` (`count >= 1`).
    ///
    /// Leaves `output` untouched on error.
    public func deriveKey(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8](),
        into output: UnsafeMutableRawBufferPointer
    ) throws(X448DecafError) {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            context: context,
            into: output
        )
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and fills `output` (`count >= 1`).
    ///
    /// Leaves `output` untouched on error.
    public func deriveKey(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8](),
        into output: inout [UInt8]
    ) throws(X448DecafError) {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            context: context,
            into: &output
        )
    }

    public static func == (lhs: KeyPair, rhs: KeyPair) -> Bool {
        lhs.decafKeyPair == rhs.decafKeyPair
    }

    public var debugDescription: String {
        decafKeyPair.debugDescription
    }
}

/// Naming alias matching `Decaf448.Keypair` and `schnorr448` conventions.
public typealias Keypair = KeyPair

extension Decaf448.KeyPair {
    /// Wraps this `Decaf448` key pair as an `X448Decaf` ``KeyPair``.
    public var x448KeyPair: X448Decaf.KeyPair {
        X448Decaf.KeyPair(decaf: self)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and returns a 32-byte ``SharedKey``.
    public func exchange(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8]()
    ) throws(X448DecafError) -> SharedKey {
        try X448Decaf.exchange(secretKey: secretKey, peerPublicKey: peerPublicKey, context: context)
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and derives `length` (`>= 1`) bytes.
    public func deriveKey(
        peerPublicKey: PublicKey,
        length: Int,
        context: some ContiguousBytes = [UInt8]()
    ) throws(X448DecafError) -> [UInt8] {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            length: length,
            context: context
        )
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and fills `output` (`count >= 1`).
    public func deriveKey(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8](),
        into output: UnsafeMutableRawBufferPointer
    ) throws(X448DecafError) {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            context: context,
            into: output
        )
    }

    /// Performs a symmetric `x448decaf-v1` key exchange against `peerPublicKey` and fills `output` (`count >= 1`).
    public func deriveKey(
        peerPublicKey: PublicKey,
        context: some ContiguousBytes = [UInt8](),
        into output: inout [UInt8]
    ) throws(X448DecafError) {
        try X448Decaf.deriveKey(
            secretKey: secretKey,
            peerPublicKey: peerPublicKey,
            context: context,
            into: &output
        )
    }
}
