import Decaf448
import _CX448Decaf

/// Errors thrown by `X448Decaf` (`x448decaf-v1`) key exchange, key derivation, and `KeyPair` operations.
///
/// Protocol-level operations (`exchange`, `deriveKey`, and `fromStatus(_:)`) throw the direct
/// `x448decaf` cases (``.invalidSecretKey``, ``.invalidPublicKey``, ``.invalidOutputLength``,
/// and ``.identitySharedSecret``). Key-pair construction, hex/byte parsing, and homomorphic
/// additive tweaking on ``KeyPair`` delegate to `Decaf448` and wrap underlying failures as
/// ``.decaf448(_:)`` (matching Rust `x448decaf::Error`).
public enum X448DecafError: Error, Equatable, Hashable, Sendable, CustomStringConvertible {
    /// Secret key is zero or not canonical (`>= l`).
    case invalidSecretKey
    /// Peer public key is not a valid canonical non-identity RFC 9496 Decaf448 encoding.
    case invalidPublicKey
    /// Requested derived key output length is less than `1` byte.
    case invalidOutputLength
    /// Computed Diffie-Hellman shared point equaled the identity element.
    case identitySharedSecret
    /// An underlying `Decaf448` key parsing, validation, or additive tweaking operation failed.
    case decaf448(Decaf448Error)

    /// Wraps an underlying ``Decaf448Error`` into ``X448DecafError/decaf448(_:)``.
    @inlinable
    public init(_ error: Decaf448Error) {
        self = .decaf448(error)
    }

    public var description: String {
        switch self {
        case .invalidSecretKey:
            return "invalid X448-Decaf secret key (zero or >= l)"
        case .invalidPublicKey:
            return "invalid X448-Decaf peer public key (invalid encoding or identity)"
        case .invalidOutputLength:
            return "invalid derived key output length (must be at least 1 byte)"
        case .identitySharedSecret:
            return "computed Diffie-Hellman shared point equaled the identity element"
        case .decaf448(let error):
            return error.description
        }
    }

    /// Maps a non-zero `libx448decaf` C ABI status code to a typed ``X448DecafError``.
    public static func fromStatus(_ rc: Int32) -> X448DecafError {
        switch rc {
        case X448DECAF_ERR_INVALID_SECRET_KEY.rawValue:
            return .invalidSecretKey
        case X448DECAF_ERR_INVALID_PUBLIC_KEY.rawValue:
            return .invalidPublicKey
        case X448DECAF_ERR_INVALID_OUTPUT_LEN.rawValue:
            return .invalidOutputLength
        case X448DECAF_ERR_IDENTITY_SECRET.rawValue:
            return .identitySharedSecret
        default:
            preconditionFailure("unexpected libx448decaf C ABI status code: \(rc)")
        }
    }
}
