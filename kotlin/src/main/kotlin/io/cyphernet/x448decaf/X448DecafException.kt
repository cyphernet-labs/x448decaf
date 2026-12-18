package io.cyphernet.x448decaf

import io.cyphernet.decaf448.Decaf448Exception

/**
 * Base exception thrown by `x448decaf-v1` key exchange and key derivation operations.
 *
 * Extends [Decaf448Exception] while keeping [Decaf448Exception.InvalidSecretKey] and
 * [Decaf448Exception.InvalidPublicKey] as sibling subclasses of [Decaf448Exception].
 */
open class X448DecafException(
    message: String,
    cause: Throwable? = null,
) : Decaf448Exception(message, cause) {

    /** Requested derived key output length is non-positive (`<= 0`). */
    class InvalidOutputLength(
        message: String = "invalid derived key output length (must be at least 1 byte)",
    ) : X448DecafException(message)

    /** Computed Diffie-Hellman shared point equaled the identity element. */
    class IdentitySharedSecret(
        message: String = "computed Diffie-Hellman shared point equaled the identity element",
    ) : X448DecafException(message)

    /** [SharedKey] has already been zeroized / closed. */
    class ClosedSharedKey(
        message: String = "SharedKey has been zeroized",
    ) : X448DecafException(message)

    companion object {
        /**
         * Maps a non-zero `libx448decaf` C ABI status code to a typed [Decaf448Exception].
         */
        @JvmStatic
        fun fromStatus(rc: Int): Decaf448Exception = when (rc) {
            X448DECAF_ERR_INVALID_SECRET_KEY -> Decaf448Exception.InvalidSecretKey()
            X448DECAF_ERR_INVALID_PUBLIC_KEY -> Decaf448Exception.InvalidPublicKey()
            X448DECAF_ERR_INVALID_OUTPUT_LEN -> InvalidOutputLength()
            X448DECAF_ERR_IDENTITY_SECRET -> IdentitySharedSecret()
            else -> IllegalStateException("unexpected libx448decaf C ABI status code: $rc").let {
                X448DecafException(it.message ?: "FFI error", it)
            }
        }
    }
}
