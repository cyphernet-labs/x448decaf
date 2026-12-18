package io.cyphernet.x448decaf

import io.cyphernet.decaf448.SecretSegment
import io.cyphernet.decaf448.ctEq
import io.cyphernet.decaf448.ctIsZero
import io.cyphernet.decaf448.encodeHexLower
import io.cyphernet.decaf448.encodeHexUpper
import io.cyphernet.decaf448.readBytes
import java.lang.foreign.MemorySegment
import java.util.Arrays

/** Shared canonical 56-byte Decaf448 secret key scalar in `[1, l - 1]`. */
typealias SecretKey = io.cyphernet.decaf448.SecretKey

/** Shared canonical 56-byte non-identity RFC 9496 Decaf448 public key. */
typealias PublicKey = io.cyphernet.decaf448.PublicKey

/** Shared canonical 56-byte additive key tweak scalar in `[0, l - 1]`. */
typealias Tweak = io.cyphernet.decaf448.Tweak

/** Shared canonical Decaf448 field scalar in `[0, l - 1]`. */
typealias Scalar = io.cyphernet.decaf448.Scalar

/** Shared canonical RFC 9496 Decaf448 prime-order group element. */
typealias Element = io.cyphernet.decaf448.Element

internal val EMPTY_CONTEXT = ByteArray(0)

/**
 * Default 32-byte (256-bit) symmetric shared key derived by [exchange] or [KeyPair.exchange].
 *
 * Stored off-heap in a [SecretSegment] wiped via `decaf448_zeroize` on deterministic [close] / [zeroize]
 * or GC reachability, compared in constant time via [ctEq], and redacted in [toString].
 */
class SharedKey internal constructor(
    internal val secret: SecretSegment,
) : AutoCloseable {

    val isClosed: Boolean
        get() = secret.isClosed

    fun <R> withSegment(block: (MemorySegment) -> R): R =
        secret.withSegment({ X448DecafException.ClosedSharedKey() }, block)

    fun isZero(): Boolean = withSegment { seg ->
        val raw = readBytes(seg, SHARED_KEY_LEN)
        try {
            ctIsZero(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun toBytes(): ByteArray =
        secret.toBytes { X448DecafException.ClosedSharedKey() }

    fun toHex(): String {
        val raw = toBytes()
        return try {
            encodeHexLower(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun toUpperHex(): String {
        val raw = toBytes()
        return try {
            encodeHexUpper(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun copy(): SharedKey = withSegment { seg ->
        val out = SecretSegment.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
        out.withSegment({ X448DecafException.ClosedSharedKey() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, SHARED_KEY_LEN.toLong())
        }
        SharedKey(out)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is SharedKey || isClosed || other.isClosed) return false
        val a = toBytes()
        val b = other.toBytes()
        return try {
            ctEq(a, b)
        } finally {
            zeroize(a)
            zeroize(b)
        }
    }

    override fun hashCode(): Int {
        val raw = toBytes()
        return try {
            Arrays.hashCode(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun zeroize() {
        secret.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun toString(): String =
        if (isClosed) "SharedKey([ZEROIZED])" else "SharedKey([REDACTED])"

    companion object {
        const val LEN: Int = SHARED_KEY_LEN
    }
}

/**
 * Validated Decaf448 key pair wrapping [io.cyphernet.decaf448.KeyPair] with
 * `x448decaf-v1` Diffie-Hellman key exchange and key derivation methods.
 */
class KeyPair internal constructor(
    private val inner: io.cyphernet.decaf448.KeyPair,
) : AutoCloseable {

    val isClosed: Boolean
        get() = inner.isClosed

    fun toDecaf(): io.cyphernet.decaf448.KeyPair = inner.copy()

    fun secretKey(): SecretKey = inner.secretKey()

    fun publicKey(): PublicKey = inner.publicKey()

    @JvmOverloads
    fun exchange(peerPk: PublicKey, context: ByteArray = EMPTY_CONTEXT): SharedKey =
        exchangeKeyPair(inner, peerPk, context)

    @JvmOverloads
    fun deriveKey(peerPk: PublicKey, length: Int, context: ByteArray = EMPTY_CONTEXT): ByteArray =
        deriveKeyPair(inner, peerPk, length, context)

    fun deriveKey(peerPk: PublicKey, context: ByteArray, out: ByteArray) {
        deriveKeyPair(inner, peerPk, context, out)
    }

    @JvmOverloads
    fun deriveKeyInto(peerPk: PublicKey, out: ByteArray, context: ByteArray = EMPTY_CONTEXT) {
        deriveKeyPairInto(inner, peerPk, out, context)
    }

    fun tweakAdd(tweak: Tweak): KeyPair = KeyPair(inner.tweakAdd(tweak))

    fun copy(): KeyPair = KeyPair(inner.copy())

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is KeyPair || isClosed || other.isClosed) return false
        return inner == other.inner
    }

    override fun hashCode(): Int = inner.hashCode()

    fun zeroize() {
        inner.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun toString(): String = inner.toString()

    companion object {
        @JvmStatic
        fun fromDecaf(keyPair: io.cyphernet.decaf448.KeyPair): KeyPair = KeyPair(keyPair.copy())

        @JvmStatic
        fun fromSecretKey(secretKey: SecretKey): KeyPair =
            KeyPair(io.cyphernet.decaf448.KeyPair.fromSecretKey(secretKey))

        @JvmStatic
        fun fromBytes(bytes: ByteArray): KeyPair =
            KeyPair(io.cyphernet.decaf448.KeyPair.fromBytes(bytes))

        @JvmStatic
        fun fromWideBytes(wideBytes: ByteArray): KeyPair =
            KeyPair(io.cyphernet.decaf448.KeyPair.fromWideBytes(wideBytes))

        @JvmStatic
        fun fromBytesWide(wideBytes: ByteArray): KeyPair = fromWideBytes(wideBytes)

        @JvmStatic
        fun fromHex(hex: String): KeyPair =
            KeyPair(io.cyphernet.decaf448.KeyPair.fromHex(hex))
    }
}

/** Naming alias matching [io.cyphernet.decaf448.Keypair]. */
typealias Keypair = KeyPair
