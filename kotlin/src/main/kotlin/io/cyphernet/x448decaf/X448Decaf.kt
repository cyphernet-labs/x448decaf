package io.cyphernet.x448decaf

import io.cyphernet.decaf448.SecretSegment
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout

/**
 * Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte [SharedKey].
 *
 * Passes `sk` directly from its off-heap [SecretSegment] without staging heap secret copies,
 * stages `peerPk` via [PublicKey.withSegment], and wipes the output segment on error.
 */
@JvmOverloads
fun exchange(
    sk: SecretKey,
    peerPk: PublicKey,
    context: ByteArray = EMPTY_CONTEXT,
): SharedKey = sk.withSegment { skSeg ->
    Arena.ofConfined().use { arena ->
        val ctxSeg = stageContext(arena, context)
        try {
            val outSecret = SecretSegment.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
            val rc = try {
                peerPk.withSegment(arena) { pkSeg ->
                    outSecret.withSegment({ X448DecafException.ClosedSharedKey() }) { outSeg ->
                        X448DecafFfi.exchange(outSeg, skSeg, pkSeg, ctxSeg, context.size.toLong())
                    }
                }
            } catch (t: Throwable) {
                outSecret.close()
                throw t
            }
            if (rc != X448DECAF_OK) {
                outSecret.close()
                throw X448DecafException.fromStatus(rc)
            }
            SharedKey(outSecret)
        } finally {
            if (ctxSeg != MemorySegment.NULL) {
                zeroize(ctxSeg)
            }
        }
    }
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange and returns `length` bytes (`length >= 1`)
 * of domain-separated SHAKE256 key material.
 *
 * Distinct `length` values are bound into the transcript via `u64_le(length)` and produce
 * cryptographically independent output streams.
 */
@JvmOverloads
fun deriveKey(
    sk: SecretKey,
    peerPk: PublicKey,
    length: Int,
    context: ByteArray = EMPTY_CONTEXT,
): ByteArray = sk.withSegment { skSeg ->
    if (length <= 0) {
        throw X448DecafException.InvalidOutputLength()
    }
    val out = ByteArray(length)
    try {
        deriveKeyRaw(skSeg, peerPk, out, context)
        out
    } catch (t: Throwable) {
        zeroize(out)
        throw t
    }
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.isNotEmpty()`)
 * with domain-separated SHAKE256 key material.
 *
 * Leaves `out` completely untouched on any error.
 */
fun deriveKey(
    sk: SecretKey,
    peerPk: PublicKey,
    context: ByteArray,
    out: ByteArray,
) = deriveKeyInto(sk, peerPk, out, context)

/**
 * Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.isNotEmpty()`)
 * with domain-separated SHAKE256 key material.
 *
 * Leaves `out` completely untouched on any error.
 */
@JvmOverloads
fun deriveKeyInto(
    sk: SecretKey,
    peerPk: PublicKey,
    out: ByteArray,
    context: ByteArray = EMPTY_CONTEXT,
) = sk.withSegment { skSeg ->
    if (out.isEmpty()) {
        throw X448DecafException.InvalidOutputLength()
    }
    deriveKeyRaw(skSeg, peerPk, out, context)
}

/**
 * Performs a symmetric `x448decaf-v1` key exchange directly on a shared [io.cyphernet.decaf448.KeyPair].
 */
@JvmOverloads
fun exchangeKeyPair(
    kp: io.cyphernet.decaf448.KeyPair,
    peerPk: PublicKey,
    context: ByteArray = EMPTY_CONTEXT,
): SharedKey = kp.secretKey().use { sk ->
    exchange(sk, peerPk, context)
}

/**
 * Performs a symmetric `x448decaf-v1` key derivation directly on a shared [io.cyphernet.decaf448.KeyPair].
 */
@JvmOverloads
fun deriveKeyPair(
    kp: io.cyphernet.decaf448.KeyPair,
    peerPk: PublicKey,
    length: Int,
    context: ByteArray = EMPTY_CONTEXT,
): ByteArray = kp.secretKey().use { sk ->
    deriveKey(sk, peerPk, length, context)
}

/**
 * Performs a symmetric `x448decaf-v1` key derivation into `out` directly on a shared [io.cyphernet.decaf448.KeyPair].
 *
 * Leaves `out` completely untouched on any error.
 */
fun deriveKeyPair(
    kp: io.cyphernet.decaf448.KeyPair,
    peerPk: PublicKey,
    context: ByteArray,
    out: ByteArray,
) = deriveKeyPairInto(kp, peerPk, out, context)

/**
 * Performs a symmetric `x448decaf-v1` key derivation into `out` directly on a shared [io.cyphernet.decaf448.KeyPair].
 *
 * Leaves `out` completely untouched on any error.
 */
@JvmOverloads
fun deriveKeyPairInto(
    kp: io.cyphernet.decaf448.KeyPair,
    peerPk: PublicKey,
    out: ByteArray,
    context: ByteArray = EMPTY_CONTEXT,
) = kp.secretKey().use { sk ->
    deriveKeyInto(sk, peerPk, out, context)
}

/**
 * Securely overwrites all bytes in `bytes` with zeros in place via `x448decaf_zeroize`
 * (`Linker.Option.critical(true)`).
 */
fun zeroize(bytes: ByteArray) {
    if (bytes.isEmpty()) return
    X448DecafFfi.zeroize(MemorySegment.ofArray(bytes), bytes.size.toLong())
}

/**
 * Securely overwrites all bytes in `segment` with zeros via `x448decaf_zeroize`.
 */
fun zeroize(segment: MemorySegment) {
    if (segment == MemorySegment.NULL || segment.byteSize() == 0L) return
    X448DecafFfi.zeroize(segment, segment.byteSize())
}

private fun stageContext(arena: Arena, context: ByteArray): MemorySegment {
    if (context.isEmpty()) return MemorySegment.NULL
    val seg = arena.allocate(context.size.toLong(), 1L)
    MemorySegment.copy(context, 0, seg, ValueLayout.JAVA_BYTE, 0L, context.size)
    return seg
}

private fun deriveKeyRaw(
    skSeg: MemorySegment,
    peerPk: PublicKey,
    out: ByteArray,
    context: ByteArray,
) {
    Arena.ofConfined().use { arena ->
        val outSeg = arena.allocate(out.size.toLong(), 1L)
        val ctxSeg = stageContext(arena, context)
        try {
            val rc = peerPk.withSegment(arena) { pkSeg ->
                X448DecafFfi.deriveKey(
                    outSeg,
                    out.size.toLong(),
                    skSeg,
                    pkSeg,
                    ctxSeg,
                    context.size.toLong(),
                )
            }
            if (rc != X448DECAF_OK) {
                throw X448DecafException.fromStatus(rc)
            }
            MemorySegment.copy(outSeg, ValueLayout.JAVA_BYTE, 0L, out, 0, out.size)
        } finally {
            zeroize(outSeg)
            if (ctxSeg != MemorySegment.NULL) {
                zeroize(ctxSeg)
            }
        }
    }
}

/**
 * Java-friendly `@JvmStatic` facade mirroring top-level `io.cyphernet.x448decaf` operations.
 */
object X448Decaf {
    const val DOMAIN_TAG: String = io.cyphernet.x448decaf.DOMAIN_TAG
    const val SHARED_KEY_LEN: Int = io.cyphernet.x448decaf.SHARED_KEY_LEN

    @JvmStatic
    @JvmOverloads
    fun exchange(
        sk: SecretKey,
        peerPk: PublicKey,
        context: ByteArray = EMPTY_CONTEXT,
    ): SharedKey = io.cyphernet.x448decaf.exchange(sk, peerPk, context)

    @JvmStatic
    @JvmOverloads
    fun deriveKey(
        sk: SecretKey,
        peerPk: PublicKey,
        length: Int,
        context: ByteArray = EMPTY_CONTEXT,
    ): ByteArray = io.cyphernet.x448decaf.deriveKey(sk, peerPk, length, context)

    @JvmStatic
    fun deriveKey(
        sk: SecretKey,
        peerPk: PublicKey,
        context: ByteArray,
        out: ByteArray,
    ) = io.cyphernet.x448decaf.deriveKey(sk, peerPk, context, out)

    @JvmStatic
    @JvmOverloads
    fun deriveKeyInto(
        sk: SecretKey,
        peerPk: PublicKey,
        out: ByteArray,
        context: ByteArray = EMPTY_CONTEXT,
    ) = io.cyphernet.x448decaf.deriveKeyInto(sk, peerPk, out, context)

    @JvmStatic
    @JvmOverloads
    fun exchangeKeyPair(
        kp: io.cyphernet.decaf448.KeyPair,
        peerPk: PublicKey,
        context: ByteArray = EMPTY_CONTEXT,
    ): SharedKey = io.cyphernet.x448decaf.exchangeKeyPair(kp, peerPk, context)

    @JvmStatic
    @JvmOverloads
    fun deriveKeyPair(
        kp: io.cyphernet.decaf448.KeyPair,
        peerPk: PublicKey,
        length: Int,
        context: ByteArray = EMPTY_CONTEXT,
    ): ByteArray = io.cyphernet.x448decaf.deriveKeyPair(kp, peerPk, length, context)

    @JvmStatic
    fun deriveKeyPair(
        kp: io.cyphernet.decaf448.KeyPair,
        peerPk: PublicKey,
        context: ByteArray,
        out: ByteArray,
    ) = io.cyphernet.x448decaf.deriveKeyPair(kp, peerPk, context, out)

    @JvmStatic
    @JvmOverloads
    fun deriveKeyPairInto(
        kp: io.cyphernet.decaf448.KeyPair,
        peerPk: PublicKey,
        out: ByteArray,
        context: ByteArray = EMPTY_CONTEXT,
    ) = io.cyphernet.x448decaf.deriveKeyPairInto(kp, peerPk, out, context)

    @JvmStatic
    fun zeroize(bytes: ByteArray) = io.cyphernet.x448decaf.zeroize(bytes)

    @JvmStatic
    fun zeroize(segment: MemorySegment) = io.cyphernet.x448decaf.zeroize(segment)
}
