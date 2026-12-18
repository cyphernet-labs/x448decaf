package io.cyphernet.x448decaf

import io.cyphernet.decaf448.Decaf448Layouts
import io.cyphernet.decaf448.decodeHex
import io.cyphernet.decaf448.readBytes
import io.cyphernet.decaf448.stageBytes
import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame

class X448DecafFfiTest {
    private fun cleanHex(hex: String, expectedLen: Int): ByteArray =
        decodeHex(hex.filterNot { it.isWhitespace() }, expectedByteLen = expectedLen)

    private fun scalarFromU8(v: Int): ByteArray = ByteArray(56).also { it[0] = v.toByte() }

    private val scalarLBytes = cleanHex(
        "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )
    private val scalarLPlus1Bytes = cleanHex(
        "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )
    private val scalarPow446Bytes = cleanHex(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000" +
            "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
        56,
    )
    private val fieldPBytes = cleanHex(
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" +
            "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )
    private val rfc9496B3Bytes = cleanHex(
        "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7" +
            "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc",
        56,
    )
    private val rfc9496B5Bytes = cleanHex(
        "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a" +
            "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e",
        56,
    )

    private val invalidEncodings = listOf(
        cleanHex(
            "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" +
                "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
            56,
        ),
        cleanHex(
            "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443" +
                "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
            56,
        ),
        fieldPBytes,
        ByteArray(56) { 0xFF.toByte() },
        cleanHex(
            "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" +
                "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
            56,
        ),
        cleanHex(
            "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6" +
                "cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
            56,
        ),
        cleanHex(
            "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" +
                "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
            56,
        ),
        cleanHex(
            "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4" +
                "40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
            56,
        ),
    )

    @Test
    fun structLayoutsAndConstantsMatchCAbi() {
        assertEquals("x448decaf-v1", DOMAIN_TAG)
        assertEquals("x448decaf-v1", X448Decaf.DOMAIN_TAG)
        assertEquals(32, SHARED_KEY_LEN)
        assertEquals(32, X448Decaf.SHARED_KEY_LEN)
        assertEquals(32, SharedKey.LEN)

        assertEquals(0, X448DECAF_OK)
        assertEquals(-1, X448DECAF_ERR_NULL_PTR)
        assertEquals(-2, X448DECAF_ERR_INVALID_SECRET_KEY)
        assertEquals(-3, X448DECAF_ERR_INVALID_PUBLIC_KEY)
        assertEquals(-4, X448DECAF_ERR_INVALID_OUTPUT_LEN)
        assertEquals(-5, X448DECAF_ERR_IDENTITY_SECRET)

        assertEquals(32L, X448DecafLayouts.SHARED_KEY_LAYOUT.byteSize())
        assertEquals(1L, X448DecafLayouts.SHARED_KEY_LAYOUT.byteAlignment())
        assertEquals(
            0L,
            X448DecafLayouts.SHARED_KEY_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("bytes")),
        )
        assertEquals("x448decaf_shared_key_t", X448DecafLayouts.SHARED_KEY_LAYOUT.name().orElse(""))

        assertSame(Decaf448Layouts.SECKEY_LAYOUT, X448DecafLayouts.SECKEY_LAYOUT)
        assertSame(Decaf448Layouts.PUBKEY_LAYOUT, X448DecafLayouts.PUBKEY_LAYOUT)
        assertEquals(56L, X448DecafLayouts.SECKEY_LAYOUT.byteSize())
        assertEquals(1L, X448DecafLayouts.SECKEY_LAYOUT.byteAlignment())
        assertEquals(56L, X448DecafLayouts.PUBKEY_LAYOUT.byteSize())
        assertEquals(1L, X448DecafLayouts.PUBKEY_LAYOUT.byteAlignment())
    }

    @Test
    fun nullGuardsZeroOutputLengthAndErrorAtomicity() {
        Arena.ofConfined().use { arena ->
            val nul = MemorySegment.NULL
            val sk = stageBytes(arena, X448DecafLayouts.SECKEY_LAYOUT, scalarFromU8(2))
            val pk = stageBytes(arena, X448DecafLayouts.PUBKEY_LAYOUT, rfc9496B3Bytes)
            val skBad = stageBytes(arena, X448DecafLayouts.SECKEY_LAYOUT, ByteArray(56))
            val pkBad = stageBytes(arena, X448DecafLayouts.PUBKEY_LAYOUT, ByteArray(56))
            val ctxBytes = "ctx".encodeToByteArray()
            val ctx = arena.allocate(ctxBytes.size.toLong(), 1L).also {
                MemorySegment.copy(ctxBytes, 0, it, ValueLayout.JAVA_BYTE, 0L, ctxBytes.size)
            }

            val sentinel32 = ByteArray(32) { 0xA5.toByte() }
            val outEx = stageBytes(arena, X448DecafLayouts.SHARED_KEY_LAYOUT, sentinel32)

            // x448decaf_exchange null pointer guards.
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(nul, sk, pk, ctx, ctxBytes.size.toLong()))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(nul, sk, pk, nul, 0L))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(outEx, nul, pk, ctx, ctxBytes.size.toLong()))
            assertContentEquals(sentinel32, readBytes(outEx, 32))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(outEx, sk, nul, ctx, ctxBytes.size.toLong()))
            assertContentEquals(sentinel32, readBytes(outEx, 32))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(outEx, sk, pk, nul, 1L))
            assertContentEquals(sentinel32, readBytes(outEx, 32))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.exchange(outEx, sk, pk, nul, 200L))
            assertContentEquals(sentinel32, readBytes(outEx, 32))

            // x448decaf_derive_key null pointer guards & zero output length.
            val sentinel48 = ByteArray(48) { 0x5A.toByte() }
            val outDk = arena.allocate(48L, 1L).also {
                MemorySegment.copy(sentinel48, 0, it, ValueLayout.JAVA_BYTE, 0L, 48)
            }
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(nul, 32L, sk, pk, ctx, ctxBytes.size.toLong()))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(nul, 0L, sk, pk, nul, 0L))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(outDk, 32L, nul, pk, ctx, ctxBytes.size.toLong()))
            assertContentEquals(sentinel48, readBytes(outDk, 48))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(outDk, 32L, sk, nul, ctx, ctxBytes.size.toLong()))
            assertContentEquals(sentinel48, readBytes(outDk, 48))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(outDk, 32L, sk, pk, nul, 1L))
            assertContentEquals(sentinel48, readBytes(outDk, 48))
            assertEquals(X448DECAF_ERR_NULL_PTR, X448DecafFfi.deriveKey(outDk, 0L, sk, pk, nul, 5L))
            assertContentEquals(sentinel48, readBytes(outDk, 48))

            assertEquals(X448DECAF_ERR_INVALID_OUTPUT_LEN, X448DecafFfi.deriveKey(outDk, 0L, sk, pk, nul, 0L))
            assertContentEquals(sentinel48, readBytes(outDk, 48))
            assertEquals(
                X448DECAF_ERR_INVALID_OUTPUT_LEN,
                X448DecafFfi.deriveKey(outDk, 0L, skBad, pkBad, ctx, ctxBytes.size.toLong()),
            )
            assertContentEquals(sentinel48, readBytes(outDk, 48))

            // Empty context equivalence: (NULL, 0) == (non-null, 0) != ("\x00", 1).
            val kNullEmpty = arena.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
            val kPtrEmpty = arena.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
            val kZeroByte = arena.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
            val zeroByteSeg = arena.allocate(1L, 1L).also { it.fill(0) }
            assertEquals(X448DECAF_OK, X448DecafFfi.exchange(kNullEmpty, sk, pk, nul, 0L))
            assertEquals(X448DECAF_OK, X448DecafFfi.exchange(kPtrEmpty, sk, pk, ctx, 0L))
            assertEquals(X448DECAF_OK, X448DecafFfi.exchange(kZeroByte, sk, pk, zeroByteSeg, 1L))
            assertContentEquals(readBytes(kNullEmpty, 32), readBytes(kPtrEmpty, 32))
            assertFalse(readBytes(kNullEmpty, 32).contentEquals(readBytes(kZeroByte, 32)))

            // Invalid secret keys leave outputs untouched.
            val invalidSks = listOf(
                ByteArray(56),
                scalarLBytes,
                scalarLPlus1Bytes,
                scalarPow446Bytes,
                ByteArray(56) { 0xFF.toByte() },
            )
            for (badSkBytes in invalidSks) {
                val badSkSeg = stageBytes(arena, X448DecafLayouts.SECKEY_LAYOUT, badSkBytes)
                MemorySegment.copy(sentinel32, 0, outEx, ValueLayout.JAVA_BYTE, 0L, 32)
                MemorySegment.copy(sentinel48, 0, outDk, ValueLayout.JAVA_BYTE, 0L, 48)
                assertEquals(
                    X448DECAF_ERR_INVALID_SECRET_KEY,
                    X448DecafFfi.exchange(outEx, badSkSeg, pk, ctx, ctxBytes.size.toLong()),
                )
                assertContentEquals(sentinel32, readBytes(outEx, 32))
                assertEquals(
                    X448DECAF_ERR_INVALID_SECRET_KEY,
                    X448DecafFfi.deriveKey(outDk, 48L, badSkSeg, pk, ctx, ctxBytes.size.toLong()),
                )
                assertContentEquals(sentinel48, readBytes(outDk, 48))
            }

            // Identity + RFC 9496 B.2 invalid public keys leave outputs untouched.
            for (badPkBytes in listOf(ByteArray(56)) + invalidEncodings) {
                val badPkSeg = stageBytes(arena, X448DecafLayouts.PUBKEY_LAYOUT, badPkBytes)
                MemorySegment.copy(sentinel32, 0, outEx, ValueLayout.JAVA_BYTE, 0L, 32)
                MemorySegment.copy(sentinel48, 0, outDk, ValueLayout.JAVA_BYTE, 0L, 48)
                assertEquals(
                    X448DECAF_ERR_INVALID_PUBLIC_KEY,
                    X448DecafFfi.exchange(outEx, sk, badPkSeg, ctx, ctxBytes.size.toLong()),
                )
                assertContentEquals(sentinel32, readBytes(outEx, 32))
                assertEquals(
                    X448DECAF_ERR_INVALID_PUBLIC_KEY,
                    X448DecafFfi.deriveKey(outDk, 48L, sk, badPkSeg, ctx, ctxBytes.size.toLong()),
                )
                assertContentEquals(sentinel48, readBytes(outDk, 48))
            }
        }
    }

    @Test
    fun pointerAliasingSafetyAndZeroize() {
        Arena.ofConfined().use { arena ->
            val skBytes = scalarFromU8(3)
            val pkBytes = rfc9496B5Bytes
            val ctxLong = ByteArray(200) { i -> ((i * 37 + 11) and 0xff).toByte() }

            val skRef = stageBytes(arena, X448DecafLayouts.SECKEY_LAYOUT, skBytes)
            val pkRef = stageBytes(arena, X448DecafLayouts.PUBKEY_LAYOUT, pkBytes)
            val ctxRef = arena.allocate(200L, 1L).also {
                MemorySegment.copy(ctxLong, 0, it, ValueLayout.JAVA_BYTE, 0L, 200)
            }

            val refExSeg = arena.allocate(X448DecafLayouts.SHARED_KEY_LAYOUT)
            assertEquals(X448DECAF_OK, X448DecafFfi.exchange(refExSeg, skRef, pkRef, ctxRef, 200L))
            val refEx = readBytes(refExSeg, 32)

            fun refDerive(len: Int): ByteArray {
                val seg = arena.allocate(len.toLong(), 1L)
                assertEquals(X448DECAF_OK, X448DecafFfi.deriveKey(seg, len.toLong(), skRef, pkRef, ctxRef, 200L))
                return readBytes(seg, len)
            }

            val ref56 = refDerive(56)
            val ref200 = refDerive(200)
            val ref312 = refDerive(312)
            val ref320 = refDerive(320)

            // 1. x448decaf_exchange: out overlaps sk, peer_pk, and multi-block context.
            val slab96 = arena.allocate(96L, 1L)
            slab96.fill(0xCC.toByte())
            MemorySegment.copy(skBytes, 0, slab96, ValueLayout.JAVA_BYTE, 16L, 56)
            assertEquals(
                X448DECAF_OK,
                X448DecafFfi.exchange(
                    slab96.asSlice(16L, 32L),
                    slab96.asSlice(16L, 56L),
                    pkRef,
                    ctxRef,
                    200L,
                ),
            )
            assertContentEquals(refEx, readBytes(slab96.asSlice(16L, 32L), 32))
            assertContentEquals(ByteArray(16) { 0xCC.toByte() }, readBytes(slab96.asSlice(0L, 16L), 16))
            assertContentEquals(ByteArray(24) { 0xCC.toByte() }, readBytes(slab96.asSlice(72L, 24L), 24))

            slab96.fill(0xDD.toByte())
            MemorySegment.copy(pkBytes, 0, slab96, ValueLayout.JAVA_BYTE, 16L, 56)
            assertEquals(
                X448DECAF_OK,
                X448DecafFfi.exchange(
                    slab96.asSlice(4L, 32L),
                    skRef,
                    slab96.asSlice(16L, 56L),
                    ctxRef,
                    200L,
                ),
            )
            assertContentEquals(refEx, readBytes(slab96.asSlice(4L, 32L), 32))
            assertContentEquals(ByteArray(4) { 0xDD.toByte() }, readBytes(slab96.asSlice(0L, 4L), 4))

            val slab240 = arena.allocate(240L, 1L)
            slab240.fill(0xEE.toByte())
            MemorySegment.copy(ctxLong, 0, slab240, ValueLayout.JAVA_BYTE, 20L, 200)
            assertEquals(
                X448DECAF_OK,
                X448DecafFfi.exchange(
                    slab240.asSlice(120L, 32L),
                    skRef,
                    pkRef,
                    slab240.asSlice(20L, 200L),
                    200L,
                ),
            )
            assertContentEquals(refEx, readBytes(slab240.asSlice(120L, 32L), 32))

            // 2. x448decaf_derive_key: out == sk, out == peer_pk, out == context, and contiguous [sk|peer_pk|context].
            val skInPlace = stageBytes(arena, X448DecafLayouts.SECKEY_LAYOUT, skBytes)
            assertEquals(X448DECAF_OK, X448DecafFfi.deriveKey(skInPlace, 56L, skInPlace, pkRef, ctxRef, 200L))
            assertContentEquals(ref56, readBytes(skInPlace, 56))

            val pkInPlace = stageBytes(arena, X448DecafLayouts.PUBKEY_LAYOUT, pkBytes)
            assertEquals(X448DECAF_OK, X448DecafFfi.deriveKey(pkInPlace, 56L, skRef, pkInPlace, ctxRef, 200L))
            assertContentEquals(ref56, readBytes(pkInPlace, 56))

            val ctxInPlace = arena.allocate(200L, 1L).also {
                MemorySegment.copy(ctxLong, 0, it, ValueLayout.JAVA_BYTE, 0L, 200)
            }
            assertEquals(X448DECAF_OK, X448DecafFfi.deriveKey(ctxInPlace, 200L, skRef, pkRef, ctxInPlace, 200L))
            assertContentEquals(ref200, readBytes(ctxInPlace, 200))

            val slab352 = arena.allocate(352L, 1L)
            slab352.fill(0xBB.toByte())
            MemorySegment.copy(skBytes, 0, slab352, ValueLayout.JAVA_BYTE, 16L, 56)
            MemorySegment.copy(pkBytes, 0, slab352, ValueLayout.JAVA_BYTE, 72L, 56)
            MemorySegment.copy(ctxLong, 0, slab352, ValueLayout.JAVA_BYTE, 128L, 200)
            assertEquals(
                X448DECAF_OK,
                X448DecafFfi.deriveKey(
                    slab352.asSlice(16L, 312L),
                    312L,
                    slab352.asSlice(16L, 56L),
                    slab352.asSlice(72L, 56L),
                    slab352.asSlice(128L, 200L),
                    200L,
                ),
            )
            assertContentEquals(ref312, readBytes(slab352.asSlice(16L, 312L), 312))
            assertContentEquals(ByteArray(16) { 0xBB.toByte() }, readBytes(slab352.asSlice(0L, 16L), 16))
            assertContentEquals(ByteArray(24) { 0xBB.toByte() }, readBytes(slab352.asSlice(328L, 24L), 24))

            slab352.fill(0xBB.toByte())
            MemorySegment.copy(skBytes, 0, slab352, ValueLayout.JAVA_BYTE, 16L, 56)
            MemorySegment.copy(pkBytes, 0, slab352, ValueLayout.JAVA_BYTE, 72L, 56)
            MemorySegment.copy(ctxLong, 0, slab352, ValueLayout.JAVA_BYTE, 128L, 200)
            assertEquals(
                X448DECAF_OK,
                X448DecafFfi.deriveKey(
                    slab352.asSlice(8L, 320L),
                    320L,
                    slab352.asSlice(16L, 56L),
                    slab352.asSlice(72L, 56L),
                    slab352.asSlice(128L, 200L),
                    200L,
                ),
            )
            assertContentEquals(ref320, readBytes(slab352.asSlice(8L, 320L), 320))
            assertContentEquals(ByteArray(8) { 0xBB.toByte() }, readBytes(slab352.asSlice(0L, 8L), 8))
            assertContentEquals(ByteArray(24) { 0xBB.toByte() }, readBytes(slab352.asSlice(328L, 24L), 24))

            // 3. Odd-offset unaligned aliasing across sk, peer_pk, context, and out.
            val ctxOdd = ByteArray(201) { i -> ((i * 41 + 7) and 0xff).toByte() }
            val ctxOddSeg = arena.allocate(201L, 1L).also {
                MemorySegment.copy(ctxOdd, 0, it, ValueLayout.JAVA_BYTE, 0L, 201)
            }
            val ref333Seg = arena.allocate(333L, 1L)
            assertEquals(X448DECAF_OK, X448DecafFfi.deriveKey(ref333Seg, 333L, skRef, pkRef, ctxOddSeg, 201L))
            val ref333 = readBytes(ref333Seg, 333)

            for (off in listOf(1L, 3L, 5L, 7L)) {
                val oddSlab = arena.allocate(8L + 333L + 1L, 1L)
                oddSlab.fill(0xC5.toByte())
                MemorySegment.copy(skBytes, 0, oddSlab, ValueLayout.JAVA_BYTE, off, 56)
                MemorySegment.copy(pkBytes, 0, oddSlab, ValueLayout.JAVA_BYTE, off + 56L, 56)
                MemorySegment.copy(ctxOdd, 0, oddSlab, ValueLayout.JAVA_BYTE, off + 112L, 201)
                assertEquals(
                    X448DECAF_OK,
                    X448DecafFfi.deriveKey(
                        oddSlab.asSlice(off, 333L),
                        333L,
                        oddSlab.asSlice(off, 56L),
                        oddSlab.asSlice(off + 56L, 56L),
                        oddSlab.asSlice(off + 112L, 201L),
                        201L,
                    ),
                )
                assertContentEquals(ref333, readBytes(oddSlab.asSlice(off, 333L), 333))
                assertEquals(0xC5.toByte(), oddSlab.get(ValueLayout.JAVA_BYTE, 0L))
            }

            // 4. Error path with aliased buffers leaves every byte untouched.
            val errSlab = arena.allocate(128L, 1L)
            errSlab.fill(0x69.toByte())
            MemorySegment.copy(scalarLBytes, 0, errSlab, ValueLayout.JAVA_BYTE, 0L, 56)
            MemorySegment.copy(pkBytes, 0, errSlab, ValueLayout.JAVA_BYTE, 56L, 56)
            val snapshot = readBytes(errSlab, 128)
            assertEquals(
                X448DECAF_ERR_INVALID_SECRET_KEY,
                X448DecafFfi.exchange(
                    errSlab.asSlice(0L, 32L),
                    errSlab.asSlice(0L, 56L),
                    errSlab.asSlice(56L, 56L),
                    errSlab,
                    128L,
                ),
            )
            assertContentEquals(snapshot, readBytes(errSlab, 128))

            // 5. x448decaf_zeroize null/zero-length safety and exact slice wiping.
            X448DecafFfi.zeroize(MemorySegment.NULL, 0L)
            X448DecafFfi.zeroize(MemorySegment.NULL, 64L)
            zeroize(MemorySegment.NULL)
            zeroize(ByteArray(0))

            val wipeSeg = arena.allocate(64L, 1L).also { it.fill(0xCC.toByte()) }
            X448DecafFfi.zeroize(wipeSeg, 0L)
            assertContentEquals(ByteArray(64) { 0xCC.toByte() }, readBytes(wipeSeg, 64))

            X448DecafFfi.zeroize(wipeSeg.asSlice(8L, 32L), 32L)
            assertContentEquals(ByteArray(8) { 0xCC.toByte() }, readBytes(wipeSeg.asSlice(0L, 8L), 8))
            assertContentEquals(ByteArray(32), readBytes(wipeSeg.asSlice(8L, 32L), 32))
            assertContentEquals(ByteArray(24) { 0xCC.toByte() }, readBytes(wipeSeg.asSlice(40L, 24L), 24))

            zeroize(wipeSeg)
            assertContentEquals(ByteArray(64), readBytes(wipeSeg, 64))
        }
    }
}
