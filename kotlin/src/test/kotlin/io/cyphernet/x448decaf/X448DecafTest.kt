package io.cyphernet.x448decaf

import io.cyphernet.decaf448.Decaf448Exception
import io.cyphernet.decaf448.PUBLIC_KEY_LEN
import io.cyphernet.decaf448.SECRET_KEY_LEN
import io.cyphernet.decaf448.TWEAK_LEN
import io.cyphernet.decaf448.WIDE_SCALAR_LEN
import io.cyphernet.decaf448.ctEq
import io.cyphernet.decaf448.ctIsZero
import io.cyphernet.decaf448.decodeHex
import io.cyphernet.decaf448.orderPublicKeys
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class X448DecafTest {
    private fun cleanHex(hex: String, expectedLen: Int): ByteArray =
        decodeHex(hex.filterNot { it.isWhitespace() }, expectedByteLen = expectedLen)

    private fun scalarFromU8(v: Int): ByteArray = ByteArray(56).also { it[0] = v.toByte() }

    private fun deterministicSeed(mulStep: Int, addBias: Int): ByteArray =
        ByteArray(112) { i -> ((i * mulStep + addBias) and 0xff).toByte() }

    private fun deterministicScalarBytes(mulStep: Int, addBias: Int, msb: Int): ByteArray =
        ByteArray(56).also { out ->
            for (i in 0 until 55) {
                out[i] = ((i * mulStep + addBias) and 0xff).toByte()
            }
            out[55] = msb.toByte()
        }

    private val scalarLMinus2Hex =
        "f14458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
    private val scalarLMinus1Hex =
        "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
    private val scalarLHex =
        "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
    private val scalarLPlus1Hex =
        "f44458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
    private val scalarPow446Hex =
        "00000000000000000000000000000000000000000000000000000000" +
            "00000000000000000000000000000000000000000000000000000040"
    private val fieldPHex =
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff"

    private val rfc9496B1Hex =
        "66666666666666666666666666666666666666666666666666666666" +
            "33333333333333333333333333333333333333333333333333333333"
    private val rfc9496B2Hex =
        "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a" +
            "c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"
    private val rfc9496B3Hex =
        "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7" +
            "f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"
    private val rfc9496B5Hex =
        "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a" +
            "20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"
    private val rfc9496B6Hex =
        "86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8" +
            "779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c"

    // All 21 invalid RFC 9496 Appendix B.2 encodings.
    private val rfc9496B2Invalid = listOf(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
        "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
        "810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70 10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d",
        "d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226 7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301",
        "9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40 fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74",
        "53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c 5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a",
        "697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3 a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80",
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
        "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
        "982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8 a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5",
        "baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee 4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574",
        "2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf 6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242",
        "f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788 388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63",
        "5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07 cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c",
    ).map { cleanHex(it, 56) }

    @Test
    fun sharedDecaf448TypeIdentityAndKeyPairInterop() {
        assertEquals(SecretKey::class, io.cyphernet.decaf448.SecretKey::class)
        assertEquals(PublicKey::class, io.cyphernet.decaf448.PublicKey::class)
        assertEquals(Tweak::class, io.cyphernet.decaf448.Tweak::class)
        assertEquals(Scalar::class, io.cyphernet.decaf448.Scalar::class)
        assertEquals(Element::class, io.cyphernet.decaf448.Element::class)
        assertEquals(KeyPair::class, Keypair::class)
        assertEquals(56, SECRET_KEY_LEN)
        assertEquals(56, PUBLIC_KEY_LEN)
        assertEquals(56, TWEAK_LEN)
        assertEquals(112, WIDE_SCALAR_LEN)

        Scalar.fromLong(2L).use { s2 ->
            Scalar.fromLong(3L).use { s3 ->
                SecretKey.fromScalar(s2).use { sk2 ->
                    io.cyphernet.decaf448.KeyPair.fromSecretKey(sk2).use { dkp2 ->
                        val pk3 = PublicKey.fromElement(Element.generator() * s3)
                        assertEquals(rfc9496B3Hex, pk3.toHex())

                        exchange(sk2, pk3).use { shared ->
                            exchangeKeyPair(dkp2, pk3).use { sharedKp ->
                                assertEquals(shared, sharedKp)
                            }
                            X448Decaf.exchangeKeyPair(dkp2, pk3).use { sharedStatic ->
                                assertEquals(shared, sharedStatic)
                            }
                            KeyPair.fromDecaf(dkp2).use { wrappedKp2 ->
                                wrappedKp2.toDecaf().use { unwrapped ->
                                    assertEquals(dkp2, unwrapped)
                                }
                                wrappedKp2.exchange(pk3).use { wrappedShared ->
                                    assertEquals(shared, wrappedShared)
                                }
                            }
                            val dkBuf = ByteArray(32)
                            deriveKeyPair(dkp2, pk3, ByteArray(0), dkBuf)
                            assertTrue(ctEq(dkBuf, shared.toBytes()))
                            assertFalse(ctIsZero(dkBuf))

                            val (lo, hi) = orderPublicKeys(dkp2.publicKey(), pk3)
                            assertEquals(pk3, lo)
                            assertEquals(dkp2.publicKey(), hi)

                            assertEquals(
                                "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
                                shared.toHex(),
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    fun deterministicReferenceVectorsMatchZigCRustAndPython() {
        SecretKey.fromBytes(scalarFromU8(2)).use { sk2 ->
            SecretKey.fromBytes(scalarFromU8(3)).use { sk3 ->
                SecretKey.fromBytes(scalarFromU8(5)).use { sk5 ->
                    val pk2 = PublicKey.fromHex(rfc9496B2Hex)
                    val pk3 = PublicKey.fromHex(rfc9496B3Hex)
                    val pk5 = PublicKey.fromHex(rfc9496B5Hex)
                    val b6 = decodeHex(rfc9496B6Hex, 56)

                    assertEquals(pk2, sk2.publicKey())
                    assertEquals(pk3, sk3.publicKey())
                    assertEquals(pk5, sk5.publicKey())

                    // Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
                    val expectedV1 =
                        decodeHex("a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9", 32)
                    exchange(sk2, pk3).use { v1Ab ->
                        X448Decaf.exchange(sk3, pk2, ByteArray(0)).use { v1Ba ->
                            assertEquals(v1Ab, v1Ba)
                            assertContentEquals(expectedV1, v1Ab.toBytes())
                            assertFalse(v1Ab.toBytes().contentEquals(b6.copyOfRange(0, 32)))
                        }
                    }
                    assertContentEquals(expectedV1, deriveKey(sk2, pk3, 32))
                    val dk32 = ByteArray(32)
                    deriveKeyInto(sk3, pk2, dk32)
                    assertContentEquals(expectedV1, dk32)

                    // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32.
                    val ctx2 = "x448decaf-test-context".encodeToByteArray()
                    val expectedV264 = decodeHex(
                        "7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657" +
                            "78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e",
                        64,
                    )
                    val expectedV232 =
                        decodeHex("18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7", 32)

                    val out64Ab = deriveKey(sk2, pk3, 64, ctx2)
                    val out64Ba = ByteArray(64)
                    X448Decaf.deriveKey(sk3, pk2, ctx2, out64Ba)
                    assertContentEquals(expectedV264, out64Ab)
                    assertContentEquals(expectedV264, out64Ba)

                    exchange(sk2, pk3, ctx2).use { v232 ->
                        assertContentEquals(expectedV232, v232.toBytes())
                        assertFalse(v232.toBytes().contentEquals(out64Ab.copyOfRange(0, 32)))
                    }

                    // Vector 3 (Self-DH): sk = 3, peer_pk = B[3], ctx = "self-dh", out_len = 32.
                    val expectedV3 =
                        decodeHex("b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f", 32)
                    exchange(sk3, pk3, "self-dh".encodeToByteArray()).use { v3 ->
                        assertContentEquals(expectedV3, v3.toBytes())
                    }

                    // Vector 4 (Multi-block > 136B SHAKE256 rate): sk_A = 3, sk_B = 5, 200B ctx, 150B out.
                    val ctx4 = ByteArray(200) { i -> ((i * 37 + 11) and 0xff).toByte() }
                    val expectedV4 = decodeHex(
                        "3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b" +
                            "bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795" +
                            "2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa" +
                            "8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b" +
                            "57f8002482b168893bf842e19502dfa415135e472229",
                        150,
                    )
                    assertContentEquals(expectedV4, deriveKey(sk3, pk5, 150, ctx4))
                    assertContentEquals(expectedV4, X448Decaf.deriveKey(sk5, pk3, 150, ctx4))

                    // Output-length boundary vectors: 1, 136 (exact rate), 137 (rate + 1), 512 bytes.
                    val out1 = deriveKey(sk2, pk3, 1)
                    assertEquals(1, out1.size)
                    assertEquals(0x74.toByte(), out1[0])

                    val expected136 = decodeHex(
                        "3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd" +
                            "cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592" +
                            "2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2" +
                            "326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005" +
                            "ad8cfcd338ecb279",
                        136,
                    )
                    val expected137 = decodeHex(
                        "00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c" +
                            "653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647" +
                            "cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a" +
                            "f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1" +
                            "88bd86f408247857c",
                        137,
                    )
                    val out136 = deriveKey(sk2, pk3, 136)
                    val out137 = deriveKey(sk2, pk3, 137)
                    assertContentEquals(expected136, out136)
                    assertContentEquals(expected137, out137)
                    assertFalse(out136.contentEquals(out137.copyOfRange(0, 136)))

                    val out512Ab = deriveKey(sk2, pk3, 512, ctx2)
                    val out512Ba = deriveKey(sk3, pk2, 512, ctx2)
                    assertEquals(512, out512Ab.size)
                    assertContentEquals(out512Ab, out512Ba)
                    assertFalse(ctIsZero(out512Ab))
                    zeroize(out512Ab)
                    X448Decaf.zeroize(out512Ba)
                    assertTrue(ctIsZero(out512Ab))
                    assertTrue(ctIsZero(out512Ba))
                }
            }
        }
    }

    @Test
    fun commutativityKeyPairEquivalenceAndBoundaryScalars() {
        KeyPair.fromWideBytes(deterministicSeed(43, 19)).use { kpA ->
            Keypair.fromBytesWide(deterministicSeed(71, 103)).use { kpB ->
                assertNotEquals(kpA.publicKey(), kpB.publicKey())
                assertNotEquals(kpA, kpB)

                kpA.secretKey().use { skA ->
                    KeyPair.fromBytes(skA.toBytes()).use { fromBytes ->
                        assertEquals(kpA, fromBytes)
                        assertEquals(kpA.hashCode(), fromBytes.hashCode())
                    }
                    KeyPair.fromHex(skA.toHex()).use { fromHex ->
                        assertEquals(kpA, fromHex)
                    }
                    KeyPair.fromSecretKey(skA).use { fromSk ->
                        assertEquals(kpA, fromSk)
                    }
                    kpA.copy().use { copied ->
                        assertEquals(kpA, copied)
                    }
                }

                val ctx = "p2p-session".encodeToByteArray()
                kpA.secretKey().use { skA ->
                    kpB.secretKey().use { skB ->
                        exchange(skA, kpB.publicKey(), ctx).use { statelessAb ->
                            exchange(skB, kpA.publicKey(), ctx).use { statelessBa ->
                                kpA.exchange(kpB.publicKey(), ctx).use { methodAb ->
                                    kpB.exchange(kpA.publicKey(), ctx).use { methodBa ->
                                        assertEquals(statelessAb, statelessBa)
                                        assertEquals(statelessAb, methodAb)
                                        assertEquals(statelessAb, methodBa)
                                    }
                                }
                            }
                        }

                        val bulkCtx = "bulk-96".encodeToByteArray()
                        val out96A = kpA.deriveKey(kpB.publicKey(), 96, bulkCtx)
                        val out96B = ByteArray(96)
                        kpB.deriveKeyInto(kpA.publicKey(), out96B, bulkCtx)
                        val out96C = ByteArray(96)
                        kpA.deriveKey(kpB.publicKey(), bulkCtx, out96C)
                        assertContentEquals(out96A, out96B)
                        assertContentEquals(out96A, out96C)
                    }
                }
            }
        }

        // Boundary scalars: (l - 1) and (l - 2).
        KeyPair.fromHex(scalarLMinus1Hex).use { kpLm1 ->
            KeyPair.fromHex(scalarLMinus2Hex).use { kpLm2 ->
                val bndCtx = "boundary".encodeToByteArray()
                kpLm1.exchange(kpLm2.publicKey(), bndCtx).use { ab ->
                    kpLm2.exchange(kpLm1.publicKey(), bndCtx).use { ba ->
                        assertEquals(ab, ba)
                    }
                }
            }
        }
    }

    @Test
    fun homomorphicAdditiveTweakingInteroperatesWithEcdh() {
        val expectedV1 = decodeHex("a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9", 32)
        val pk1 = PublicKey.fromHex(rfc9496B1Hex)
        val pk3 = PublicKey.fromHex(rfc9496B3Hex)

        SecretKey.fromBytes(scalarFromU8(1)).use { sk1 ->
            SecretKey.fromBytes(scalarFromU8(3)).use { sk3 ->
                Tweak.fromBytes(scalarFromU8(1)).use { tOne ->
                    sk1.tweakAdd(tOne).use { sk1Tw ->
                        val pk1Tw = pk1.tweakAdd(tOne)
                        exchange(sk1Tw, pk3).use { s1 ->
                            assertContentEquals(expectedV1, s1.toBytes())
                        }
                        exchange(sk3, pk1Tw).use { s2 ->
                            assertContentEquals(expectedV1, s2.toBytes())
                        }
                    }
                }
            }
        }

        // Full 446-bit keys with single-sided, double-sided, zero, wrap-around, and cancellation tweaks.
        KeyPair.fromWideBytes(deterministicSeed(31, 17)).use { kpA ->
            KeyPair.fromWideBytes(deterministicSeed(67, 211)).use { kpB ->
                Tweak.fromBytes(deterministicScalarBytes(47, 5, 0x2d)).use { t1 ->
                    Tweak.fromBytes(deterministicScalarBytes(83, 13, 0x3a)).use { t2 ->
                        kpA.tweakAdd(t1).use { kpATw ->
                            kpB.tweakAdd(t2).use { kpBTw ->
                                kpA.secretKey().use { skA ->
                                    skA.tweakAdd(t1).use { expectedSkA ->
                                        kpATw.secretKey().use { actualSkA ->
                                            assertEquals(expectedSkA, actualSkA)
                                        }
                                    }
                                }
                                assertEquals(kpA.publicKey().tweakAdd(t1), kpATw.publicKey())

                                val twCtx = "tweaked-ecdh".encodeToByteArray()
                                kpATw.exchange(kpB.publicKey(), twCtx).use { sAlice ->
                                    kpB.exchange(kpA.publicKey().tweakAdd(t1), twCtx).use { sBob ->
                                        assertEquals(sAlice, sBob)
                                    }
                                }

                                val bothCtx = "both-tweaked".encodeToByteArray()
                                kpATw.exchange(kpBTw.publicKey(), bothCtx).use { ab ->
                                    kpBTw.exchange(kpATw.publicKey(), bothCtx).use { ba ->
                                        assertEquals(ab, ba)
                                    }
                                }
                            }
                        }
                    }
                }

                Tweak.zero().use { zeroTweak ->
                    kpA.tweakAdd(zeroTweak).use { sameKp ->
                        assertEquals(kpA, sameKp)
                    }
                }

                // Wrap-around modulo l: (l - 1) + 2 == 1 -> B[1].
                KeyPair.fromHex(scalarLMinus1Hex).use { kpLm1 ->
                    Tweak.fromBytes(scalarFromU8(2)).use { tTwo ->
                        kpLm1.tweakAdd(tTwo).use { kpWrapped ->
                            SecretKey.fromBytes(scalarFromU8(1)).use { sk1 ->
                                kpWrapped.secretKey().use { wrappedSk ->
                                    assertEquals(sk1, wrappedSk)
                                }
                            }
                            assertEquals(pk1, kpWrapped.publicKey())
                            SecretKey.fromBytes(scalarFromU8(3)).use { sk3 ->
                                val wrapCtx = "wrap".encodeToByteArray()
                                kpWrapped.exchange(pk3, wrapCtx).use { sWrapA ->
                                    exchange(sk3, pk1, wrapCtx).use { sWrapB ->
                                        assertEquals(sWrapA, sWrapB)
                                    }
                                }
                            }
                        }
                    }
                }

                // Cancellation (-sk mod l) throws Decaf448Exception.InvalidSecretKey (NOT X448DecafException).
                kpA.secretKey().use { skA ->
                    skA.toScalar().use { scA ->
                        (-scA).use { negScA ->
                            Tweak.fromScalar(negScA).use { cancelTweak ->
                                val ex: Decaf448Exception = assertFailsWith<Decaf448Exception.InvalidSecretKey> {
                                    kpA.tweakAdd(cancelTweak)
                                }
                                assertFalse(ex is X448DecafException)
                            }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun contextSeparationLengthSeparationInvalidInputsAndExceptionHierarchy() {
        assertTrue(Decaf448Exception::class.java.isAssignableFrom(X448DecafException::class.java))
        assertFalse(X448DecafException::class.java.isAssignableFrom(Decaf448Exception.InvalidSecretKey::class.java))
        assertFalse(X448DecafException::class.java.isAssignableFrom(Decaf448Exception.InvalidPublicKey::class.java))
        assertFalse(Decaf448Exception.InvalidSecretKey::class.java.isAssignableFrom(X448DecafException::class.java))
        assertFalse(Decaf448Exception.InvalidPublicKey::class.java.isAssignableFrom(X448DecafException::class.java))

        // Exception hierarchy checks.
        val outLenErr = X448DecafException.fromStatus(X448DECAF_ERR_INVALID_OUTPUT_LEN)
        assertIs<X448DecafException.InvalidOutputLength>(outLenErr)
        assertIs<X448DecafException>(outLenErr)
        assertIs<Decaf448Exception>(outLenErr)

        val idErr = X448DecafException.fromStatus(X448DECAF_ERR_IDENTITY_SECRET)
        assertIs<X448DecafException.IdentitySharedSecret>(idErr)
        assertIs<X448DecafException>(idErr)

        val skErr = X448DecafException.fromStatus(X448DECAF_ERR_INVALID_SECRET_KEY)
        assertFalse(X448DecafException::class.java.isInstance(skErr))
        assertIs<Decaf448Exception.InvalidSecretKey>(skErr)

        val pkErr = X448DecafException.fromStatus(X448DECAF_ERR_INVALID_PUBLIC_KEY)
        assertFalse(X448DecafException::class.java.isInstance(pkErr))
        assertIs<Decaf448Exception.InvalidPublicKey>(pkErr)

        val fallbackErr = X448DecafException.fromStatus(-99)
        assertIs<X448DecafException>(fallbackErr)

        KeyPair.fromBytes(deterministicScalarBytes(37, 13, 0x2a)).use { kpA ->
            KeyPair.fromBytes(deterministicScalarBytes(59, 29, 0x31)).use { kpB ->
                val contexts = listOf(
                    ByteArray(0),
                    byteArrayOf(0),
                    ByteArray(8),
                    "ctx-a".encodeToByteArray(),
                    "ctx-b".encodeToByteArray(),
                )
                val keys = contexts.map { kpA.exchange(kpB.publicKey(), it) }
                try {
                    for (i in keys.indices) {
                        for (j in (i + 1) until keys.size) {
                            assertNotEquals(keys[i], keys[j])
                        }
                    }
                } finally {
                    keys.forEach { it.close() }
                }

                // Non-positive output lengths throw X448DecafException.InvalidOutputLength.
                kpA.secretKey().use { skA ->
                    for (badLen in listOf(0, -1, -1000)) {
                        val ex1 = assertFailsWith<X448DecafException.InvalidOutputLength> {
                            deriveKey(skA, kpB.publicKey(), badLen)
                        }
                        assertIs<Decaf448Exception>(ex1)
                        assertFailsWith<X448DecafException.InvalidOutputLength> {
                            kpA.deriveKey(kpB.publicKey(), badLen)
                        }
                    }
                    assertFailsWith<X448DecafException.InvalidOutputLength> {
                        deriveKeyInto(skA, kpB.publicKey(), ByteArray(0))
                    }
                    assertFailsWith<X448DecafException.InvalidOutputLength> {
                        kpA.deriveKeyInto(kpB.publicKey(), ByteArray(0))
                    }
                }
            }
        }

        // Invalid secret keys rejected by KeyPair constructors with Decaf448Exception.InvalidSecretKey.
        val badSks = listOf(
            ByteArray(56),
            decodeHex(scalarLHex, 56),
            decodeHex(scalarLPlus1Hex, 56),
            decodeHex(scalarPow446Hex, 56),
            ByteArray(56) { 0xFF.toByte() },
        )
        for (badSk in badSks) {
            val ex: Decaf448Exception = assertFailsWith<Decaf448Exception.InvalidSecretKey> { KeyPair.fromBytes(badSk) }
            assertFalse(ex is X448DecafException)
        }
        assertFailsWith<Decaf448Exception.InvalidLength> { KeyPair.fromBytes(ByteArray(55) { 1 }) }
        assertFailsWith<Decaf448Exception.InvalidLength> { KeyPair.fromWideBytes(ByteArray(64) { 1 }) }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { KeyPair.fromWideBytes(ByteArray(112)) }
        val lSeed = ByteArray(112).also { decodeHex(scalarLHex, 56).copyInto(it, 0) }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { KeyPair.fromWideBytes(lSeed) }

        // All 21 RFC 9496 B.2 invalid encodings + identity + field_p + 0xFF..FF rejected.
        for (badPk in listOf(ByteArray(56), decodeHex(fieldPHex, 56), ByteArray(56) { 0xFF.toByte() }) + rfc9496B2Invalid) {
            val ex: Decaf448Exception = assertFailsWith<Decaf448Exception.InvalidPublicKey> { PublicKey.fromBytes(badPk) }
            assertFalse(ex is X448DecafException)
        }
    }

    @Test
    fun redactionAutoCloseableZeroizeAndCallerOutputAtomicity() {
        val kpA = KeyPair.fromBytes(deterministicScalarBytes(41, 17, 0x25))
        val kpB = KeyPair.fromBytes(deterministicScalarBytes(73, 19, 0x1e))
        val pkB = kpB.publicKey()

        val shared = kpA.exchange(pkB, "hygiene".encodeToByteArray())
        assertFalse(shared.isClosed)
        assertFalse(shared.isZero())
        assertEquals("SharedKey([REDACTED])", shared.toString())

        val lowerHex = shared.toHex()
        val upperHex = shared.toUpperHex()
        assertEquals(64, lowerHex.length)
        assertEquals(lowerHex.uppercase(), upperHex)
        assertContentEquals(decodeHex(lowerHex, 32), shared.toBytes())
        assertFalse(shared.toString().contains(lowerHex))

        val kpDebug = kpA.toString()
        assertTrue(kpDebug.contains("SecretKey([REDACTED])"))
        kpA.secretKey().use { skA ->
            assertFalse(kpDebug.contains(skA.toHex()))
        }

        val sharedCopy = shared.copy()
        assertEquals(shared, sharedCopy)
        assertEquals(shared.hashCode(), sharedCopy.hashCode())

        shared.close()
        assertTrue(shared.isClosed)
        assertEquals("SharedKey([ZEROIZED])", shared.toString())
        assertNotEquals(shared, shared)
        assertNotEquals(shared, sharedCopy)
        assertFailsWith<X448DecafException.ClosedSharedKey> { shared.toBytes() }
        assertFailsWith<X448DecafException.ClosedSharedKey> { shared.toHex() }
        assertFailsWith<X448DecafException.ClosedSharedKey> { shared.isZero() }
        assertFailsWith<X448DecafException.ClosedSharedKey> { shared.copy() }
        // Idempotent close/zeroize.
        shared.close()
        sharedCopy.close()

        // Closing KeyPair wipes secret key, leaves caller output untouched on subsequent error, and is idempotent.
        kpA.close()
        assertTrue(kpA.isClosed)
        assertTrue(kpA.toString().contains("SecretKey([ZEROIZED])"))
        assertNotEquals(kpA, kpA)
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.secretKey() }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.toDecaf() }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.copy() }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.exchange(pkB) }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.deriveKey(pkB, 32) }

        val callerOut = ByteArray(48) { 0xA5.toByte() }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> {
            kpA.deriveKeyInto(pkB, callerOut, "untouched".encodeToByteArray())
        }
        assertContentEquals(ByteArray(48) { 0xA5.toByte() }, callerOut)
        kpA.close()

        // Scoped `use` on KeyPair.fromDecaf does not zeroize the original decaf448.KeyPair.
        io.cyphernet.decaf448.KeyPair.fromWideBytes(deterministicSeed(17, 5)).use { dkp ->
            val scopedKp = KeyPair.fromDecaf(dkp)
            val scopedShared: SharedKey
            scopedKp.use { kp ->
                kp.exchange(pkB, "scoped".encodeToByteArray()).use { s ->
                    assertFalse(s.isZero())
                    scopedShared = s
                }
                assertTrue(scopedShared.isClosed)
            }
            assertTrue(scopedKp.isClosed)
            assertFalse(dkp.isClosed)
            exchangeKeyPair(dkp, pkB, "still-open".encodeToByteArray()).use { s ->
                assertFalse(s.isZero())
            }
        }

        kpB.close()
    }
}
