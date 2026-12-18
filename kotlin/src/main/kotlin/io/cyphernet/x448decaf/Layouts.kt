package io.cyphernet.x448decaf

import io.cyphernet.decaf448.Decaf448Layouts
import java.lang.foreign.MemoryLayout
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout

/** Domain separation tag absorbed as the prefix of every `x448decaf-v1` transcript (`"x448decaf-v1"`). */
const val DOMAIN_TAG: String = "x448decaf-v1"

/** Default derived shared key length in bytes (`32` bytes / 256 bits). */
const val SHARED_KEY_LEN: Int = 32

/** Operation succeeded (`0`). */
const val X448DECAF_OK: Int = 0

/** A required pointer argument was `NULL` (`-1`). */
const val X448DECAF_ERR_NULL_PTR: Int = -1

/** Secret key is zero or not canonical (`>= l`, `-2`). */
const val X448DECAF_ERR_INVALID_SECRET_KEY: Int = -2

/** Peer public key is invalid or identity (`-3`). */
const val X448DECAF_ERR_INVALID_PUBLIC_KEY: Int = -3

/** Requested derived output length is zero (`-4`). */
const val X448DECAF_ERR_INVALID_OUTPUT_LEN: Int = -4

/** Computed Diffie-Hellman shared point equaled the identity element (`-5`). */
const val X448DECAF_ERR_IDENTITY_SECRET: Int = -5

/**
 * Project Panama `MemoryLayout` definitions mirroring `include/x448decaf.h`
 * and re-referencing shared key struct layouts from [Decaf448Layouts].
 */
object X448DecafLayouts {
    private fun byteStruct(name: String, byteLen: Long): StructLayout {
        val layout = MemoryLayout.structLayout(
            MemoryLayout.sequenceLayout(byteLen, ValueLayout.JAVA_BYTE).withName("bytes"),
        ).withName(name)
        check(layout.byteSize() == byteLen) {
            "ABI size mismatch for $name: expected $byteLen, got ${layout.byteSize()}"
        }
        check(layout.byteAlignment() == 1L) {
            "ABI alignment mismatch for $name: expected 1, got ${layout.byteAlignment()}"
        }
        check(layout.byteOffset(MemoryLayout.PathElement.groupElement("bytes")) == 0L) {
            "ABI offset mismatch for $name.bytes"
        }
        return layout
    }

    /** `typedef struct { uint8_t bytes[32]; } x448decaf_shared_key_t;` */
    val SHARED_KEY_LAYOUT: StructLayout = byteStruct("x448decaf_shared_key_t", SHARED_KEY_LEN.toLong())

    /** Shared `decaf448_seckey_t` (`56` bytes, alignment `1`). */
    val SECKEY_LAYOUT: StructLayout = Decaf448Layouts.SECKEY_LAYOUT

    /** Shared `decaf448_pubkey_t` (`56` bytes, alignment `1`). */
    val PUBKEY_LAYOUT: StructLayout = Decaf448Layouts.PUBKEY_LAYOUT
}
