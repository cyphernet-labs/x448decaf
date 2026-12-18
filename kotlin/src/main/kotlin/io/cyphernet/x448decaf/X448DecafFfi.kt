package io.cyphernet.x448decaf

import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType

/**
 * Low-level Project Panama (`java.lang.foreign`) downcall bindings to all 3
 * `libx448decaf` C ABI functions declared in `include/x448decaf.h`.
 */
object X448DecafFfi {
    private val PTR = ValueLayout.ADDRESS
    private val C_INT = ValueLayout.JAVA_INT

    private fun downcall(
        symbol: String,
        descriptor: FunctionDescriptor,
        vararg options: Linker.Option,
    ): MethodHandle {
        val addr = X448DecafNative.lookup.find(symbol).orElseThrow {
            UnsatisfiedLinkError("Missing C ABI symbol `$symbol` in libx448decaf")
        }
        return X448DecafNative.linker.downcallHandle(addr, descriptor, *options)
    }

    private fun adaptSizeT(handle: MethodHandle, sizeTParamIndex: Int): MethodHandle {
        if (X448DecafNative.sizeTLayout.byteSize() == 8L) {
            return handle
        }
        val narrow = MethodHandles.explicitCastArguments(
            MethodHandles.identity(Int::class.javaPrimitiveType),
            MethodType.methodType(Int::class.javaPrimitiveType, Long::class.javaPrimitiveType),
        )
        return MethodHandles.filterArguments(handle, sizeTParamIndex, narrow)
    }

    private val mhExchange: MethodHandle = adaptSizeT(
        downcall(
            "x448decaf_exchange",
            FunctionDescriptor.of(C_INT, PTR, PTR, PTR, PTR, X448DecafNative.sizeTLayout),
        ),
        4,
    )

    private val mhDeriveKey: MethodHandle = adaptSizeT(
        adaptSizeT(
            downcall(
                "x448decaf_derive_key",
                FunctionDescriptor.of(
                    C_INT,
                    PTR,
                    X448DecafNative.sizeTLayout,
                    PTR,
                    PTR,
                    PTR,
                    X448DecafNative.sizeTLayout,
                ),
            ),
            5,
        ),
        1,
    )

    private val mhZeroize: MethodHandle = adaptSizeT(
        downcall(
            "x448decaf_zeroize",
            FunctionDescriptor.ofVoid(PTR, X448DecafNative.sizeTLayout),
            Linker.Option.critical(true),
        ),
        1,
    )

    fun exchange(
        out: MemorySegment,
        sk: MemorySegment,
        peerPk: MemorySegment,
        context: MemorySegment,
        contextLen: Long,
    ): Int = mhExchange.invokeExact(out, sk, peerPk, context, contextLen) as Int

    fun deriveKey(
        out: MemorySegment,
        outLen: Long,
        sk: MemorySegment,
        peerPk: MemorySegment,
        context: MemorySegment,
        contextLen: Long,
    ): Int = mhDeriveKey.invokeExact(out, outLen, sk, peerPk, context, contextLen) as Int

    fun zeroize(ptr: MemorySegment, len: Long) {
        mhZeroize.invokeExact(ptr, len)
    }
}
