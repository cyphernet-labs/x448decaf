//go:build x448decaf_static

package x448decaf

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/zig/decaf448_include -I${SRCDIR}/include
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_arm64/libx448decaf.a
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_amd64/libx448decaf.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/prebuilt/linux_amd64/libx448decaf.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/prebuilt/linux_arm64/libx448decaf.a
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/prebuilt/windows_amd64/libx448decaf.a
#cgo windows,arm64 LDFLAGS: ${SRCDIR}/prebuilt/windows_arm64/libx448decaf.a

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "x448decaf.h"

#define X448_ALIGNOF(T) offsetof(struct { char c; T x; }, x)

static size_t c_sizeof_seckey(void)     { return sizeof(decaf448_seckey_t); }
static size_t c_alignof_seckey(void)    { return X448_ALIGNOF(decaf448_seckey_t); }
static size_t c_sizeof_pubkey(void)     { return sizeof(decaf448_pubkey_t); }
static size_t c_alignof_pubkey(void)    { return X448_ALIGNOF(decaf448_pubkey_t); }
static size_t c_sizeof_shared_key(void) { return sizeof(x448decaf_shared_key_t); }
static size_t c_alignof_shared_key(void){ return X448_ALIGNOF(x448decaf_shared_key_t); }
*/
import "C"

import "unsafe"

// NativeHandle returns 0 when statically linked against prebuilt libx448decaf.a.
func NativeHandle() uintptr {
	return 0
}

func cCalloc(size uintptr) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		panic("x448decaf: out of native memory in calloc")
	}
	return ptr
}

func cFree(ptr unsafe.Pointer) {
	if ptr != nil {
		C.free(ptr)
	}
}

func rawStructLayouts() [3]struct{ size, align int } {
	return [3]struct{ size, align int }{
		{int(C.c_sizeof_seckey()), int(C.c_alignof_seckey())},
		{int(C.c_sizeof_pubkey()), int(C.c_alignof_pubkey())},
		{int(C.c_sizeof_shared_key()), int(C.c_alignof_shared_key())},
	}
}

func rawExchange(out, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	return int(C.x448decaf_exchange(
		(*C.x448decaf_shared_key_t)(out),
		(*C.decaf448_seckey_t)(sk),
		(*C.decaf448_pubkey_t)(peerPk),
		(*C.uint8_t)(context),
		C.size_t(contextLen),
	))
}

func rawDeriveKey(out unsafe.Pointer, outLen uintptr, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	return int(C.x448decaf_derive_key(
		(*C.uint8_t)(out),
		C.size_t(outLen),
		(*C.decaf448_seckey_t)(sk),
		(*C.decaf448_pubkey_t)(peerPk),
		(*C.uint8_t)(context),
		C.size_t(contextLen),
	))
}

func rawZeroize(ptr unsafe.Pointer, n uintptr) {
	C.x448decaf_zeroize(ptr, C.size_t(n))
}
