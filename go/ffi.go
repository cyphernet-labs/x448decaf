package x448decaf

import (
	"fmt"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// Protocol domain separation tag and canonical encoded byte lengths matching
// include/x448decaf.h and include/decaf448.h.
const (
	DomainTag     = "x448decaf-v1"
	SharedKeyLen  = 32
	ScalarLen     = decaf448.ScalarLen
	WideScalarLen = decaf448.WideScalarLen
	ElementLen    = decaf448.ElementLen
	SecretKeyLen  = decaf448.SecretKeyLen
	PublicKeyLen  = decaf448.PublicKeyLen
	TweakLen      = decaf448.TweakLen
)

// C ABI x448decaf_status_t status codes matching include/x448decaf.h.
const (
	StatusOK                = 0
	ErrCodeNullPtr          = -1
	ErrCodeInvalidSecretKey = -2
	ErrCodeInvalidPublicKey = -3
	ErrCodeInvalidOutputLen = -4
	ErrCodeIdentitySecret   = -5
)

// StructLayout describes a verified C ABI struct layout.
type StructLayout = decaf448.StructLayout

// PlatformInfo describes the current host target for native library builds.
type PlatformInfo = decaf448.PlatformInfo

// DetectPlatform returns PlatformInfo for runtime.GOOS and runtime.GOARCH.
func DetectPlatform() (PlatformInfo, error) {
	return decaf448.DetectPlatform()
}

// Verified C ABI struct layouts from include/x448decaf.h and include/decaf448.h.
var (
	SecKeyLayout    StructLayout
	PubKeyLayout    StructLayout
	SharedKeyLayout StructLayout
)

func init() {
	raw := rawStructLayouts()
	specs := []struct {
		dst          *StructLayout
		name         string
		expectedSize int
		actual       struct{ size, align int }
	}{
		{&SecKeyLayout, "decaf448_seckey_t", SecretKeyLen, raw[0]},
		{&PubKeyLayout, "decaf448_pubkey_t", PublicKeyLen, raw[1]},
		{&SharedKeyLayout, "x448decaf_shared_key_t", SharedKeyLen, raw[2]},
	}

	for _, s := range specs {
		if s.actual.size != s.expectedSize || s.actual.align != 1 {
			panic(fmt.Sprintf(
				"x448decaf ABI mismatch for %s: expected size=%d align=1, got size=%d align=%d",
				s.name, s.expectedSize, s.actual.size, s.actual.align,
			))
		}
		*s.dst = StructLayout{
			Name:      s.name,
			ByteSize:  s.actual.size,
			ByteAlign: s.actual.align,
		}
	}
}

// Low-level C ABI wrappers over all 3 libx448decaf exports.

func FfiExchange(out, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	return rawExchange(out, sk, peerPk, context, contextLen)
}

func FfiDeriveKey(out unsafe.Pointer, outLen uintptr, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	return rawDeriveKey(out, outLen, sk, peerPk, context, contextLen)
}

func FfiZeroize(ptr unsafe.Pointer, n uintptr) {
	rawZeroize(ptr, n)
}
