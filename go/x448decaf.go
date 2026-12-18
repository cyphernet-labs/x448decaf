package x448decaf

import (
	"runtime"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// Shared Decaf448 types re-exported as identical Go type aliases so libdecaf448
// and libx448decaf interoperate with zero duplicate key types.
type (
	Scalar       = decaf448.Scalar
	Element      = decaf448.Element
	SecretKey    = decaf448.SecretKey
	PublicKey    = decaf448.PublicKey
	Tweak        = decaf448.Tweak
	SecretBuffer = decaf448.SecretBuffer
)

// Re-exported Decaf448 key and tweak constructors.
var (
	SecretKeyFromBytes     = decaf448.SecretKeyFromBytes
	SecretKeyFromWideBytes = decaf448.SecretKeyFromWideBytes
	SecretKeyFromBytesWide = decaf448.SecretKeyFromBytesWide
	SecretKeyFromScalar    = decaf448.SecretKeyFromScalar
	SecretKeyFromHex       = decaf448.SecretKeyFromHex
	ValidateSecretKey      = decaf448.ValidateSecretKey

	PublicKeyFromSecretKey = decaf448.PublicKeyFromSecretKey
	PublicKeyFromBytes     = decaf448.PublicKeyFromBytes
	PublicKeyFromHex       = decaf448.PublicKeyFromHex
	PublicKeyFromElement   = decaf448.PublicKeyFromElement
	ValidatePublicKey      = decaf448.ValidatePublicKey

	TweakZero          = decaf448.TweakZero
	TweakFromBytes     = decaf448.TweakFromBytes
	TweakFromWideBytes = decaf448.TweakFromWideBytes
	TweakFromBytesWide = decaf448.TweakFromBytesWide
	TweakFromScalar    = decaf448.TweakFromScalar
	TweakFromHex       = decaf448.TweakFromHex
	ValidateTweak      = decaf448.ValidateTweak

	OrderPublicKeys       = decaf448.OrderPublicKeys
	SortPublicKeysInPlace = decaf448.SortPublicKeysInPlace
	SortPublicKeys        = decaf448.SortPublicKeys

	ConstantTimeEqual  = decaf448.ConstantTimeEqual
	CtEq               = decaf448.CtEq
	ConstantTimeIsZero = decaf448.ConstantTimeIsZero
	CtIsZero           = decaf448.CtIsZero

	EncodeHex      = decaf448.EncodeHex
	EncodeHexLower = decaf448.EncodeHexLower
	EncodeHexUpper = decaf448.EncodeHexUpper
	DecodeHex      = decaf448.DecodeHex
)

// Zeroize securely overwrites all bytes in b in place via x448decaf_zeroize.
// Safe no-op on empty slices.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	FfiZeroize(unsafe.Pointer(&b[0]), uintptr(len(b)))
	runtime.KeepAlive(b)
}

// ZeroizePtr securely overwrites n bytes at ptr with zeros via x448decaf_zeroize.
func ZeroizePtr(ptr unsafe.Pointer, n uintptr) {
	if ptr == nil || n == 0 {
		return
	}
	FfiZeroize(ptr, n)
}

func contextPtrLen(context []byte) (unsafe.Pointer, uintptr) {
	if len(context) == 0 {
		return nil, 0
	}
	return unsafe.Pointer(&context[0]), uintptr(len(context))
}

// Exchange performs a symmetric x448decaf-v1 key exchange and returns an
// off-heap 32-byte SharedKey.
//
// Always derives pk_self = sk * G internally so both public keys are
// authentically bound into the SHAKE256 transcript, passes sk's off-heap
// pointer directly without Go-heap staging, and wipes/frees the output buffer
// on error.
func Exchange(sk *SecretKey, peerPk PublicKey, context []byte) (*SharedKey, error) {
	if sk == nil {
		return nil, ErrInvalidSecretKey
	}
	// Ensure libx448decaf is loaded before allocating the output SecretBuffer.
	_ = NativeHandle()

	pkRaw := peerPk.BytesArray()
	ctxPtr, ctxLen := contextPtrLen(context)
	outBuf := decaf448.AllocSecretBuffer(SharedKeyLen)

	var rc int
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		return outBuf.WithPtr(ErrClosedSharedKey, func(outPtr unsafe.Pointer) error {
			rc = FfiExchange(outPtr, skPtr, unsafe.Pointer(&pkRaw[0]), ctxPtr, ctxLen)
			runtime.KeepAlive(&pkRaw)
			runtime.KeepAlive(context)
			return nil
		})
	})
	if err != nil {
		outBuf.Close()
		return nil, err
	}
	if rc != StatusOK {
		outBuf.Close()
		return nil, ErrorFromStatus(rc)
	}
	return &SharedKey{secret: outBuf}, nil
}

// DeriveKeyInto performs a symmetric x448decaf-v1 key exchange and fills out
// (len(out) >= 1) with domain-separated SHAKE256 key material.
//
// Distinct output lengths are bound into the transcript via u64_le(len(out))
// and produce cryptographically independent streams (never prefixes of one
// another). Returns ErrInvalidOutputLength if out is empty, and leaves out
// completely untouched on any error. Callers should wipe out via Zeroize when
// no longer needed.
func DeriveKeyInto(sk *SecretKey, peerPk PublicKey, context, out []byte) error {
	if sk == nil || sk.IsClosed() {
		return ErrInvalidSecretKey
	}
	if len(out) == 0 {
		return ErrInvalidOutputLength
	}

	pkRaw := peerPk.BytesArray()
	ctxPtr, ctxLen := contextPtrLen(context)

	var rc int
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		rc = FfiDeriveKey(
			unsafe.Pointer(&out[0]),
			uintptr(len(out)),
			skPtr,
			unsafe.Pointer(&pkRaw[0]),
			ctxPtr,
			ctxLen,
		)
		runtime.KeepAlive(out)
		runtime.KeepAlive(&pkRaw)
		runtime.KeepAlive(context)
		return nil
	})
	if err != nil {
		return err
	}
	return ErrorFromStatus(rc)
}

// DeriveKey performs a symmetric x448decaf-v1 key exchange and returns a newly
// allocated slice of outLen (>= 1) bytes of domain-separated SHAKE256 key material.
//
// Callers should wipe the returned slice via Zeroize when no longer needed.
func DeriveKey(sk *SecretKey, peerPk PublicKey, context []byte, outLen int) ([]byte, error) {
	if sk == nil || sk.IsClosed() {
		return nil, ErrInvalidSecretKey
	}
	if outLen <= 0 {
		return nil, ErrInvalidOutputLength
	}
	out := make([]byte, outLen)
	if err := DeriveKeyInto(sk, peerPk, context, out); err != nil {
		Zeroize(out)
		return nil, err
	}
	return out, nil
}

// ExchangeKeyPair performs a symmetric x448decaf-v1 key exchange directly on a shared decaf448.KeyPair.
func ExchangeKeyPair(kp *decaf448.KeyPair, peerPk PublicKey, context []byte) (*SharedKey, error) {
	if kp == nil {
		return nil, ErrInvalidSecretKey
	}
	sk, err := kp.SecretKey()
	if err != nil {
		return nil, err
	}
	defer sk.Close()
	return Exchange(sk, peerPk, context)
}

// DeriveKeyPairInto performs a symmetric x448decaf-v1 key derivation into out directly on a shared decaf448.KeyPair.
func DeriveKeyPairInto(kp *decaf448.KeyPair, peerPk PublicKey, context, out []byte) error {
	if kp == nil || kp.IsClosed() {
		return ErrInvalidSecretKey
	}
	if len(out) == 0 {
		return ErrInvalidOutputLength
	}
	sk, err := kp.SecretKey()
	if err != nil {
		return err
	}
	defer sk.Close()
	return DeriveKeyInto(sk, peerPk, context, out)
}

// DeriveKeyPair performs a symmetric x448decaf-v1 key derivation directly on a shared decaf448.KeyPair.
func DeriveKeyPair(kp *decaf448.KeyPair, peerPk PublicKey, context []byte, outLen int) ([]byte, error) {
	if kp == nil || kp.IsClosed() {
		return nil, ErrInvalidSecretKey
	}
	if outLen <= 0 {
		return nil, ErrInvalidOutputLength
	}
	out := make([]byte, outLen)
	if err := DeriveKeyPairInto(kp, peerPk, context, out); err != nil {
		Zeroize(out)
		return nil, err
	}
	return out, nil
}
