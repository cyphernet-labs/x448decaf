package x448decaf

import (
	"fmt"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// SharedKey represents a default 32-byte (256-bit) symmetric key derived by
// Exchange or KeyPair.Exchange.
//
// Stored off-heap in a decaf448.SecretBuffer outside the Go GC heap, wiped via
// decaf448_zeroize on Close/Zeroize (io.Closer) or automatically via Go 1.24+
// runtime.AddCleanup, compared in constant time, and redacted in String/GoString.
type SharedKey struct {
	secret *SecretBuffer
}

// IsClosed reports whether this SharedKey has been zeroized and released.
func (k *SharedKey) IsClosed() bool {
	if k == nil {
		return true
	}
	return k.secret.IsClosed()
}

// WithPtr invokes fn with the off-heap x448decaf_shared_key_t pointer while
// keeping k live, or returns ErrClosedSharedKey if k has been zeroized.
func (k *SharedKey) WithPtr(fn func(ptr unsafe.Pointer) error) error {
	if k == nil {
		return ErrClosedSharedKey
	}
	return k.secret.WithPtr(ErrClosedSharedKey, fn)
}

// IsZero reports in constant time whether all 32 bytes equal zero.
// Panics if k has been zeroized.
func (k *SharedKey) IsZero() bool {
	var zero bool
	if err := k.WithPtr(func(ptr unsafe.Pointer) error {
		zero = CtIsZero(unsafe.Slice((*byte)(ptr), SharedKeyLen))
		return nil
	}); err != nil {
		panic(err)
	}
	return zero
}

// ToBytes returns a fresh 32-byte slice copy, or ErrClosedSharedKey if k is closed.
//
// Callers are responsible for calling Zeroize on the returned slice when done.
func (k *SharedKey) ToBytes() ([]byte, error) {
	if k == nil {
		return nil, ErrClosedSharedKey
	}
	return k.secret.ToBytes(ErrClosedSharedKey)
}

// Bytes returns a fresh 32-byte slice copy. Panics if k has been zeroized.
func (k *SharedKey) Bytes() []byte {
	b, err := k.ToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (k *SharedKey) MarshalBinary() ([]byte, error) {
	return k.ToBytes()
}

// ToHex encodes k as a 64-character lowercase hexadecimal string, or returns
// ErrClosedSharedKey if k has been zeroized.
func (k *SharedKey) ToHex() (string, error) {
	raw, err := k.ToBytes()
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return EncodeHexLower(raw), nil
}

// Hex encodes k as lowercase hexadecimal. Panics if k has been zeroized.
func (k *SharedKey) Hex() string {
	h, err := k.ToHex()
	if err != nil {
		panic(err)
	}
	return h
}

// UpperHex encodes k as uppercase hexadecimal. Panics if k has been zeroized.
func (k *SharedKey) UpperHex() string {
	raw := k.Bytes()
	defer Zeroize(raw)
	return EncodeHexUpper(raw)
}

// Clone returns an independent off-heap copy of k.
func (k *SharedKey) Clone() (*SharedKey, error) {
	if k == nil {
		return nil, ErrClosedSharedKey
	}
	dup, err := k.secret.CloneTo(ErrClosedSharedKey)
	if err != nil {
		return nil, err
	}
	return &SharedKey{secret: dup}, nil
}

// Equal compares k and other in constant time. Closed or nil keys never compare equal.
func (k *SharedKey) Equal(other *SharedKey) bool {
	if k == nil || other == nil || k.IsClosed() || other.IsClosed() {
		return false
	}
	if k == other {
		return true
	}
	var eq bool
	err := k.WithPtr(func(ptrA unsafe.Pointer) error {
		return other.WithPtr(func(ptrB unsafe.Pointer) error {
			a := unsafe.Slice((*byte)(ptrA), SharedKeyLen)
			b := unsafe.Slice((*byte)(ptrB), SharedKeyLen)
			eq = CtEq(a, b)
			return nil
		})
	})
	return err == nil && eq
}

// Zeroize deterministically wipes and frees this SharedKey's off-heap buffer.
func (k *SharedKey) Zeroize() {
	if k != nil && k.secret != nil {
		k.secret.Zeroize()
	}
}

// Close implements io.Closer by delegating to Zeroize.
func (k *SharedKey) Close() error {
	k.Zeroize()
	return nil
}

// String redacts live shared keys and marks zeroized keys.
func (k *SharedKey) String() string {
	if k.IsClosed() {
		return "SharedKey([ZEROIZED])"
	}
	return "SharedKey([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (k *SharedKey) GoString() string {
	return k.String()
}

// KeyPair wraps a validated decaf448.KeyPair with x448decaf-v1 Diffie-Hellman
// key exchange and SHAKE256 key derivation methods.
type KeyPair struct {
	inner *decaf448.KeyPair
}

// Keypair is an alias for KeyPair matching decaf448 and schnorr448 conventions.
type Keypair = KeyPair

// KeyPairFromDecaf constructs an independent KeyPair cloned from a decaf448.KeyPair.
func KeyPairFromDecaf(kp *decaf448.KeyPair) (*KeyPair, error) {
	if kp == nil {
		return nil, ErrInvalidSecretKey
	}
	dup, err := kp.Clone()
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: dup}, nil
}

// KeyPairFromSecretKey constructs a KeyPair from a cloned copy of secretKey.
func KeyPairFromSecretKey(secretKey *SecretKey) (*KeyPair, error) {
	inner, err := decaf448.KeyPairFromSecretKey(secretKey)
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: inner}, nil
}

// KeyPairFromBytes validates 56 canonical secret-key bytes in [1, l - 1] and derives the paired PublicKey.
func KeyPairFromBytes(b []byte) (*KeyPair, error) {
	inner, err := decaf448.KeyPairFromBytes(b)
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: inner}, nil
}

// KeyPairFromWideBytes reduces 112 uniform bytes modulo l (RFC 9496 Section 5.4) into a KeyPair.
func KeyPairFromWideBytes(wideBytes []byte) (*KeyPair, error) {
	inner, err := decaf448.KeyPairFromWideBytes(wideBytes)
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: inner}, nil
}

// KeyPairFromBytesWide is an alias for KeyPairFromWideBytes.
func KeyPairFromBytesWide(wideBytes []byte) (*KeyPair, error) {
	return KeyPairFromWideBytes(wideBytes)
}

// KeyPairFromHex decodes a 112-character hex secret key into a KeyPair.
func KeyPairFromHex(hexStr string) (*KeyPair, error) {
	inner, err := decaf448.KeyPairFromHex(hexStr)
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: inner}, nil
}

// IsClosed reports whether this KeyPair's SecretKey has been zeroized.
func (kp *KeyPair) IsClosed() bool {
	if kp == nil || kp.inner == nil {
		return true
	}
	return kp.inner.IsClosed()
}

// ToDecaf returns an independent cloned *decaf448.KeyPair.
func (kp *KeyPair) ToDecaf() (*decaf448.KeyPair, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	return kp.inner.Clone()
}

// SecretKey returns an independent off-heap copy of the paired SecretKey, or ErrInvalidSecretKey if closed.
func (kp *KeyPair) SecretKey() (*SecretKey, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	return kp.inner.SecretKey()
}

// PublicKey returns the cached derived PublicKey.
func (kp *KeyPair) PublicKey() PublicKey {
	if kp == nil || kp.inner == nil {
		return PublicKey{}
	}
	return kp.inner.PublicKey()
}

// Exchange performs a symmetric x448decaf-v1 key exchange against peerPk and returns a 32-byte SharedKey.
func (kp *KeyPair) Exchange(peerPk PublicKey, context []byte) (*SharedKey, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	return ExchangeKeyPair(kp.inner, peerPk, context)
}

// DeriveKey performs a symmetric x448decaf-v1 key exchange against peerPk and returns outLen (>= 1) derived bytes.
func (kp *KeyPair) DeriveKey(peerPk PublicKey, context []byte, outLen int) ([]byte, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	return DeriveKeyPair(kp.inner, peerPk, context, outLen)
}

// DeriveKeyInto performs a symmetric x448decaf-v1 key exchange against peerPk and fills out (len(out) >= 1).
func (kp *KeyPair) DeriveKeyInto(peerPk PublicKey, context, out []byte) error {
	if kp == nil || kp.inner == nil {
		return ErrInvalidSecretKey
	}
	return DeriveKeyPairInto(kp.inner, peerPk, context, out)
}

// TweakAdd returns a new additively tweaked KeyPair (sk + tweak mod l, pk + tweak * G).
func (kp *KeyPair) TweakAdd(tweak *Tweak) (*KeyPair, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	next, err := kp.inner.TweakAdd(tweak)
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: next}, nil
}

// Clone returns an independent off-heap copy of kp.
func (kp *KeyPair) Clone() (*KeyPair, error) {
	if kp == nil || kp.inner == nil {
		return nil, ErrInvalidSecretKey
	}
	dup, err := kp.inner.Clone()
	if err != nil {
		return nil, err
	}
	return &KeyPair{inner: dup}, nil
}

// Equal compares kp and other in constant time across both secret and public keys.
func (kp *KeyPair) Equal(other *KeyPair) bool {
	if kp == nil || other == nil || kp.inner == nil || other.inner == nil {
		return false
	}
	if kp == other {
		return !kp.IsClosed()
	}
	return kp.inner.Equal(other.inner)
}

// Zeroize deterministically wipes the paired SecretKey.
func (kp *KeyPair) Zeroize() {
	if kp != nil && kp.inner != nil {
		kp.inner.Zeroize()
	}
}

// Close implements io.Closer by wiping the paired SecretKey.
func (kp *KeyPair) Close() error {
	kp.Zeroize()
	return nil
}

// String formats kp while redacting the embedded SecretKey.
func (kp *KeyPair) String() string {
	if kp == nil || kp.inner == nil {
		return "KeyPair(<nil>)"
	}
	return fmt.Sprintf("%s", kp.inner.String())
}

// GoString implements fmt.GoStringer with redacted SecretKey output.
func (kp *KeyPair) GoString() string {
	return kp.String()
}
