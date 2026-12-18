package x448decaf

import (
	"bytes"
	"testing"
	"unsafe"
)

func TestStructLayoutsAndConstantsMatchCAbi(t *testing.T) {
	if DomainTag != "x448decaf-v1" || SharedKeyLen != 32 {
		t.Fatalf("unexpected protocol constants: DomainTag=%q SharedKeyLen=%d", DomainTag, SharedKeyLen)
	}
	if ScalarLen != 56 || WideScalarLen != 112 || ElementLen != 56 || SecretKeyLen != 56 || PublicKeyLen != 56 || TweakLen != 56 {
		t.Fatalf("unexpected re-exported decaf448 length constants")
	}
	if StatusOK != 0 ||
		ErrCodeNullPtr != -1 ||
		ErrCodeInvalidSecretKey != -2 ||
		ErrCodeInvalidPublicKey != -3 ||
		ErrCodeInvalidOutputLen != -4 ||
		ErrCodeIdentitySecret != -5 {
		t.Fatalf("unexpected C ABI status constants")
	}

	checks := []struct {
		layout StructLayout
		size   int
	}{
		{SecKeyLayout, 56},
		{PubKeyLayout, 56},
		{SharedKeyLayout, 32},
	}
	for _, c := range checks {
		if c.layout.ByteSize != c.size || c.layout.ByteAlign != 1 {
			t.Fatalf("layout mismatch for %s: %+v", c.layout.Name, c.layout)
		}
	}
}

func TestCAbiNullGuardsErrorAtomicityAndPointerAliasing(t *testing.T) {
	var nul unsafe.Pointer

	sk := cCalloc(56)
	defer cFree(sk)
	*(*byte)(sk) = 3

	pk := cCalloc(56)
	defer cFree(pk)
	pkB5, err := DecodeHex(rfc9496B5Hex, 56, false)
	if err != nil {
		t.Fatal(err)
	}
	copy(unsafe.Slice((*byte)(pk), 56), pkB5)

	ctx := cCalloc(200)
	defer cFree(ctx)
	ctxSlice := unsafe.Slice((*byte)(ctx), 200)
	for i := range ctxSlice {
		ctxSlice[i] = byte((i*37 + 11) & 0xff)
	}

	outEx := cCalloc(32)
	defer cFree(outEx)
	outExSlice := unsafe.Slice((*byte)(outEx), 32)
	for i := range outExSlice {
		outExSlice[i] = 0xA5
	}
	sentinel32 := bytes.Repeat([]byte{0xA5}, 32)

	// Null pointer guards on x448decaf_exchange leave outEx untouched.
	if rc := FfiExchange(nul, sk, pk, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiExchange(nil out): got %d, want %d", rc, ErrCodeNullPtr)
	}
	if rc := FfiExchange(outEx, nul, pk, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiExchange(nil sk): got %d, want %d", rc, ErrCodeNullPtr)
	}
	if rc := FfiExchange(outEx, sk, nul, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiExchange(nil pk): got %d, want %d", rc, ErrCodeNullPtr)
	}
	if rc := FfiExchange(outEx, sk, pk, nul, 1); rc != ErrCodeNullPtr {
		t.Fatalf("FfiExchange(nil ctx, len=1): got %d, want %d", rc, ErrCodeNullPtr)
	}
	if !bytes.Equal(outExSlice, sentinel32) {
		t.Fatalf("outEx mutated on error")
	}

	outDk := cCalloc(48)
	defer cFree(outDk)
	outDkSlice := unsafe.Slice((*byte)(outDk), 48)
	for i := range outDkSlice {
		outDkSlice[i] = 0x5A
	}
	sentinel48 := bytes.Repeat([]byte{0x5A}, 48)

	// Null pointer and zero output length guards on x448decaf_derive_key.
	if rc := FfiDeriveKey(nul, 32, sk, pk, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiDeriveKey(nil out): got %d", rc)
	}
	if rc := FfiDeriveKey(outDk, 32, nul, pk, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiDeriveKey(nil sk): got %d", rc)
	}
	if rc := FfiDeriveKey(outDk, 32, sk, nul, ctx, 200); rc != ErrCodeNullPtr {
		t.Fatalf("FfiDeriveKey(nil pk): got %d", rc)
	}
	if rc := FfiDeriveKey(outDk, 32, sk, pk, nul, 5); rc != ErrCodeNullPtr {
		t.Fatalf("FfiDeriveKey(nil ctx, len=5): got %d", rc)
	}
	if rc := FfiDeriveKey(outDk, 0, sk, pk, nul, 0); rc != ErrCodeInvalidOutputLen {
		t.Fatalf("FfiDeriveKey(outLen=0): got %d, want %d", rc, ErrCodeInvalidOutputLen)
	}
	if !bytes.Equal(outDkSlice, sentinel48) {
		t.Fatalf("outDk mutated on error")
	}

	// Null context with contextLen == 0 matches non-null empty context.
	outNullCtx := cCalloc(32)
	defer cFree(outNullCtx)
	outPtrCtx := cCalloc(32)
	defer cFree(outPtrCtx)
	if rc := FfiExchange(outNullCtx, sk, pk, nul, 0); rc != StatusOK {
		t.Fatalf("FfiExchange(nil, 0): %d", rc)
	}
	if rc := FfiExchange(outPtrCtx, sk, pk, ctx, 0); rc != StatusOK {
		t.Fatalf("FfiExchange(ctx, 0): %d", rc)
	}
	if !bytes.Equal(unsafe.Slice((*byte)(outNullCtx), 32), unsafe.Slice((*byte)(outPtrCtx), 32)) {
		t.Fatalf("empty context NULL vs non-NULL mismatch")
	}

	// Reference 312-byte output before testing simultaneous sk+pk+ctx aliasing.
	ref312 := cCalloc(312)
	defer cFree(ref312)
	if rc := FfiDeriveKey(ref312, 312, sk, pk, ctx, 200); rc != StatusOK {
		t.Fatalf("FfiDeriveKey(ref312): %d", rc)
	}

	// Contiguous arena [canary(16) | sk(56) | pk(56) | ctx(200) | canary(16)] overwritten in place.
	arena := cCalloc(344)
	defer cFree(arena)
	arenaSlice := unsafe.Slice((*byte)(arena), 344)
	for i := range arenaSlice {
		arenaSlice[i] = 0xBB
	}
	copy(arenaSlice[16:72], unsafe.Slice((*byte)(sk), 56))
	copy(arenaSlice[72:128], pkB5)
	copy(arenaSlice[128:328], ctxSlice)

	pOut := unsafe.Add(arena, 16)
	pSk := unsafe.Add(arena, 16)
	pPk := unsafe.Add(arena, 72)
	pCtx := unsafe.Add(arena, 128)
	if rc := FfiDeriveKey(pOut, 312, pSk, pPk, pCtx, 200); rc != StatusOK {
		t.Fatalf("aliased FfiDeriveKey failed: %d", rc)
	}
	if !bytes.Equal(arenaSlice[16:328], unsafe.Slice((*byte)(ref312), 312)) {
		t.Fatalf("aliased FfiDeriveKey output mismatch")
	}
	if !bytes.Equal(arenaSlice[:16], bytes.Repeat([]byte{0xBB}, 16)) ||
		!bytes.Equal(arenaSlice[328:], bytes.Repeat([]byte{0xBB}, 16)) {
		t.Fatalf("aliased FfiDeriveKey corrupted surrounding canaries")
	}

	// FfiZeroize handles nil / zero length and wipes interior slices cleanly.
	FfiZeroize(nul, 0)
	FfiZeroize(nul, 64)
	ZeroizePtr(unsafe.Add(arena, 16), 312)
	if !bytes.Equal(arenaSlice[16:328], make([]byte, 312)) {
		t.Fatalf("ZeroizePtr failed to wipe native buffer")
	}
}
