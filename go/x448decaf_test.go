package x448decaf

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

const (
	scalarLMinus2Hex = "f14458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
	scalarLMinus1Hex = "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
	scalarLHex = "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
	scalarLPlus1Hex = "f44458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
	scalarPow446Hex = "00000000000000000000000000000000000000000000000000000000" +
		"00000000000000000000000000000000000000000000000000000040"
	fieldPHex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
		"feffffffffffffffffffffffffffffffffffffffffffffffffffffff"

	rfc9496B1Hex = "66666666666666666666666666666666666666666666666666666666" +
		"33333333333333333333333333333333333333333333333333333333"
	rfc9496B2Hex = "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a" +
		"c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"
	rfc9496B3Hex = "a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7" +
		"f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"
	rfc9496B5Hex = "1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a" +
		"20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"
	rfc9496B6Hex = "86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8" +
		"779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c"
	rfc9496B9Hex = "20d41d85a18d5657a29640321563bbd04c2ffbd0a37a7ba43a4f7d26" +
		"3ce26faf4e1f74f9f4b590c69229ae571fe37fa639b5b8eb48bd9a55"
	rfc9496B15Hex = "841981c3bfeec3f60cfeca75d9d8dc17f46cf0106f2422b59aec580a" +
		"58f342272e3a5e575a055ddb051390c54c24c6ecb1e0aceb075f6056"
)

var rfc9496B2InvalidHex = []string{
	"8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	"15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795",
	"455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93",
	"58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0",
	"8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1",
}

func mustHex(t *testing.T, expectedLen int, hexStr string) []byte {
	t.Helper()
	b, err := DecodeHex(hexStr, expectedLen, false)
	if err != nil {
		t.Fatalf("DecodeHex(%q): %v", hexStr, err)
	}
	return b
}

func scalarFromU8(v byte) []byte {
	out := make([]byte, 56)
	out[0] = v
	return out
}

func deterministicSeed(mulStep, addBias int) []byte {
	out := make([]byte, 112)
	for i := range out {
		out[i] = byte((i*mulStep + addBias) & 0xff)
	}
	return out
}

func deterministicScalarBytes(mulStep, addBias int, msb byte) []byte {
	out := make([]byte, 56)
	for i := 0; i < 55; i++ {
		out[i] = byte((i*mulStep + addBias) & 0xff)
	}
	out[55] = msb
	return out
}

func referenceKdf(sBytes, pkA, pkB []byte, outLen int, context []byte) []byte {
	pkLo, pkHi := pkA, pkB
	if bytes.Compare(pkA, pkB) > 0 {
		pkLo, pkHi = pkB, pkA
	}
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte(DomainTag))
	_, _ = h.Write(sBytes)
	_, _ = h.Write(pkLo)
	_, _ = h.Write(pkHi)
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[0:8], uint64(outLen))
	binary.LittleEndian.PutUint64(lengths[8:16], uint64(len(context)))
	_, _ = h.Write(lengths[:])
	_, _ = h.Write(context)
	out := make([]byte, outLen)
	_, _ = h.Read(out)
	return out
}

func TestSharedDecaf448TypeIdentityAndDualLibraryInterop(t *testing.T) {
	if reflect.TypeOf((*SecretKey)(nil)) != reflect.TypeOf((*decaf448.SecretKey)(nil)) {
		t.Fatalf("SecretKey is not an identical type alias to decaf448.SecretKey")
	}
	if reflect.TypeOf(PublicKey{}) != reflect.TypeOf(decaf448.PublicKey{}) {
		t.Fatalf("PublicKey is not an identical type alias to decaf448.PublicKey")
	}
	if reflect.TypeOf((*Tweak)(nil)) != reflect.TypeOf((*decaf448.Tweak)(nil)) {
		t.Fatalf("Tweak is not an identical type alias to decaf448.Tweak")
	}
	if reflect.TypeOf((*KeyPair)(nil)) != reflect.TypeOf((*Keypair)(nil)) {
		t.Fatalf("Keypair is not an identical type alias to KeyPair")
	}

	s2 := decaf448.ScalarFromUint64(2)
	defer s2.Close()
	s3 := decaf448.ScalarFromUint64(3)
	defer s3.Close()

	sk2, err := SecretKeyFromScalar(s2)
	if err != nil {
		t.Fatal(err)
	}
	defer sk2.Close()

	dkp2, err := sk2.KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer dkp2.Close()

	pk3, err := PublicKeyFromElement(decaf448.ElementGenerator().ScalarMul(s3))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk3.Bytes(), mustHex(t, 56, rfc9496B3Hex)) {
		t.Fatalf("pk3 mismatch")
	}

	shared, err := Exchange(sk2, pk3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()

	sharedDkp, err := ExchangeKeyPair(dkp2, pk3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedDkp.Close()

	if !shared.Equal(sharedDkp) {
		t.Fatalf("Exchange != ExchangeKeyPair")
	}

	wrappedKp, err := KeyPairFromDecaf(dkp2)
	if err != nil {
		t.Fatal(err)
	}
	defer wrappedKp.Close()

	unwrappedKp, err := wrappedKp.ToDecaf()
	if err != nil {
		t.Fatal(err)
	}
	defer unwrappedKp.Close()
	if !unwrappedKp.Equal(dkp2) {
		t.Fatalf("ToDecaf mismatch")
	}

	sharedWrapped, err := wrappedKp.Exchange(pk3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedWrapped.Close()
	if !shared.Equal(sharedWrapped) {
		t.Fatalf("wrappedKp.Exchange mismatch")
	}

	dkBuf := make([]byte, 32)
	if err := DeriveKeyPairInto(dkp2, pk3, nil, dkBuf); err != nil {
		t.Fatal(err)
	}
	if !CtEq(dkBuf, shared.Bytes()) || CtIsZero(dkBuf) {
		t.Fatalf("DeriveKeyPairInto mismatch")
	}

	lo, hi := OrderPublicKeys(dkp2.PublicKey(), pk3)
	if !lo.Equal(pk3) || !hi.Equal(dkp2.PublicKey()) {
		t.Fatalf("OrderPublicKeys mismatch")
	}
}

func TestDeterministicReferenceVectorsMatchZigCRustPythonAndStdlibShake256(t *testing.T) {
	sk2, err := SecretKeyFromBytes(scalarFromU8(2))
	if err != nil {
		t.Fatal(err)
	}
	defer sk2.Close()
	sk3, err := SecretKeyFromBytes(scalarFromU8(3))
	if err != nil {
		t.Fatal(err)
	}
	defer sk3.Close()
	sk5, err := SecretKeyFromBytes(scalarFromU8(5))
	if err != nil {
		t.Fatal(err)
	}
	defer sk5.Close()

	b2 := mustHex(t, 56, rfc9496B2Hex)
	b3 := mustHex(t, 56, rfc9496B3Hex)
	b5 := mustHex(t, 56, rfc9496B5Hex)
	b6 := mustHex(t, 56, rfc9496B6Hex)
	b9 := mustHex(t, 56, rfc9496B9Hex)
	b15 := mustHex(t, 56, rfc9496B15Hex)

	pk2, _ := PublicKeyFromBytes(b2)
	pk3, _ := PublicKeyFromBytes(b3)
	pk5, _ := PublicKeyFromBytes(b5)

	if !sk2.PublicKey().Equal(pk2) || !sk3.PublicKey().Equal(pk3) || !sk5.PublicKey().Equal(pk5) {
		t.Fatalf("public key derivation mismatch")
	}

	// Vector 1: sk_A = 2, sk_B = 3, S = B[6], ctx = "", out_len = 32.
	expectedV1 := mustHex(t, 32, "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9")
	if !bytes.Equal(expectedV1, referenceKdf(b6, b2, b3, 32, nil)) {
		t.Fatalf("stdlib SHAKE256 referenceKdf mismatch for Vector 1")
	}

	v1AB, err := Exchange(sk2, pk3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v1AB.Close()
	v1BA, err := Exchange(sk3, pk2, []byte{})
	if err != nil {
		t.Fatal(err)
	}
	defer v1BA.Close()

	if !v1AB.Equal(v1BA) || !bytes.Equal(v1AB.Bytes(), expectedV1) {
		t.Fatalf("Vector 1 mismatch")
	}
	if bytes.Equal(v1AB.Bytes(), b6[:32]) {
		t.Fatalf("must never expose raw S.encode() bytes")
	}
	dk32, err := DeriveKey(sk2, pk3, nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dk32, expectedV1) {
		t.Fatalf("DeriveKey(32) != Vector 1")
	}

	// Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32.
	ctx2 := []byte("x448decaf-test-context")
	expectedV2_64 := mustHex(t, 64,
		"7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657"+
			"78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e",
	)
	expectedV2_32 := mustHex(t, 32, "18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7")

	out64AB, err := DeriveKey(sk2, pk3, ctx2, 64)
	if err != nil {
		t.Fatal(err)
	}
	out64BA, err := DeriveKey(sk3, pk2, ctx2, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out64AB, expectedV2_64) || !bytes.Equal(out64BA, expectedV2_64) {
		t.Fatalf("Vector 2 (64B) mismatch")
	}

	v2_32, err := Exchange(sk2, pk3, ctx2)
	if err != nil {
		t.Fatal(err)
	}
	defer v2_32.Close()
	if !bytes.Equal(v2_32.Bytes(), expectedV2_32) || bytes.Equal(v2_32.Bytes(), out64AB[:32]) {
		t.Fatalf("Vector 2 (32B) mismatch or prefix collision")
	}

	// Vector 3 (Self-DH): sk = 3, peer_pk = B[3], S = B[9], ctx = "self-dh", out_len = 32.
	expectedV3 := mustHex(t, 32, "b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f")
	if !bytes.Equal(expectedV3, referenceKdf(b9, b3, b3, 32, []byte("self-dh"))) {
		t.Fatalf("referenceKdf mismatch for Vector 3")
	}
	v3, err := Exchange(sk3, pk3, []byte("self-dh"))
	if err != nil {
		t.Fatal(err)
	}
	defer v3.Close()
	if !bytes.Equal(v3.Bytes(), expectedV3) {
		t.Fatalf("Vector 3 mismatch")
	}

	// Vector 4: Multi-block absorb & squeeze > 136B SHAKE256 rate.
	ctx4 := make([]byte, 200)
	for i := range ctx4 {
		ctx4[i] = byte((i*37 + 11) & 0xff)
	}
	expectedV4 := mustHex(t, 150,
		"3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b"+
			"bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795"+
			"2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa"+
			"8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b"+
			"57f8002482b168893bf842e19502dfa415135e472229",
	)
	if !bytes.Equal(expectedV4, referenceKdf(b15, b3, b5, 150, ctx4)) {
		t.Fatalf("referenceKdf mismatch for Vector 4")
	}
	out150AB, err := DeriveKey(sk3, pk5, ctx4, 150)
	if err != nil {
		t.Fatal(err)
	}
	out150BA, err := DeriveKey(sk5, pk3, ctx4, 150)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out150AB, expectedV4) || !bytes.Equal(out150BA, expectedV4) {
		t.Fatalf("Vector 4 mismatch")
	}

	// Output-length boundaries: 1, 136 (exact rate), 137 (rate + 1), 512 bytes.
	out1, err := DeriveKey(sk2, pk3, nil, 1)
	if err != nil || len(out1) != 1 || out1[0] != 0x74 {
		t.Fatalf("1-byte boundary mismatch: %v %x", err, out1)
	}

	expected136 := mustHex(t, 136,
		"3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd"+
			"cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592"+
			"2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2"+
			"326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005"+
			"ad8cfcd338ecb279",
	)
	expected137 := mustHex(t, 137,
		"00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c"+
			"653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647"+
			"cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a"+
			"f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1"+
			"88bd86f408247857c",
	)
	out136, err := DeriveKey(sk2, pk3, nil, 136)
	if err != nil {
		t.Fatal(err)
	}
	out137, err := DeriveKey(sk2, pk3, nil, 137)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out136, expected136) || !bytes.Equal(out137, expected137) || bytes.Equal(out136, out137[:136]) {
		t.Fatalf("136/137 rate boundary mismatch")
	}

	out512AB, err := DeriveKey(sk2, pk3, ctx2, 512)
	if err != nil {
		t.Fatal(err)
	}
	out512BA, err := DeriveKey(sk3, pk2, ctx2, 512)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out512AB, out512BA) || !bytes.Equal(out512AB, referenceKdf(b6, b2, b3, 512, ctx2)) {
		t.Fatalf("512B mismatch")
	}
	Zeroize(out512AB)
	if !CtIsZero(out512AB) {
		t.Fatalf("Zeroize did not clear slice")
	}
}

func TestHomomorphicAdditiveTweakingErrorsRedactionAndZeroize(t *testing.T) {
	expectedV1 := mustHex(t, 32, "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9")

	sk1, _ := SecretKeyFromBytes(scalarFromU8(1))
	defer sk1.Close()
	pk1, _ := PublicKeyFromBytes(mustHex(t, 56, rfc9496B1Hex))
	sk3, _ := SecretKeyFromBytes(scalarFromU8(3))
	defer sk3.Close()
	pk3, _ := PublicKeyFromBytes(mustHex(t, 56, rfc9496B3Hex))
	tOne, _ := TweakFromBytes(scalarFromU8(1))
	defer tOne.Close()

	sk1Tw, err := sk1.TweakAdd(tOne)
	if err != nil {
		t.Fatal(err)
	}
	defer sk1Tw.Close()
	pk1Tw, err := pk1.TweakAdd(tOne)
	if err != nil {
		t.Fatal(err)
	}

	twExA, err := Exchange(sk1Tw, pk3, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer twExA.Close()
	twExB, err := Exchange(sk3, pk1Tw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer twExB.Close()
	if !bytes.Equal(twExA.Bytes(), expectedV1) || !bytes.Equal(twExB.Bytes(), expectedV1) {
		t.Fatalf("anchored tweak ECDH vector mismatch")
	}

	// Full 446-bit keys with single-sided and double-sided tweaking.
	kpA, err := KeyPairFromBytesWide(deterministicSeed(31, 17))
	if err != nil {
		t.Fatal(err)
	}
	defer kpA.Close()
	kpB, err := KeyPairFromWideBytes(deterministicSeed(67, 211))
	if err != nil {
		t.Fatal(err)
	}
	defer kpB.Close()

	t1, err := TweakFromBytes(deterministicScalarBytes(47, 5, 0x2d))
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Close()
	t2, err := TweakFromBytes(deterministicScalarBytes(83, 13, 0x3a))
	if err != nil {
		t.Fatal(err)
	}
	defer t2.Close()

	kpATw, err := kpA.TweakAdd(t1)
	if err != nil {
		t.Fatal(err)
	}
	defer kpATw.Close()
	kpBTw, err := kpB.TweakAdd(t2)
	if err != nil {
		t.Fatal(err)
	}
	defer kpBTw.Close()

	pkATw, err := kpA.PublicKey().TweakAdd(t1)
	if err != nil {
		t.Fatal(err)
	}
	sAlice, err := kpATw.Exchange(kpB.PublicKey(), []byte("tweaked-ecdh"))
	if err != nil {
		t.Fatal(err)
	}
	defer sAlice.Close()
	sBob, err := kpB.Exchange(pkATw, []byte("tweaked-ecdh"))
	if err != nil {
		t.Fatal(err)
	}
	defer sBob.Close()
	if !sAlice.Equal(sBob) {
		t.Fatalf("single-sided tweak ECDH mismatch")
	}

	bothAB, err := kpATw.Exchange(kpBTw.PublicKey(), []byte("both-tweaked"))
	if err != nil {
		t.Fatal(err)
	}
	defer bothAB.Close()
	bothBA, err := kpBTw.Exchange(kpATw.PublicKey(), []byte("both-tweaked"))
	if err != nil {
		t.Fatal(err)
	}
	defer bothBA.Close()
	if !bothAB.Equal(bothBA) {
		t.Fatalf("double-sided tweak ECDH mismatch")
	}

	// Zero tweak is identity; wrap-around (l - 1) + 2 == 1 -> B[1].
	zeroTw := TweakZero()
	defer zeroTw.Close()
	kpSame, err := kpA.TweakAdd(zeroTw)
	if err != nil {
		t.Fatal(err)
	}
	defer kpSame.Close()
	if !kpSame.Equal(kpA) {
		t.Fatalf("zero tweak modified KeyPair")
	}

	kpLm1, err := KeyPairFromHex(scalarLMinus1Hex)
	if err != nil {
		t.Fatal(err)
	}
	defer kpLm1.Close()
	kpLm2, err := KeyPairFromHex(scalarLMinus2Hex)
	if err != nil {
		t.Fatal(err)
	}
	defer kpLm2.Close()

	bndAB, err := kpLm1.Exchange(kpLm2.PublicKey(), []byte("boundary"))
	if err != nil {
		t.Fatal(err)
	}
	defer bndAB.Close()
	bndBA, err := kpLm2.Exchange(kpLm1.PublicKey(), []byte("boundary"))
	if err != nil {
		t.Fatal(err)
	}
	defer bndBA.Close()
	if !bndAB.Equal(bndBA) {
		t.Fatalf("boundary scalar ECDH mismatch")
	}

	tTwo, _ := TweakFromBytes(scalarFromU8(2))
	defer tTwo.Close()
	kpWrapped, err := kpLm1.TweakAdd(tTwo)
	if err != nil {
		t.Fatal(err)
	}
	defer kpWrapped.Close()
	if !kpWrapped.PublicKey().Equal(pk1) {
		t.Fatalf("wrap-around tweak failed")
	}

	// Tweak cancellation (-sk mod l) fails with ErrInvalidSecretKey.
	skAScalar, err := kpA.inner.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer skAScalar.Close()
	scA, _ := skAScalar.ToScalar()
	defer scA.Close()
	negScA := scA.Neg()
	defer negScA.Close()
	cancelTw, _ := TweakFromScalar(negScA)
	defer cancelTw.Close()
	if _, err := kpA.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey on cancellation, got %v", err)
	}

	// Context separation across "", "\x00", 8 zero bytes, "ctx-a", "ctx-b".
	ctxs := [][]byte{nil, {0x00}, make([]byte, 8), []byte("ctx-a"), []byte("ctx-b")}
	derived := make([]*SharedKey, len(ctxs))
	for i, c := range ctxs {
		k, err := kpA.Exchange(kpB.PublicKey(), c)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		derived[i] = k
	}
	for i := 0; i < len(derived); i++ {
		for j := i + 1; j < len(derived); j++ {
			if derived[i].Equal(derived[j]) {
				t.Fatalf("distinct contexts %d and %d collided", i, j)
			}
		}
	}

	// Invalid output lengths, invalid keys, and RFC 9496 Appendix B.2 rejection.
	if _, err := DeriveKey(sk3, pk3, nil, 0); !errors.Is(err, ErrInvalidOutputLength) {
		t.Fatalf("expected ErrInvalidOutputLength for 0, got %v", err)
	}
	if _, err := DeriveKey(sk3, pk3, nil, -5); !errors.Is(err, ErrInvalidOutputLength) {
		t.Fatalf("expected ErrInvalidOutputLength for -5, got %v", err)
	}
	if err := DeriveKeyInto(sk3, pk3, nil, nil); !errors.Is(err, ErrInvalidOutputLength) {
		t.Fatalf("expected ErrInvalidOutputLength for empty out, got %v", err)
	}

	// Uninitialized zero-value PublicKey (all zeros == identity) rejected and leaves caller buffer untouched.
	callerBuf := bytes.Repeat([]byte{0xEE}, 40)
	if err := DeriveKeyInto(sk3, PublicKey{}, []byte("ctx"), callerBuf); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for zero PublicKey{}, got %v", err)
	}
	if !bytes.Equal(callerBuf, bytes.Repeat([]byte{0xEE}, 40)) {
		t.Fatalf("DeriveKeyInto mutated caller buffer on error")
	}

	for _, badSk := range [][]byte{
		make([]byte, 56),
		mustHex(t, 56, scalarLHex),
		mustHex(t, 56, scalarLPlus1Hex),
		mustHex(t, 56, scalarPow446Hex),
		bytes.Repeat([]byte{0xff}, 56),
	} {
		if _, err := KeyPairFromBytes(badSk); !errors.Is(err, ErrInvalidSecretKey) {
			t.Fatalf("expected ErrInvalidSecretKey, got %v", err)
		}
	}
	if _, err := KeyPairFromBytes(make([]byte, 55)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("expected ErrInvalidLength, got %v", err)
	}
	if _, err := KeyPairFromWideBytes(make([]byte, 112)); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey for zero wide seed, got %v", err)
	}

	c68 := new(big.Int)
	c68.SetString("13818066809895115352007386748515426880336692474882178609894547503885", 10)
	_ = c68
	for _, badPkHex := range append([]string{fieldPHex}, rfc9496B2InvalidHex...) {
		if _, err := PublicKeyFromHex(badPkHex); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("expected ErrInvalidPublicKey for %s, got %v", badPkHex[:16], err)
		}
	}

	// SharedKey & KeyPair redaction, cloning, hex formatting, and deterministic Close/Zeroize.
	if sAlice.IsZero() {
		t.Fatalf("expected live SharedKey.IsZero() == false")
	}
	if sAlice.String() != "SharedKey([REDACTED])" || sAlice.GoString() != "SharedKey([REDACTED])" {
		t.Fatalf("SharedKey String() did not redact: %q", sAlice.String())
	}
	if strings.Contains(kpA.String(), sk1.Hex()) || !strings.Contains(kpA.String(), "[REDACTED]") {
		t.Fatalf("KeyPair.String() did not redact secret: %q", kpA.String())
	}
	if strings.ToUpper(sAlice.Hex()) != sAlice.UpperHex() || len(sAlice.Hex()) != 64 {
		t.Fatalf("SharedKey hex formatting mismatch")
	}

	sClone, err := sAlice.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if !sClone.Equal(sAlice) {
		t.Fatalf("SharedKey.Clone() mismatch")
	}
	_ = sClone.Close()
	if !sClone.IsClosed() || sClone.String() != "SharedKey([ZEROIZED])" || sClone.Equal(sClone) || sClone.Equal(sAlice) {
		t.Fatalf("closed SharedKey state invalid")
	}
	if _, err := sClone.ToBytes(); !errors.Is(err, ErrClosedSharedKey) {
		t.Fatalf("expected ErrClosedSharedKey after Close(), got %v", err)
	}

	kpClone, err := kpA.Clone()
	if err != nil {
		t.Fatal(err)
	}
	_ = kpClone.Close()
	if !kpClone.IsClosed() || kpClone.Equal(kpClone) {
		t.Fatalf("closed KeyPair state invalid")
	}
	if _, err := kpClone.Exchange(pk3, nil); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey from closed KeyPair.Exchange, got %v", err)
	}
}
