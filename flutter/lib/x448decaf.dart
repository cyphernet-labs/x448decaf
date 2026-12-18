/// Idiomatic Flutter and Dart bindings for **X448-Decaf (`x448decaf-v1`)** —
/// prime-order Elliptic Curve Diffie-Hellman (ECDH) key exchange over RFC 9496
/// **Decaf448** (`package:decaf448/decaf448.dart`) and **SHAKE256**, backed by
/// the freestanding Zig `libx448decaf` core.
library;

export 'package:decaf448/decaf448.dart'
    hide KeyPair, Keypair, zeroize, zeroizePointer;

export 'src/error.dart'
    show
        ClosedSharedKeyException,
        IdentitySharedSecretException,
        InvalidOutputLengthException,
        X448DecafErrorCode,
        X448DecafException;
export 'src/ffi.dart'
    show
        X448DecafFfi,
        X448DecafLayouts,
        X448DecafSharedKeyStruct,
        domainTag,
        sharedKeyLen,
        x448decafAssetId,
        x448decafErrIdentitySecret,
        x448decafErrInvalidOutputLen,
        x448decafErrInvalidPublicKey,
        x448decafErrInvalidSecretKey,
        x448decafErrNullPtr,
        x448decafOk;
export 'src/keys.dart' show KeyPair, Keypair, SharedKey;
export 'src/x448decaf_impl.dart'
    show
        deriveKey,
        deriveKeyInto,
        deriveKeyPair,
        deriveKeyPairInto,
        exchange,
        exchangeKeyPair,
        zeroize,
        zeroizePointer;
