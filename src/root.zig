//! Pure-Zig implementation of **X448-Decaf (`x448decaf-v1`)** — a prime-order,
//! cofactor-free Elliptic Curve Diffie-Hellman key exchange library built on
//! RFC 9496 Decaf448 (`decaf448`) and SHAKE256.
//!
//! Design properties:
//! - Pure freestanding Zig: no libc, no heap allocator, no `u128`.
//! - Reuses `decaf448`'s canonical 56-byte key types (`SecretKey`, `PublicKey`,
//!   `Tweak`) and is directly compatible with homomorphic additive key tweaking.
//! - Symmetric canonical transcript ordering (`pk_lo || pk_hi`) with injective
//!   SHAKE256 XOF key derivation (`x448decaf-v1`); raw shared curve points are
//!   never returned.
//! - Pure Zig module entry point with zero C `export fn` symbols so downstream
//!   Zig packages can import `x448decaf` alongside `libdecaf448.a` and
//!   `libx448decaf.a` without symbol collisions.

const std = @import("std");
const x448 = @import("x448.zig");

/// Underlying RFC 9496 Decaf448 math, key, and constant-time primitives (`decaf448`).
pub const decaf448 = @import("decaf448");

/// Domain separation tag absorbed as the prefix of every `x448decaf-v1` transcript.
pub const DOMAIN_TAG = x448.DOMAIN_TAG;

/// Default derived shared key length in bytes (32 bytes / 256 bits).
pub const SHARED_KEY_LEN = x448.SHARED_KEY_LEN;

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = decaf448.SecretKey;

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = decaf448.PublicKey;

/// Canonical 56-byte little-endian additive tweak encoding a scalar in `[0, l - 1]`.
pub const Tweak = decaf448.Tweak;

/// Canonical lexicographically ordered pair of Decaf448 public keys (`lo <= hi`).
pub const OrderedPublicKeys = decaf448.OrderedPublicKeys;

/// Default 32-byte derived symmetric shared key returned by `exchange`.
pub const SharedKey = x448.SharedKey;

/// Error set returned by `x448decaf-v1` key exchange and key derivation operations.
pub const Error = x448.Error;

/// Validated Decaf448 key pair caching `public_key = derivePublicKey(secret_key)`.
pub const KeyPair = x448.KeyPair;

/// Naming alias matching `decaf448.Keypair` and `schnorr448.Keypair`.
pub const Keypair = x448.Keypair;

/// Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte `SharedKey`.
pub const exchange = x448.exchange;

/// Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.len >= 1`).
pub const deriveKey = x448.deriveKey;

/// Performs a symmetric `x448decaf-v1` key exchange directly on a `decaf448.KeyPair`.
pub const exchangeKeyPair = x448.exchangeKeyPair;

/// Performs a symmetric `x448decaf-v1` key derivation directly on a `decaf448.KeyPair`.
pub const deriveKeyPair = x448.deriveKeyPair;

/// Branchlessly orders two 56-byte public keys in ascending unsigned byte order.
pub const orderPublicKeys = decaf448.orderPublicKeys;

/// Securely wipes all bytes in `buf` using volatile writes so the compiler
/// cannot optimize away cleanup of sensitive key material.
pub const zeroize = decaf448.zeroize;

// ============================================================================
// Module Test Wiring & End-to-End Integration Tests
// ============================================================================

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(x448);
}

const testing = std.testing;

test "zeroize wipes secret buffers and handles empty slices" {
    var small: [1]u8 = .{0xAA};
    zeroize(&small);
    try testing.expectEqual(@as(u8, 0), small[0]);

    var shared_buf: SharedKey = @splat(0x5A);
    zeroize(&shared_buf);
    for (shared_buf) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    var sk_buf: SecretKey = @splat(0xCC);
    zeroize(&sk_buf);
    for (sk_buf) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    // Empty slice is a safe no-op.
    zeroize(shared_buf[0..0]);
}

test "end-to-end root API: shared decaf448 types, key exchange, and additive tweaking" {
    // Verify type identity with decaf448 (not distinct duplicate types).
    comptime {
        std.debug.assert(SecretKey == decaf448.SecretKey);
        std.debug.assert(PublicKey == decaf448.PublicKey);
        std.debug.assert(Tweak == decaf448.Tweak);
        std.debug.assert(@sizeOf(SharedKey) == SHARED_KEY_LEN);
        std.debug.assert(std.mem.eql(u8, DOMAIN_TAG, "x448decaf-v1"));
    }

    var seed_a: [112]u8 = undefined;
    var seed_b: [112]u8 = undefined;
    for (0..112) |i| {
        seed_a[i] = @truncate(i * 53 + 17);
        seed_b[i] = @truncate(i * 97 + 41);
    }
    defer zeroize(&seed_a);
    defer zeroize(&seed_b);

    var alice = try KeyPair.fromSeedWide(seed_a);
    defer alice.zeroize();
    var bob = try KeyPair.fromSeedWide(seed_b);
    defer bob.zeroize();

    // Stateless and KeyPair exchange match across both peers.
    const k_ab = try exchange(alice.secret_key, bob.public_key, "root-e2e");
    const k_ba = try exchange(bob.secret_key, alice.public_key, "root-e2e");
    try testing.expectEqual(k_ab, k_ba);
    try testing.expectEqual(k_ab, try alice.exchange(bob.public_key, "root-e2e"));
    try testing.expectEqual(k_ab, try bob.exchange(alice.public_key, "root-e2e"));

    // Arbitrary-length derivation matches across both peers.
    var ext_ab: [96]u8 = undefined;
    var ext_ba: [96]u8 = undefined;
    defer zeroize(&ext_ab);
    defer zeroize(&ext_ba);
    try deriveKey(alice.secret_key, bob.public_key, "root-e2e-96", &ext_ab);
    try bob.deriveKey(alice.public_key, "root-e2e-96", &ext_ba);
    try testing.expectEqual(ext_ab, ext_ba);

    // Interoperate directly with decaf448 additive key tweaking functions.
    var tweak: Tweak = @splat(0);
    for (0..55) |i| {
        tweak[i] = @truncate(i * 23 + 11);
    }
    tweak[55] = 0x1F;

    var alice_tweaked = try alice.tweakAdd(tweak);
    defer alice_tweaked.zeroize();
    const alice_pk_tweaked = try decaf448.tweakAddPublic(alice.public_key, tweak);
    try testing.expectEqual(alice_tweaked.public_key, alice_pk_tweaked);

    try testing.expectEqual(
        try alice_tweaked.exchange(bob.public_key, "root-tweaked"),
        try bob.exchange(alice_pk_tweaked, "root-tweaked"),
    );
}
