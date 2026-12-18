//! **X448-Decaf (`x448decaf-v1`)** — prime-order Elliptic Curve Diffie-Hellman
//! key exchange built directly on RFC 9496 Decaf448 (`decaf448`) and SHAKE256.
//!
//! Protocol specification (`x448decaf-v1`):
//! 1. Parse `sk` as a canonical scalar `x` in `[1, l - 1]`; reject `0` or `>= l`
//!    with `error.InvalidSecretKey`.
//! 2. Decode `peer_pk` as a canonical non-identity Decaf448 element `Q != I`;
//!    reject invalid encodings or identity with `error.InvalidPublicKey`.
//! 3. Obtain canonical local public key `pk_self = x * G` (derived on the fly in
//!    stateless `exchange`/`deriveKey`, or checked against the cache in `KeyPair`).
//! 4. Compute constant-time shared point `S = x * Q`; reject `S == I` with
//!    `error.IdentitySharedSecret`.
//! 5. Order `(pk_lo, pk_hi)` lexicographically by unsigned byte comparison of the
//!    56-byte canonical encodings so peers execute a single role-free exchange.
//! 6. Squeeze `out.len` bytes (`out.len >= 1`) from SHAKE256 over the injective,
//!    length-framed transcript:
//!      `"x448decaf-v1" || S.encode() || pk_lo || pk_hi || u64_le(out.len) || u64_le(context.len) || context`
//! 7. Wipe `x448decaf`-owned secret stack variables (`Scalar`, `Element`, raw
//!    `S.encode()`, and the entire `Shake256` state including capacity and
//!    absorb/squeeze buffers) via `std.crypto.secureZero` on both success and
//!    error exit paths (ABI parameter copies and popped internal frames inside
//!    `decaf448` cannot be guaranteed wiped by callers).
//!
//! Security properties:
//! - Pure freestanding Zig: no libc, no heap allocator, no `u128`.
//! - KDF-only output: raw 56-byte `S.encode()` bytes are never exposed.
//! - Constant-time scalar multiplication via `decaf448.Element.scalarMul` and
//!   branchless public-key transcript ordering.

const std = @import("std");
const decaf448 = @import("decaf448");

const Scalar = decaf448.Scalar;
const Element = decaf448.Element;
const Shake256 = std.crypto.hash.sha3.Shake256;

comptime {
    std.debug.assert(@bitSizeOf(usize) <= 64);
}

/// Domain separation tag absorbed as the prefix of every `x448decaf-v1` transcript.
pub const DOMAIN_TAG = "x448decaf-v1";

/// Default derived shared key length in bytes (256 bits).
pub const SHARED_KEY_LEN: usize = 32;

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = decaf448.SecretKey;

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = decaf448.PublicKey;

/// Canonical 56-byte little-endian additive tweak encoding a scalar in `[0, l - 1]`.
pub const Tweak = decaf448.Tweak;

/// Canonical lexicographically ordered pair of Decaf448 public keys (`lo <= hi`).
pub const OrderedPublicKeys = decaf448.OrderedPublicKeys;

/// Branchlessly orders two 56-byte public keys in ascending unsigned byte order.
pub const orderPublicKeys = decaf448.orderPublicKeys;

/// Default 32-byte derived symmetric shared key returned by `exchange`.
pub const SharedKey = [SHARED_KEY_LEN]u8;

/// Error set returned by `x448decaf-v1` key exchange and key derivation operations.
pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidOutputLength,
    IdentitySharedSecret,
};

/// Performs a symmetric `x448decaf-v1` key exchange and returns a 32-byte `SharedKey`.
///
/// Always derives `pk_self = sk * G` from `sk` so both public keys are authentically
/// bound into the SHAKE256 transcript. Wipes all secret intermediates before return.
pub fn exchange(sk: SecretKey, peer_pk: PublicKey, context: []const u8) Error!SharedKey {
    var out: SharedKey align(@alignOf(usize)) = undefined;
    defer decaf448.wipeAligned(SHARED_KEY_LEN, &out);
    try deriveKeyFromPtr(&sk, &peer_pk, context, &out);
    return out;
}

/// Performs a symmetric `x448decaf-v1` key exchange and fills `out` (`out.len >= 1`)
/// with domain-separated SHAKE256 key material.
///
/// Distinct `out.len` values are domain-separated via `u64_le(out.len)` in the
/// transcript and therefore produce cryptographically independent byte streams
/// (never prefixes of one another). Leaves `out` completely untouched on error.
pub fn deriveKey(
    sk: SecretKey,
    peer_pk: PublicKey,
    context: []const u8,
    out: []u8,
) Error!void {
    try deriveKeyFromPtr(&sk, &peer_pk, context, out);
}

/// Performs a symmetric `x448decaf-v1` key exchange directly on a shared
/// `decaf448.KeyPair`, verifying its cached `public_key` in constant time.
pub fn exchangeKeyPair(
    kp: *const decaf448.KeyPair,
    peer_pk: PublicKey,
    context: []const u8,
) Error!SharedKey {
    var out: SharedKey align(@alignOf(usize)) = undefined;
    defer decaf448.wipeAligned(SHARED_KEY_LEN, &out);
    try deriveCore(&kp.secret_key, &kp.public_key, &peer_pk, context, &out);
    return out;
}

/// Performs a symmetric `x448decaf-v1` key derivation directly on a shared
/// `decaf448.KeyPair`, verifying its cached `public_key` in constant time.
pub fn deriveKeyPair(
    kp: *const decaf448.KeyPair,
    peer_pk: PublicKey,
    context: []const u8,
    out: []u8,
) Error!void {
    try deriveCore(&kp.secret_key, &kp.public_key, &peer_pk, context, out);
}

/// Pointer-forwarding entry point shared by `exchange`, `deriveKey`, and `c_api.zig`
/// to avoid unzeroized by-value stack copies of `SecretKey` across call boundaries.
pub fn deriveKeyFromPtr(
    sk: *const SecretKey,
    peer_pk: *const PublicKey,
    context: []const u8,
    out: []u8,
) Error!void {
    try deriveCore(sk, null, peer_pk, context, out);
}

/// Validated Decaf448 key pair caching `public_key = derivePublicKey(secret_key)`
/// at construction and delegating key management to `decaf448.KeyPair`.
///
/// Exchange methods verify the cached public key against `secret_key` in constant
/// time before using it, so inconsistent public-field mutations fail with
/// `error.InvalidPublicKey`. Construct pairs via `fromSecretKey`, `fromSeedWide`,
/// `fromDecaf`, or `tweakAdd`. Always call `defer kp.zeroize();` when disposing
/// of a `KeyPair`.
pub const KeyPair = struct {
    secret_key: SecretKey,
    public_key: PublicKey,

    /// Wraps an already-constructed `decaf448.KeyPair` without re-deriving `sk * G`.
    pub inline fn fromDecaf(kp: decaf448.KeyPair) KeyPair {
        return .{
            .secret_key = kp.secret_key,
            .public_key = kp.public_key,
        };
    }

    /// Converts this key pair to a shared `decaf448.KeyPair` with identical bytes.
    pub inline fn toDecaf(self: KeyPair) decaf448.KeyPair {
        return .{
            .secret_key = self.secret_key,
            .public_key = self.public_key,
        };
    }

    /// Validates `sk` in `[1, l - 1]` and derives its canonical public key `sk * G`.
    pub fn fromSecretKey(sk: SecretKey) Error!KeyPair {
        const kp = decaf448.KeyPair.fromSecretKey(sk) catch return error.InvalidSecretKey;
        return fromDecaf(kp);
    }

    /// Derives a `KeyPair` by reducing 112 uniform seed bytes modulo `l`
    /// (RFC 9496 §5.4 wide scalar reduction).
    ///
    /// Returns `error.InvalidSecretKey` if the reduced scalar equals `0 mod l`.
    pub fn fromSeedWide(wide_seed: [112]u8) Error!KeyPair {
        const kp = decaf448.KeyPair.fromSeedWide(wide_seed) catch return error.InvalidSecretKey;
        return fromDecaf(kp);
    }

    /// Alias for `fromSeedWide` matching `decaf448.KeyPair.fromBytesWide`.
    pub const fromBytesWide = fromSeedWide;

    /// Validates `secret_key` in `[1, l - 1]` and checks `public_key == secret_key * G`
    /// in constant time via `decaf448.KeyPair.validate`.
    pub fn validate(self: *const KeyPair) decaf448.Error!void {
        var kp: decaf448.KeyPair align(@alignOf(usize)) = self.toDecaf();
        defer decaf448.wipeAligned(@sizeOf(decaf448.KeyPair), std.mem.asBytes(&kp));
        return kp.validate();
    }

    /// Performs a symmetric `x448decaf-v1` key exchange using the cached public key
    /// and returns a 32-byte `SharedKey`.
    pub fn exchange(self: *const KeyPair, peer_pk: PublicKey, context: []const u8) Error!SharedKey {
        var out: SharedKey align(@alignOf(usize)) = undefined;
        defer decaf448.wipeAligned(SHARED_KEY_LEN, &out);
        try deriveCore(&self.secret_key, &self.public_key, &peer_pk, context, &out);
        return out;
    }

    /// Performs a symmetric `x448decaf-v1` key exchange using the cached public key
    /// and fills `out` (`out.len >= 1`). Leaves `out` untouched on error.
    pub fn deriveKey(
        self: *const KeyPair,
        peer_pk: PublicKey,
        context: []const u8,
        out: []u8,
    ) Error!void {
        try deriveCore(&self.secret_key, &self.public_key, &peer_pk, context, out);
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, (sk + tweak) * G)`
    /// in a single constant-time base-point multiplication via `decaf448.KeyPair.tweakAdd`.
    ///
    /// Preserves the `KeyPair` homomorphism invariant and wipes intermediate secret
    /// key material on both success and error exit paths.
    pub fn tweakAdd(self: *const KeyPair, tweak: Tweak) decaf448.Error!KeyPair {
        var kp: decaf448.KeyPair align(@alignOf(usize)) = self.toDecaf();
        defer decaf448.wipeAligned(@sizeOf(decaf448.KeyPair), std.mem.asBytes(&kp));
        var tweaked = try kp.tweakAdd(tweak);
        if (@as(bool, @bitCast(decaf448.ctIsZero56Bit(&self.public_key)))) {
            tweaked.zeroize();
            return error.InvalidPublicKey;
        }
        return fromDecaf(tweaked);
    }

    /// Constant-time equality over both `secret_key` and `public_key`.
    pub fn eql(self: KeyPair, other: KeyPair) bool {
        const sk_eq: u32 = decaf448.ctEql56Bit(&self.secret_key, &other.secret_key);
        const pk_eq: u32 = decaf448.ctEql56Bit(&self.public_key, &other.public_key);
        return @bitCast(@as(u1, @truncate(decaf448.ctBarrierU32(sk_eq & pk_eq))));
    }

    /// Constant-time selection: returns `b` when `cond == 1`, `a` when `0`.
    pub inline fn ctSelect(a: KeyPair, b: KeyPair, cond: u1) KeyPair {
        return fromDecaf(decaf448.KeyPair.ctSelect(a.toDecaf(), b.toDecaf(), cond));
    }

    /// Constant-time in-place conditional swap of two key pairs when `swap == 1`.
    pub inline fn ctCondSwap(a: *KeyPair, b: *KeyPair, swap: u1) void {
        decaf448.ctCondSwap56(&a.secret_key, &b.secret_key, swap);
        decaf448.ctCondSwap56(&a.public_key, &b.public_key, swap);
    }

    /// Securely wipes all bytes of this `KeyPair` (`secret_key` and `public_key`)
    /// using volatile writes so the compiler cannot elide cleanup.
    pub fn zeroize(self: *KeyPair) void {
        decaf448.zeroize(std.mem.asBytes(self));
    }
};

/// Naming alias matching `decaf448.Keypair` and `schnorr448.Keypair`.
pub const Keypair = KeyPair;

comptime {
    std.debug.assert(@sizeOf(KeyPair) == @sizeOf(SecretKey) + @sizeOf(PublicKey));
    std.debug.assert(@sizeOf(decaf448.KeyPair) % @sizeOf(usize) == 0);
    std.debug.assert(@alignOf(Shake256) >= @alignOf(usize) and @sizeOf(Shake256) % @sizeOf(usize) == 0);
}

// ============================================================================
// Internal Helpers
// ============================================================================

/// Fixed byte length of the `x448decaf-v1` transcript header preceding `context`:
/// `"x448decaf-v1"` (12) || `S.encode()` (56) || `pk_lo` (56) || `pk_hi` (56) || `out_len` (8) || `ctx_len` (8) == 196.
const TRANSCRIPT_PREFIX_LEN: usize = DOMAIN_TAG.len + 56 + 56 + 56 + 8 + 8;

/// Word-aligned staging capacity (`200` bytes == `25 * 8` == `50 * 4`) for `wipeAligned`.
const TRANSCRIPT_BUF_LEN: usize = 200;

/// Shared constant-time ECDH + SHAKE256 derivation core for stateless and
/// `KeyPair` entry points.
///
/// Rejects invalid `out.len`, `sk`, and `peer_pk` up front, optionally verifies
/// an expected cached local public key in constant time (`decaf448.ctEql56Bit`)
/// before running variable-base DH, and isolates curve and KDF phases into
/// sibling stack frames so peak stack depth stays minimal on constrained 32-bit
/// targets (e.g., ARM Cortex-M4).
fn deriveCore(
    sk: *const SecretKey,
    expected_pk_self: ?*const PublicKey,
    peer_pk: *const PublicKey,
    context: []const u8,
    out: []u8,
) Error!void {
    if (out.len == 0) return error.InvalidOutputLength;

    var x = try parseSecretKey(sk);
    defer x.zeroize();

    if (@as(bool, @bitCast(decaf448.ctIsZero56Bit(peer_pk)))) return error.InvalidPublicKey;
    var decoded = @call(.never_inline, Element.decode, .{peer_pk.*});
    const peer_elem: *Element = if (decoded) |*e| e else |_| return error.InvalidPublicKey;
    defer peer_elem.zeroize();

    var pk_self: PublicKey align(@alignOf(usize)) = derivePublicKeyBytes(&x);
    defer decaf448.wipeAligned(56, &pk_self);
    if (expected_pk_self) |expected| {
        if (!@as(bool, @bitCast(decaf448.ctEql56Bit(&pk_self, expected)))) {
            return error.InvalidPublicKey;
        }
    }

    try deriveWithValidatedInputs(&x, &pk_self, peer_elem, peer_pk, context, out);
}

/// Parses `sk` as a canonical non-zero scalar `x in [1, l - 1]` in its own
/// popped stack frame so validation temporaries do not stay live across DH.
noinline fn parseSecretKey(sk: *const SecretKey) Error!Scalar {
    var x = Scalar.fromBytesCanonical(sk.*) catch return error.InvalidSecretKey;
    if (x.isZero()) {
        x.zeroize();
        return error.InvalidSecretKey;
    }
    return x;
}

/// Derives `pk = (x * G).encode()` in its own stack frame and wipes the
/// intermediate `Element` before returning so its frame never overlaps
/// variable-base `Element.scalarMul`.
noinline fn derivePublicKeyBytes(x: *const Scalar) PublicKey {
    var self_elem = Element.scalarMulBase(x.*);
    defer self_elem.zeroize();
    return self_elem.encode();
}

/// Encodes `elem` in its own stack frame without copying 256 bytes into the caller frame.
noinline fn encodeElement(elem: *const Element) [56]u8 {
    return @call(.never_inline, Element.encode, .{elem.*});
}

/// Assembles the fixed 196-byte `x448decaf-v1` header, absorbs it alongside any
/// `context` into SHAKE256, squeezes `out`, and wipes both the header and sponge.
fn deriveTranscriptKey(
    s_bytes: *const [56]u8,
    pk_self: *const PublicKey,
    peer_pk: *const PublicKey,
    context: []const u8,
    out: []u8,
) void {
    const ordered = decaf448.orderPublicKeys(pk_self.*, peer_pk.*);

    var prefix: [TRANSCRIPT_BUF_LEN]u8 align(@alignOf(usize)) = @splat(0);
    defer decaf448.wipeAligned(TRANSCRIPT_BUF_LEN, &prefix);

    prefix[0..12].* = DOMAIN_TAG.*;
    prefix[12..68].* = s_bytes.*;
    prefix[68..124].* = ordered.lo;
    prefix[124..180].* = ordered.hi;
    std.mem.writeInt(u64, prefix[180..188], @as(u64, out.len), .little);
    std.mem.writeInt(u64, prefix[188..196], @as(u64, context.len), .little);

    var shake = Shake256.init(.{});
    defer secureZeroShake(&shake);

    shake.update(prefix[0..TRANSCRIPT_PREFIX_LEN]);
    if (context.len > 0) {
        shake.update(context);
    }
    shake.squeeze(out);
}

/// Core `x448decaf-v1` DH multiplication and SHAKE256 transcript derivation on
/// already-validated `x`, `pk_self`, and `(peer_elem, peer_pk)`.
///
/// Rejects an identity shared point (`S == I <=> S.encode() == [0u8; 56]` per
/// RFC 9496 §5.3) and absorbs the complete transcript into the stack sponge
/// before writing any byte to `out`, preserving aliasing safety and leaving
/// `out` unmodified on error.
noinline fn deriveWithValidatedInputs(
    x: *const Scalar,
    pk_self: *const PublicKey,
    peer_elem: *const Element,
    peer_pk: *const PublicKey,
    context: []const u8,
    out: []u8,
) Error!void {
    var s_bytes: [56]u8 align(@alignOf(usize)) = undefined;
    defer decaf448.wipeAligned(56, &s_bytes);

    {
        var shared_elem = @call(.never_inline, Element.scalarMul, .{ peer_elem.*, x.* });
        defer shared_elem.zeroize();
        s_bytes = encodeElement(&shared_elem);
    }
    if (@as(bool, @bitCast(decaf448.ctIsZero56Bit(&s_bytes)))) return error.IdentitySharedSecret;

    @call(.never_inline, deriveTranscriptKey, .{ &s_bytes, pk_self, peer_pk, context, out });
}

/// Wipes the entire `Shake256` struct (Keccak rate + capacity, absorb buffer,
/// squeeze buffer, offset, and padding flags) via word-sized volatile writes.
/// Required because `Shake256.final` only clears `0..rate` of the permutation state.
inline fn secureZeroShake(shake: *Shake256) void {
    decaf448.wipeAligned(@sizeOf(Shake256), std.mem.asBytes(shake));
}

// ============================================================================
// Unit Tests & Independently Anchored Reference Vectors
// ============================================================================

const testing = std.testing;

/// Compile-time hex decoder for fixed-length test vectors (ignoring whitespace).
fn hexBytes(comptime len: usize, comptime hex: []const u8) [len]u8 {
    return comptime blk: {
        @setEvalBranchQuota(50_000);
        var out: [len]u8 = undefined;
        var out_idx: usize = 0;
        var hi_nibble: ?u4 = null;
        for (hex) |ch| {
            if (ch == ' ' or ch == '\n' or ch == '\r' or ch == '\t') continue;
            const nibble: u4 = switch (ch) {
                '0'...'9' => @intCast(ch - '0'),
                'a'...'f' => @intCast(ch - 'a' + 10),
                'A'...'F' => @intCast(ch - 'A' + 10),
                else => @compileError("invalid hex character"),
            };
            if (hi_nibble) |hi| {
                if (out_idx >= len) @compileError("hex string exceeds target length");
                out[out_idx] = (@as(u8, hi) << 4) | @as(u8, nibble);
                out_idx += 1;
                hi_nibble = null;
            } else {
                hi_nibble = nibble;
            }
        }
        if (hi_nibble != null or out_idx != len) {
            @compileError("hex string decoded length mismatch");
        }
        break :blk out;
    };
}

fn scalarFromU8(v: u8) [56]u8 {
    var out: [56]u8 = @splat(0);
    out[0] = v;
    return out;
}

fn deterministicSeed(mul_step: usize, add_bias: usize) [112]u8 {
    var seed: [112]u8 = undefined;
    for (0..seed.len) |i| {
        seed[i] = @truncate(i * mul_step + add_bias);
    }
    return seed;
}

fn deterministicScalarBytes(mul_step: usize, add_bias: usize, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

// Boundary scalar constants (little-endian 56 bytes):
const scalar_zero: [56]u8 = @splat(0);
const scalar_l_minus_2 = hexBytes(
    56,
    "f14458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_minus_1 = hexBytes(
    56,
    "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l = hexBytes(
    56,
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_plus_1 = hexBytes(
    56,
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_pow446 = hexBytes(
    56,
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 and p + 1.
const field_p = hexBytes(
    56,
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const field_p_plus_1 = hexBytes(
    56,
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);

// RFC 9496 Appendix B.1 generator multiples used as independent curve anchors.
const rfc9496_b1 = hexBytes(
    56,
    "66666666 66666666 66666666 66666666 66666666 66666666 66666666" ++
        "33333333 33333333 33333333 33333333 33333333 33333333 33333333",
);
const rfc9496_b2 = hexBytes(
    56,
    "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a" ++
        "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75",
);
const rfc9496_b3 = hexBytes(
    56,
    "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7" ++
        "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc",
);
const rfc9496_b5 = hexBytes(
    56,
    "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a" ++
        "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e",
);
const rfc9496_b6 = hexBytes(
    56,
    "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8" ++
        "779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c",
);
const rfc9496_b9 = hexBytes(
    56,
    "20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26" ++
        "3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55",
);
const rfc9496_b15 = hexBytes(
    56,
    "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a" ++
        "58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056",
);

// RFC 9496 Appendix B.2: All 21 invalid Decaf448 encodings.
const rfc9496_invalid_encodings = [_][56]u8{
    // Non-canonical field encodings (>= p).
    hexBytes(
        56,
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hexBytes(
        56,
        "0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    // Negative field elements (LSB == 1).
    hexBytes(
        56,
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
            "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    ),
    hexBytes(
        56,
        "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6" ++
            "cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
    ),
    hexBytes(
        56,
        "810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70" ++
            "10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d",
    ),
    hexBytes(
        56,
        "d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226" ++
            "7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301",
    ),
    hexBytes(
        56,
        "9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40" ++
            "fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74",
    ),
    hexBytes(
        56,
        "53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c" ++
            "5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a",
    ),
    hexBytes(
        56,
        "697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3" ++
            "a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80",
    ),
    // Non-square x^2.
    hexBytes(
        56,
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
            "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
    ),
    hexBytes(
        56,
        "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4" ++
            "40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
    ),
    hexBytes(
        56,
        "982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8" ++
            "a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5",
    ),
    hexBytes(
        56,
        "baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee" ++
            "4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574",
    ),
    hexBytes(
        56,
        "2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf" ++
            "6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242",
    ),
    hexBytes(
        56,
        "f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788" ++
            "388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63",
    ),
    hexBytes(
        56,
        "5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07" ++
            "cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c",
    ),
};

test "orderPublicKeys matches unsigned std.mem.order across byte positions and sign bit" {
    // Differ at first byte, including 0x7F vs 0x80 (verifies unsigned ordering).
    var a: PublicKey = @splat(0x55);
    var b: PublicKey = @splat(0x55);
    a[0] = 0x7F;
    b[0] = 0x80;
    const ord1 = orderPublicKeys(a, b);
    try testing.expectEqual(a, ord1.lo);
    try testing.expectEqual(b, ord1.hi);
    const ord1_rev = orderPublicKeys(b, a);
    try testing.expectEqual(a, ord1_rev.lo);
    try testing.expectEqual(b, ord1_rev.hi);

    // Equal arrays.
    const ord_eq = orderPublicKeys(a, a);
    try testing.expectEqual(a, ord_eq.lo);
    try testing.expectEqual(a, ord_eq.hi);

    // Differ at every individual byte index 0..55, with opposing bytes at later indices.
    for (0..56) |pos| {
        var x: PublicKey = @splat(0x42);
        var y: PublicKey = @splat(0x42);
        x[pos] = 0x10;
        y[pos] = 0xF0;
        if (pos + 1 < 56) {
            x[pos + 1] = 0xFF;
            y[pos + 1] = 0x00;
        }
        try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, &x, &y));
        const res_xy = orderPublicKeys(x, y);
        const res_yx = orderPublicKeys(y, x);
        try testing.expectEqual(x, res_xy.lo);
        try testing.expectEqual(y, res_xy.hi);
        try testing.expectEqual(x, res_yx.lo);
        try testing.expectEqual(y, res_yx.hi);
    }

    // RFC 9496 B[2] (0xc8...) vs B[3] (0xa0...): B[3] < B[2].
    const ord_b23 = orderPublicKeys(rfc9496_b2, rfc9496_b3);
    try testing.expectEqual(rfc9496_b3, ord_b23.lo);
    try testing.expectEqual(rfc9496_b2, ord_b23.hi);
}

test "independently anchored x448decaf-v1 reference vectors (RFC 9496 B.1 + Python SHAKE256)" {
    // All expected digests below were computed independently with Python's
    // `hashlib.shake_256` directly from RFC 9496 Appendix B.1 generator multiples.

    // Vector 1: sk_A = 2 (pk = B[2]), sk_B = 3 (pk = B[3]), S = B[6], ctx = "", out_len = 32.
    const expected_v1 = hexBytes(
        32,
        "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
    );
    const v1_ab = try exchange(scalarFromU8(2), rfc9496_b3, "");
    const v1_ba = try exchange(scalarFromU8(3), rfc9496_b2, "");
    try testing.expectEqual(expected_v1, v1_ab);
    try testing.expectEqual(expected_v1, v1_ba);

    // Must never equal raw S.encode()[0..32].
    try testing.expect(!std.mem.eql(u8, &v1_ab, rfc9496_b6[0..32]));

    // Vector 2: sk_A = 2, sk_B = 3, ctx = "x448decaf-test-context", out_len = 64 & 32.
    const expected_v2_64 = hexBytes(
        64,
        "7efccbebd948ff03f808e6d9c54a4003d11637f560c4167085f7d739722a8657" ++
            "78c18a849862ccd5b30fae890450449f5f202d4ffb4824343ab5e1f8993fad5e",
    );
    const expected_v2_32 = hexBytes(
        32,
        "18d4f20d0e9c4a1f801c8280f2d5813052dbdee19df7e0aee79d4bac193754f7",
    );
    var out64_ab: [64]u8 = undefined;
    var out64_ba: [64]u8 = undefined;
    try deriveKey(scalarFromU8(2), rfc9496_b3, "x448decaf-test-context", &out64_ab);
    try deriveKey(scalarFromU8(3), rfc9496_b2, "x448decaf-test-context", &out64_ba);
    try testing.expectEqual(expected_v2_64, out64_ab);
    try testing.expectEqual(expected_v2_64, out64_ba);

    const v2_32 = try exchange(scalarFromU8(2), rfc9496_b3, "x448decaf-test-context");
    try testing.expectEqual(expected_v2_32, v2_32);
    try testing.expect(!std.mem.eql(u8, &v2_32, out64_ab[0..32]));

    // Vector 3 (Self-DH): sk_A = sk_B = 3 (pk_lo == pk_hi == B[3]), S = B[9], ctx = "self-dh", out_len = 32.
    const expected_v3 = hexBytes(
        32,
        "b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f",
    );
    const v3 = try exchange(scalarFromU8(3), rfc9496_b3, "self-dh");
    try testing.expectEqual(expected_v3, v3);

    // Vector 4 (Multi-block absorb & squeeze > 136B SHAKE256 rate):
    // sk_A = 3, sk_B = 5, S = B[15], ctx = 200 bytes, out_len = 150.
    var ctx4: [200]u8 = undefined;
    for (0..ctx4.len) |i| {
        ctx4[i] = @truncate(i * 37 + 11);
    }
    const expected_v4 = hexBytes(
        150,
        "3917542658617210e5454ba3775dbb5e0a1a69564fd739bde046d317dd21448b" ++
            "bdd714e2718cc35290ed518c67c4ea5f884bafa47415ccebe8caf9fa1b015795" ++
            "2987d6133c285a9c40be1f8fa07de2ba77313eb90449a1e013ddacf77662aefa" ++
            "8625a77d67875c1ef151ed263fd565022d95952fd1d2b89c84231b2f8f6d434b" ++
            "57f8002482b168893bf842e19502dfa415135e472229",
    );
    var out150_ab: [150]u8 = undefined;
    var out150_ba: [150]u8 = undefined;
    try deriveKey(scalarFromU8(3), rfc9496_b5, &ctx4, &out150_ab);
    try deriveKey(scalarFromU8(5), rfc9496_b3, &ctx4, &out150_ba);
    try testing.expectEqual(expected_v4, out150_ab);
    try testing.expectEqual(expected_v4, out150_ba);

    // Output-length boundary vectors: 1 byte, 136 bytes (exact rate), 137 bytes (rate + 1).
    var out1: [1]u8 = undefined;
    try deriveKey(scalarFromU8(2), rfc9496_b3, "", &out1);
    try testing.expectEqual(@as(u8, 0x74), out1[0]);

    const expected_136 = hexBytes(
        136,
        "3559f1ed7e6e0c7fcfea0399dee4102cfbabfa19eb4dfb43cec007d44fdbc9dd" ++
            "cab6d5c8ac8494961b56ba85aafd55af1508fa3d959fbe97f37c089e6047b592" ++
            "2cd83e9a4bc649d65462d45497c6fc8a7819568852c3c114beb03a9c44a02fe2" ++
            "326b4ef4d43836eee7c30433a2e642b3b29396009962e08ce6a23e15c4c1f005" ++
            "ad8cfcd338ecb279",
    );
    const expected_137 = hexBytes(
        137,
        "00c4dc82d039e73996bfdc17629a6d893871243b0f10eaddd5cb8b78f37c765c" ++
            "653b372607b73093da61aedf72582424496b89cac2152019a0c51e3d748d8647" ++
            "cdc4a7dc883acae0bd23e95f4a3cdbc01e5743fe557e0c9326cecaefb723c5c4a" ++
            "f9dcce51a04d957297500564367caeb9b2061da4d9dd82566d5a30a76dd8a2d1" ++
            "88bd86f408247857c",
    );
    var out136: [136]u8 = undefined;
    var out137: [137]u8 = undefined;
    try deriveKey(scalarFromU8(2), rfc9496_b3, "", &out136);
    try deriveKey(scalarFromU8(2), rfc9496_b3, "", &out137);
    try testing.expectEqual(expected_136, out136);
    try testing.expectEqual(expected_137, out137);
    try testing.expect(!std.mem.eql(u8, &out136, out137[0..136]));
}

test "commutativity across wide-seed keys, boundary scalars, and output lengths" {
    var seed_a = deterministicSeed(43, 19);
    defer decaf448.zeroize(&seed_a);
    var seed_b = deterministicSeed(71, 103);
    defer decaf448.zeroize(&seed_b);

    var kp_a = try KeyPair.fromSeedWide(seed_a);
    defer kp_a.zeroize();
    var kp_b = try KeyPair.fromSeedWide(seed_b);
    defer kp_b.zeroize();

    // Ensure both public keys are distinct and exercise both lexicographic directions.
    try testing.expect(!std.mem.eql(u8, &kp_a.public_key, &kp_b.public_key));

    const shared_ab = try exchange(kp_a.secret_key, kp_b.public_key, "p2p-session");
    const shared_ba = try exchange(kp_b.secret_key, kp_a.public_key, "p2p-session");
    try testing.expectEqual(shared_ab, shared_ba);

    // Arbitrary output lengths including 512 bytes (multiple squeeze blocks).
    var out512_ab: [512]u8 = undefined;
    var out512_ba: [512]u8 = undefined;
    try deriveKey(kp_a.secret_key, kp_b.public_key, "bulk-keying", &out512_ab);
    try deriveKey(kp_b.secret_key, kp_a.public_key, "bulk-keying", &out512_ba);
    try testing.expectEqual(out512_ab, out512_ba);

    // Boundary scalars: (l - 1) and (l - 2).
    const pk_lm1 = try decaf448.derivePublicKey(scalar_l_minus_1);
    const pk_lm2 = try decaf448.derivePublicKey(scalar_l_minus_2);
    const bnd_ab = try exchange(scalar_l_minus_1, pk_lm2, "boundary");
    const bnd_ba = try exchange(scalar_l_minus_2, pk_lm1, "boundary");
    try testing.expectEqual(bnd_ab, bnd_ba);
}

test "KeyPair equivalence, rvalue ergonomics, tweaking, and zeroization" {
    var seed_a = deterministicSeed(29, 7);
    defer decaf448.zeroize(&seed_a);
    var seed_b = deterministicSeed(53, 89);
    defer decaf448.zeroize(&seed_b);

    var kp_a = try KeyPair.fromSeedWide(seed_a);
    defer kp_a.zeroize();
    var kp_b = try KeyPair.fromSeedWide(seed_b);
    defer kp_b.zeroize();

    // Verify fromSeedWide matches Scalar.fromBytesWide + derivePublicKey.
    try testing.expectEqual(Scalar.fromBytesWide(seed_a).toBytes(), kp_a.secret_key);
    try testing.expectEqual(try decaf448.derivePublicKey(kp_a.secret_key), kp_a.public_key);

    // KeyPair.fromSecretKey matches stateless exchange & deriveKey.
    var kp_a_from_sk = try KeyPair.fromSecretKey(kp_a.secret_key);
    defer kp_a_from_sk.zeroize();
    try testing.expectEqual(kp_a.public_key, kp_a_from_sk.public_key);

    const k_stateless = try exchange(kp_a.secret_key, kp_b.public_key, "kp-ctx");
    const k_kp_a = try kp_a.exchange(kp_b.public_key, "kp-ctx");
    const k_kp_b = try kp_b.exchange(kp_a.public_key, "kp-ctx");
    try testing.expectEqual(k_stateless, k_kp_a);
    try testing.expectEqual(k_stateless, k_kp_b);

    // Rvalue temporary and `const KeyPair` ergonomics with `*const KeyPair`.
    const kp_const = try KeyPair.fromSecretKey(kp_a.secret_key);
    try testing.expectEqual(k_stateless, try kp_const.exchange(kp_b.public_key, "kp-ctx"));
    const k_rvalue = try (try KeyPair.fromSecretKey(kp_a.secret_key)).exchange(kp_b.public_key, "kp-ctx");
    try testing.expectEqual(k_stateless, k_rvalue);

    // Aliasing safety: `out` overlapping `context` must match non-aliased derivation.
    var aliased_buf: [64]u8 = @splat(0);
    const alias_ctx = "overlap-context-1234";
    @memcpy(aliased_buf[0..alias_ctx.len], alias_ctx);
    var ref_alias_out: [64]u8 = undefined;
    try deriveKey(kp_a.secret_key, kp_b.public_key, alias_ctx, &ref_alias_out);
    try deriveKey(kp_a.secret_key, kp_b.public_key, aliased_buf[0..alias_ctx.len], &aliased_buf);
    try testing.expectEqual(ref_alias_out, aliased_buf);

    @memcpy(aliased_buf[0..alias_ctx.len], alias_ctx);
    try kp_a.deriveKey(kp_b.public_key, aliased_buf[0..alias_ctx.len], &aliased_buf);
    try testing.expectEqual(ref_alias_out, aliased_buf);

    var out48_stateless: [48]u8 = undefined;
    var out48_kp: [48]u8 = undefined;
    var out48_rvalue: [48]u8 = undefined;
    try deriveKey(kp_a.secret_key, kp_b.public_key, "kp-derive", &out48_stateless);
    try kp_a.deriveKey(kp_b.public_key, "kp-derive", &out48_kp);
    try (try KeyPair.fromSeedWide(seed_a)).deriveKey(kp_b.public_key, "kp-derive", &out48_rvalue);
    try testing.expectEqual(out48_stateless, out48_kp);
    try testing.expectEqual(out48_stateless, out48_rvalue);

    // KeyPair.fromSeedWide rejects seeds reducing to 0 mod l (all-zero and exact l).
    const zero_seed: [112]u8 = @splat(0);
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSeedWide(zero_seed));
    var l_seed: [112]u8 = @splat(0);
    @memcpy(l_seed[0..56], &scalar_l);
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSeedWide(l_seed));

    // KeyPair.fromSecretKey rejects invalid secret keys.
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_zero));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_l));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_l_plus_1));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_pow446));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(all_ff));

    // A different but valid cached public key must not be accepted as this
    // secret key's transcript identity, and errors must leave output untouched.
    var tampered = try KeyPair.fromSecretKey(scalarFromU8(2));
    defer tampered.zeroize();
    tampered.public_key = rfc9496_b3;
    try decaf448.validatePublicKey(tampered.public_key);
    var untouched: SharedKey = @splat(0xa5);
    const untouched_before = untouched;
    try testing.expectError(
        error.InvalidPublicKey,
        tampered.deriveKey(rfc9496_b1, "tampered-keypair", &untouched),
    );
    try testing.expectEqual(untouched_before, untouched);
}

test "homomorphic additive key tweaking interoperability with decaf448" {
    // 1. Anchored RFC 9496 vector check: sk = 1 + tweak 1 == 2, peer = B[3] -> Vector 1.
    const expected_v1 = hexBytes(
        32,
        "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
    );
    var sk_1_tweaked = try decaf448.tweakAddSecret(scalarFromU8(1), scalarFromU8(1));
    defer decaf448.zeroize(&sk_1_tweaked);
    const pk_1_tweaked = try decaf448.tweakAddPublic(rfc9496_b1, scalarFromU8(1));
    try testing.expectEqual(expected_v1, try exchange(sk_1_tweaked, rfc9496_b3, ""));
    try testing.expectEqual(expected_v1, try exchange(scalarFromU8(3), pk_1_tweaked, ""));

    // 2. Full 446-bit keys with single and double-sided tweaking via both stateless and KeyPair APIs.
    var seed_a = deterministicSeed(31, 17);
    defer decaf448.zeroize(&seed_a);
    var seed_b = deterministicSeed(67, 211);
    defer decaf448.zeroize(&seed_b);

    var kp_a = try KeyPair.fromSeedWide(seed_a);
    defer kp_a.zeroize();
    var kp_b = try KeyPair.fromSeedWide(seed_b);
    defer kp_b.zeroize();

    const t1: Tweak = deterministicScalarBytes(47, 5, 0x2d);
    const t2: Tweak = deterministicScalarBytes(83, 13, 0x3a);

    var tweaked_sk_a = try decaf448.tweakAddSecret(kp_a.secret_key, t1);
    defer decaf448.zeroize(&tweaked_sk_a);
    const tweaked_pk_a = try decaf448.tweakAddPublic(kp_a.public_key, t1);

    const s_alice = try exchange(tweaked_sk_a, kp_b.public_key, "tweaked-ecdh");
    const s_bob = try exchange(kp_b.secret_key, tweaked_pk_a, "tweaked-ecdh");
    try testing.expectEqual(s_alice, s_bob);

    // KeyPair.tweakAdd must match decaf448.tweakAddSecret/tweakAddPublic and preserve valid secret_key.
    var kp_a_tw = try kp_a.tweakAdd(t1);
    defer kp_a_tw.zeroize();
    var kp_b_tw = try kp_b.tweakAdd(t2);
    defer kp_b_tw.zeroize();
    try testing.expectEqual(tweaked_sk_a, kp_a_tw.secret_key);
    try testing.expectEqual(tweaked_pk_a, kp_a_tw.public_key);
    try testing.expectEqual(s_alice, try kp_a_tw.exchange(kp_b.public_key, "tweaked-ecdh"));

    // Double-sided tweaking: (sk_A + t1) with (pk_B + t2*G) == (sk_B + t2) with (pk_A + t1*G).
    try testing.expectEqual(
        try kp_a_tw.exchange(kp_b_tw.public_key, "both-tweaked"),
        try kp_b_tw.exchange(kp_a_tw.public_key, "both-tweaked"),
    );

    // Zero tweak is identity.
    var kp_a_zero = try kp_a.tweakAdd(scalar_zero);
    defer kp_a_zero.zeroize();
    try testing.expectEqual(kp_a.secret_key, kp_a_zero.secret_key);
    try testing.expectEqual(kp_a.public_key, kp_a_zero.public_key);

    // Wrap-around modulo l: (l - 1) + 2 == 1 -> public key B[1].
    var kp_lm1 = try KeyPair.fromSecretKey(scalar_l_minus_1);
    defer kp_lm1.zeroize();
    var kp_wrapped = try kp_lm1.tweakAdd(scalarFromU8(2));
    defer kp_wrapped.zeroize();
    try testing.expectEqual(scalarFromU8(1), kp_wrapped.secret_key);
    try testing.expectEqual(rfc9496_b1, kp_wrapped.public_key);
    try testing.expectEqual(
        try kp_wrapped.exchange(rfc9496_b3, "wrap"),
        try exchange(scalarFromU8(3), rfc9496_b1, "wrap"),
    );

    // Tweak cancellation and invalid tweaks fail with exact decaf448 errors.
    var x_a = try Scalar.fromBytesCanonical(kp_a.secret_key);
    defer x_a.zeroize();
    const cancel_tweak: Tweak = x_a.neg().toBytes();
    try testing.expectError(error.InvalidSecretKey, kp_a.tweakAdd(cancel_tweak));
    try testing.expectError(error.InvalidTweak, kp_a.tweakAdd(scalar_l));
    try testing.expectError(error.InvalidTweak, kp_a.tweakAdd(all_ff));

    // Corrupted cached public_key fails cleanly in tweakAdd (wiping intermediate new_sk).
    var bad_kp = kp_a;
    defer bad_kp.zeroize();
    bad_kp.public_key = @splat(0);
    try testing.expectError(error.InvalidPublicKey, bad_kp.tweakAdd(t1));
}

test "context separation and output-length domain separation" {
    const sk_a = deterministicScalarBytes(37, 13, 0x2a);
    const sk_b = deterministicScalarBytes(59, 29, 0x31);
    const pk_b = try decaf448.derivePublicKey(sk_b);

    // Distinct contexts produce distinct keys (including "" vs "\x00" vs 8 zero bytes).
    const k_empty = try exchange(sk_a, pk_b, "");
    const k_nul = try exchange(sk_a, pk_b, "\x00");
    const k_nul8 = try exchange(sk_a, pk_b, "\x00\x00\x00\x00\x00\x00\x00\x00");
    const k_ctx_a = try exchange(sk_a, pk_b, "ctx-a");
    const k_ctx_b = try exchange(sk_a, pk_b, "ctx-b");

    const keys = [_]SharedKey{ k_empty, k_nul, k_nul8, k_ctx_a, k_ctx_b };
    for (0..keys.len) |i| {
        for (i + 1..keys.len) |j| {
            try testing.expect(!std.mem.eql(u8, &keys[i], &keys[j]));
        }
    }

    // exchange == deriveKey with 32-byte buffer.
    var out32: [32]u8 = undefined;
    var out64: [64]u8 = undefined;
    try deriveKey(sk_a, pk_b, "len-sep", &out32);
    try deriveKey(sk_a, pk_b, "len-sep", &out64);
    try testing.expectEqual(try exchange(sk_a, pk_b, "len-sep"), out32);

    // Distinct output lengths are never prefixes of one another.
    try testing.expect(!std.mem.eql(u8, &out32, out64[0..32]));
}

test "invalid secret keys, invalid public keys, zero output length, and IdentitySharedSecret guard" {
    const valid_sk = deterministicScalarBytes(41, 17, 0x25);
    const valid_pk = try decaf448.derivePublicKey(deterministicScalarBytes(73, 19, 0x1e));
    var valid_kp = try KeyPair.fromSecretKey(valid_sk);
    defer valid_kp.zeroize();

    const sentinel: [64]u8 = @splat(0xA5);
    var out: [64]u8 = sentinel;

    // Zero output length -> InvalidOutputLength.
    try testing.expectError(error.InvalidOutputLength, deriveKey(valid_sk, valid_pk, "", out[0..0]));
    try testing.expectError(error.InvalidOutputLength, valid_kp.deriveKey(valid_pk, "", out[0..0]));

    // Invalid secret keys -> InvalidSecretKey, output untouched.
    const invalid_sks = [_]SecretKey{
        scalar_zero,
        scalar_l,
        scalar_l_plus_1,
        scalar_pow446,
        all_ff,
    };
    for (invalid_sks) |bad_sk| {
        try testing.expectError(error.InvalidSecretKey, exchange(bad_sk, valid_pk, "ctx"));
        try testing.expectError(error.InvalidSecretKey, deriveKey(bad_sk, valid_pk, "ctx", &out));
        try testing.expectEqual(sentinel, out);
    }

    // Invalid public keys (identity, p, p + 1, all_ff, and all 21 RFC 9496 B.2 vectors)
    // -> InvalidPublicKey, output untouched.
    const extra_invalid_pks = [_]PublicKey{
        Element.identity.encode(),
        field_p,
        field_p_plus_1,
        all_ff,
    };
    for (extra_invalid_pks) |bad_pk| {
        try testing.expectError(error.InvalidPublicKey, exchange(valid_sk, bad_pk, "ctx"));
        try testing.expectError(error.InvalidPublicKey, deriveKey(valid_sk, bad_pk, "ctx", &out));
        try testing.expectError(error.InvalidPublicKey, valid_kp.exchange(bad_pk, "ctx"));
        try testing.expectError(error.InvalidPublicKey, valid_kp.deriveKey(bad_pk, "ctx", &out));
        try testing.expectEqual(sentinel, out);
    }
    for (rfc9496_invalid_encodings) |bad_pk| {
        try testing.expectError(error.InvalidPublicKey, exchange(valid_sk, bad_pk, "ctx"));
        try testing.expectError(error.InvalidPublicKey, deriveKey(valid_sk, bad_pk, "ctx", &out));
        try testing.expectError(error.InvalidPublicKey, valid_kp.exchange(bad_pk, "ctx"));
        try testing.expectEqual(sentinel, out);
    }

    // Mutated KeyPair with corrupted cached public_key -> InvalidPublicKey, output untouched.
    var corrupt_kp = valid_kp;
    defer corrupt_kp.zeroize();
    corrupt_kp.public_key = Element.identity.encode();
    try testing.expectError(error.InvalidPublicKey, corrupt_kp.deriveKey(valid_pk, "ctx", &out));
    try testing.expectEqual(sentinel, out);

    // Defensive IdentitySharedSecret guard inside deriveWithValidatedInputs leaves out untouched.
    var id_elem = Element.identity;
    try testing.expectError(
        error.IdentitySharedSecret,
        deriveWithValidatedInputs(&Scalar.one, &valid_kp.public_key, &id_elem, &valid_pk, "ctx", &out),
    );
    try testing.expectEqual(sentinel, out);
}

test "zeroization wipes KeyPair, Element, and full Shake256 state (rate, capacity, buffers)" {
    // 1. KeyPair.zeroize wipes every byte of KeyPair and prevents subsequent use.
    var kp = try KeyPair.fromSecretKey(deterministicScalarBytes(37, 13, 0x2a));
    kp.zeroize();
    const kp_bytes: []const volatile u8 = std.mem.asBytes(&kp);
    for (0..kp_bytes.len) |i| {
        try testing.expectEqual(@as(u8, 0), kp_bytes[i]);
    }
    try testing.expectError(error.InvalidSecretKey, kp.exchange(rfc9496_b2, ""));
    var out32: [32]u8 = undefined;
    try testing.expectError(error.InvalidSecretKey, kp.deriveKey(rfc9496_b2, "", &out32));
    try testing.expectError(error.InvalidSecretKey, kp.tweakAdd(scalarFromU8(1)));

    // 2. Element.zeroize wipes every byte of an opaque Element.
    var elem = Element.scalarMulBase(try Scalar.fromBytesCanonical(deterministicScalarBytes(23, 9, 0x22)));
    var elem_nonzero = false;
    for (std.mem.asBytes(&elem)) |b| {
        if (b != 0) elem_nonzero = true;
    }
    try testing.expect(elem_nonzero);
    elem.zeroize();
    const elem_bytes: []const volatile u8 = std.mem.asBytes(&elem);
    for (0..elem_bytes.len) |i| {
        try testing.expectEqual(@as(u8, 0), elem_bytes[i]);
    }

    // 3. Demonstrate why Shake256.final alone is insufficient and verify secureZeroShake wipes all bytes.
    var shake = Shake256.init(.{});
    shake.update(DOMAIN_TAG);
    shake.update(&rfc9496_b6);
    shake.update(&rfc9496_b3);
    shake.update(&rfc9496_b2);
    var digest: [32]u8 = undefined;
    shake.final(&digest);

    // Even after Shake256.final(), capacity and squeeze/absorb buffers retain non-zero bytes.
    var residual_nonzero = false;
    for (std.mem.asBytes(&shake)) |b| {
        if (b != 0) residual_nonzero = true;
    }
    try testing.expect(residual_nonzero);

    // secureZeroShake clears every single byte of the struct via volatile writes.
    secureZeroShake(&shake);
    const shake_bytes: []const volatile u8 = std.mem.asBytes(&shake);
    for (0..shake_bytes.len) |i| {
        try testing.expectEqual(@as(u8, 0), shake_bytes[i]);
    }
}

test "constant-time taint check with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    var sk_a: SecretKey = deterministicScalarBytes(41, 17, 0x25);
    const sk_b: SecretKey = deterministicScalarBytes(67, 103, 0x19);
    const pk_b: PublicKey = try decaf448.derivePublicKey(sk_b);

    const expected = try exchange(sk_a, pk_b, "ct-taint");

    ts.classify(&sk_a);
    var kp_a = try KeyPair.fromSecretKey(sk_a);
    defer kp_a.zeroize();
    var derived_stateless = try exchange(sk_a, pk_b, "ct-taint");
    var derived_kp = try kp_a.exchange(pk_b, "ct-taint");

    // Verify constant-time cached-pk rejection even when 55 of 56 prefix bytes match.
    var near_tampered = kp_a;
    defer near_tampered.zeroize();
    ts.declassify(&near_tampered.public_key);
    near_tampered.public_key[55] ^= 0x02;
    ts.classify(&near_tampered.public_key);
    try testing.expectError(error.InvalidPublicKey, near_tampered.exchange(pk_b, "ct-taint"));

    ts.declassify(&derived_stateless);
    ts.declassify(&derived_kp);
    ts.declassify(&sk_a);

    try testing.expectEqual(expected, derived_stateless);
    try testing.expectEqual(expected, derived_kp);
}

test "decaf448 shared KeyPair interop, ctIsZero56Bit, ctEql56Bit, and orderPublicKeys boundaries" {
    // 1. Direct decaf448.KeyPair interoperability (fromDecaf / toDecaf / exchangeKeyPair / deriveKeyPair).
    var dkp_a = try decaf448.KeyPair.fromSeedWide(deterministicSeed(43, 19));
    defer dkp_a.zeroize();
    var dkp_b = try decaf448.KeyPair.fromSeedWide(deterministicSeed(71, 103));
    defer dkp_b.zeroize();

    var kp_a = KeyPair.fromDecaf(dkp_a);
    defer kp_a.zeroize();
    var kp_b = Keypair.fromDecaf(dkp_b);
    defer kp_b.zeroize();

    try kp_a.validate();
    try testing.expect(kp_a.eql(try KeyPair.fromBytesWide(deterministicSeed(43, 19))));
    try testing.expect(!kp_a.eql(kp_b));
    try testing.expect(KeyPair.ctSelect(kp_a, kp_b, 0).eql(kp_a));
    try testing.expect(KeyPair.ctSelect(kp_a, kp_b, 1).eql(kp_b));

    var sw_a = kp_a;
    defer sw_a.zeroize();
    var sw_b = kp_b;
    defer sw_b.zeroize();
    KeyPair.ctCondSwap(&sw_a, &sw_b, 1);
    try testing.expect(sw_a.eql(kp_b) and sw_b.eql(kp_a));

    const expected_shared = try kp_a.exchange(kp_b.public_key, "shared-dkp");
    try testing.expectEqual(expected_shared, try exchangeKeyPair(&dkp_a, dkp_b.public_key, "shared-dkp"));
    try testing.expectEqual(expected_shared, try exchangeKeyPair(&dkp_b, dkp_a.public_key, "shared-dkp"));

    var dk_x: [64]u8 = undefined;
    var dk_d: [64]u8 = undefined;
    try kp_a.deriveKey(kp_b.public_key, "shared-dkp-64", &dk_x);
    try deriveKeyPair(&dkp_b, dkp_a.public_key, "shared-dkp-64", &dk_d);
    try testing.expectEqual(dk_x, dk_d);

    // 2. Exhaustive single-bit sensitivity across all 448 bit positions and 4 alignments.
    var aligned_zero: [64]u8 align(8) = @splat(0);
    var aligned_a: [64]u8 align(8) = undefined;
    var aligned_b: [64]u8 align(8) = undefined;
    for (&aligned_a, 0..) |*byte, idx| byte.* = @truncate(idx *% 53 +% 19);

    for (0..4) |offset| {
        const z_ptr: *const [56]u8 = aligned_zero[offset..][0..56];
        try testing.expectEqual(@as(u1, 1), decaf448.ctIsZero56Bit(z_ptr));

        const a_ptr: *const [56]u8 = aligned_a[offset..][0..56];
        @memcpy(aligned_b[offset..][0..56], a_ptr);
        const b_ptr: *[56]u8 = aligned_b[offset..][0..56];
        try testing.expectEqual(@as(u1, 1), decaf448.ctEql56Bit(a_ptr, b_ptr));

        for (0..56) |byte_idx| {
            for (0..8) |bit_idx| {
                const mask = @as(u8, 1) << @intCast(bit_idx);

                aligned_zero[offset + byte_idx] = mask;
                try testing.expectEqual(@as(u1, 0), decaf448.ctIsZero56Bit(z_ptr));
                aligned_zero[offset + byte_idx] = 0;

                b_ptr[byte_idx] ^= mask;
                try testing.expectEqual(@as(u1, 0), decaf448.ctEql56Bit(a_ptr, b_ptr));
                b_ptr[byte_idx] ^= mask;
            }
        }
    }

    // 2. Borrow propagation across every 32-bit word boundary in `orderPublicKeys`:
    //    When word `w` has `a < b` by 1 (`0x7FFF_FFFF` vs `0x8000_0000`) while
    //    a later word `w + 1` has `a > b` (`0xFFFF_FFFF` vs `0x0000_0000`),
    //    the earlier word `w` must still win (`a < b`), and vice versa.
    for (0..13) |w| {
        var a: PublicKey = @splat(0x55);
        var b: PublicKey = @splat(0x55);
        std.mem.writeInt(u32, a[w * 4 ..][0..4], 0x7FFF_FFFF, .big);
        std.mem.writeInt(u32, b[w * 4 ..][0..4], 0x8000_0000, .big);
        std.mem.writeInt(u32, a[(w + 1) * 4 ..][0..4], 0xFFFF_FFFF, .big);
        std.mem.writeInt(u32, b[(w + 1) * 4 ..][0..4], 0x0000_0000, .big);

        const ab = orderPublicKeys(a, b);
        try testing.expectEqual(a, ab.lo);
        try testing.expectEqual(b, ab.hi);

        const ba = orderPublicKeys(b, a);
        try testing.expectEqual(a, ba.lo);
        try testing.expectEqual(b, ba.hi);
    }
}
