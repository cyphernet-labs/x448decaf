//! Freestanding C ABI layer for **X448-Decaf (`x448decaf-v1`)**.
//!
//! Exports only the 3 `x448decaf_*` functions declared in `include/x448decaf.h`
//! for `libx448decaf.a` with zero libc runtime dependency, zero dynamic memory
//! allocation, zero `u128`, and zero `decaf448_*` symbol exports so
//! `libx448decaf.a` links cleanly alongside `libdecaf448.a` (freestanding
//! targets require only standard compiler-rt/libgcc `memcpy`/`memset` and
//! 64-bit shift helpers).
//!
//! Safety & side-channel invariants:
//! - Every pointer parameter in status-returning functions is nullable and
//!   checked; passing `null` for `out`, `sk`, or `peer_pk` (or `context == null`
//!   with `context_len > 0`) returns `X448DECAF_ERR_NULL_PTR` without mutating
//!   any output buffer. Passing `context == null` with `context_len == 0` is
//!   accepted as an empty context.
//! - Inputs `sk`, `peer_pk`, and `context` are validated and absorbed into the
//!   internal stack SHAKE256 sponge before any byte is written to `out`.
//!   Overlapping `out` with `sk`, `peer_pk`, and/or `context` is always safe,
//!   and every error path leaves `out` completely untouched.
//! - `x448decaf`-owned secret buffers (`Scalar`, reused `Element` buffers, raw
//!   `S.encode()`, and the full `Shake256` struct) are securely wiped via
//!   `defer` on both success and error paths. This is scoped to those owned
//!   variables only: ABI parameter copies and stack residue in popped callee
//!   frames (inside `decaf448` and inside `std.crypto` SHAKE256/Keccak) are not
//!   covered and cannot be guaranteed wiped.

const std = @import("std");
const root = @import("root.zig");
const x448 = @import("x448.zig");

// ============================================================================
// Constants & Status Codes (matching `include/x448decaf.h`)
// ============================================================================

/// Default derived shared key length in bytes (256 bits).
pub const X448DECAF_SHARED_KEY_LEN: usize = root.SHARED_KEY_LEN;

/// Operation succeeded.
pub const X448DECAF_OK: c_int = 0;

/// A required pointer argument was NULL.
pub const X448DECAF_ERR_NULL_PTR: c_int = -1;

/// Secret key is zero or not canonical (`>= l`).
pub const X448DECAF_ERR_INVALID_SECRET_KEY: c_int = -2;

/// Peer public key is not a valid canonical non-identity RFC 9496 encoding.
pub const X448DECAF_ERR_INVALID_PUBLIC_KEY: c_int = -3;

/// Requested output length is zero.
pub const X448DECAF_ERR_INVALID_OUTPUT_LEN: c_int = -4;

/// Computed DH shared point equaled the identity element.
pub const X448DECAF_ERR_IDENTITY_SECRET: c_int = -5;

// ============================================================================
// C ABI Wrapper Structs (matching `include/decaf448.h` & `include/x448decaf.h`)
// ============================================================================

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
pub const Decaf448Seckey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-identity public key encoding (`decaf448_pubkey_t`).
pub const Decaf448Pubkey = extern struct { bytes: [56]u8 };

/// Default 32-byte derived symmetric shared key (`x448decaf_shared_key_t`).
pub const X448DecafSharedKey = extern struct { bytes: [32]u8 };

comptime {
    if (X448DECAF_SHARED_KEY_LEN != 32)
        @compileError("X448DECAF_SHARED_KEY_LEN mismatch");
    if (@sizeOf(Decaf448Seckey) != 56 or @offsetOf(Decaf448Seckey, "bytes") != 0 or @alignOf(Decaf448Seckey) != 1)
        @compileError("Decaf448Seckey ABI layout mismatch");
    if (@sizeOf(Decaf448Pubkey) != 56 or @offsetOf(Decaf448Pubkey, "bytes") != 0 or @alignOf(Decaf448Pubkey) != 1)
        @compileError("Decaf448Pubkey ABI layout mismatch");
    if (@sizeOf(X448DecafSharedKey) != 32 or @offsetOf(X448DecafSharedKey, "bytes") != 0 or @alignOf(X448DecafSharedKey) != 1)
        @compileError("X448DecafSharedKey ABI layout mismatch");
}

/// Maps a native Zig `root.Error` onto its `x448decaf_status_t` C error code.
fn statusFromError(err: root.Error) c_int {
    return switch (err) {
        error.InvalidSecretKey => X448DECAF_ERR_INVALID_SECRET_KEY,
        error.InvalidPublicKey => X448DECAF_ERR_INVALID_PUBLIC_KEY,
        error.InvalidOutputLength => X448DECAF_ERR_INVALID_OUTPUT_LEN,
        error.IdentitySharedSecret => X448DECAF_ERR_IDENTITY_SECRET,
    };
}

// ============================================================================
// X448-Decaf (`x448decaf-v1`) Key Exchange & Key Derivation
// ============================================================================

/// Shared internal implementation for `x448decaf_exchange` and `x448decaf_derive_key`.
inline fn deriveKeyImpl(
    out: ?[*]u8,
    out_len: usize,
    sk: ?*const Decaf448Seckey,
    peer_pk: ?*const Decaf448Pubkey,
    context: ?[*]const u8,
    context_len: usize,
) c_int {
    const out_ptr = out orelse return X448DECAF_ERR_NULL_PTR;
    const sk_ptr = sk orelse return X448DECAF_ERR_NULL_PTR;
    const pk_ptr = peer_pk orelse return X448DECAF_ERR_NULL_PTR;
    const ctx_slice: []const u8 = if (context_len == 0)
        &.{}
    else if (context) |ctx_ptr|
        ctx_ptr[0..context_len]
    else
        return X448DECAF_ERR_NULL_PTR;
    if (out_len == 0) return X448DECAF_ERR_INVALID_OUTPUT_LEN;

    x448.deriveKeyFromPtr(&sk_ptr.bytes, &pk_ptr.bytes, ctx_slice, out_ptr[0..out_len]) catch |err| {
        return statusFromError(err);
    };
    return X448DECAF_OK;
}

/// Performs a symmetric `x448decaf-v1` key exchange and writes a 32-byte
/// derived shared key to `out`.
///
/// Always derives `pk_self = sk * G` internally. Safe when `out` overlaps
/// `sk`, `peer_pk`, and/or `context`. Leaves `out` untouched on error.
pub export fn x448decaf_exchange(
    out: ?*X448DecafSharedKey,
    sk: ?*const Decaf448Seckey,
    peer_pk: ?*const Decaf448Pubkey,
    context: ?[*]const u8,
    context_len: usize,
) callconv(.c) c_int {
    const out_ptr = out orelse return X448DECAF_ERR_NULL_PTR;
    return deriveKeyImpl(&out_ptr.bytes, X448DECAF_SHARED_KEY_LEN, sk, peer_pk, context, context_len);
}

/// Performs a symmetric `x448decaf-v1` key exchange and writes `out_len` bytes
/// (`out_len >= 1`) of domain-separated SHAKE256 key material to `out`.
///
/// Always derives `pk_self = sk * G` internally and absorbs the entire
/// transcript (including `context`) before writing any byte to `out`, so
/// overlapping `out` with `sk`, `peer_pk`, and/or `context` is always safe.
/// Leaves `out` untouched on error.
pub export fn x448decaf_derive_key(
    out: ?[*]u8,
    out_len: usize,
    sk: ?*const Decaf448Seckey,
    peer_pk: ?*const Decaf448Pubkey,
    context: ?[*]const u8,
    context_len: usize,
) callconv(.c) c_int {
    return deriveKeyImpl(out, out_len, sk, peer_pk, context, context_len);
}

// ============================================================================
// Constant-Time Memory Wiping
// ============================================================================

/// Overwrites `len` bytes starting at `ptr` with zeros via `secureZero`.
/// Safe no-op when `ptr == null` or `len == 0`.
pub export fn x448decaf_zeroize(ptr: ?*anyopaque, len: usize) callconv(.c) void {
    const raw = ptr orelse return;
    if (len == 0) return;
    const bytes: [*]u8 = @ptrCast(raw);
    std.crypto.secureZero(u8, bytes[0..len]);
}

// ============================================================================
// C ABI Parity, Aliasing & Security Tests
// ============================================================================
// NOTE: `@import("c_header")` is supplied exclusively to the `c_api_tests`
// module in `build.zig` and MUST only appear inside `test` blocks so that
// production builds (`libx448decaf.a` and `check-embedded`) remain pure Zig.

const testing = std.testing;
const decaf448 = @import("decaf448");

fn hexBytes(comptime len: usize, comptime hex: []const u8) [len]u8 {
    return comptime blk: {
        @setEvalBranchQuota(20_000);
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
                if (out_idx >= len) @compileError("hex string exceeds expected length");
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

// Boundary scalar constants (little-endian 56 bytes).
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

// Goldilocks prime p = 2^448 - 2^224 - 1 (non-canonical field encoding).
const field_p = hexBytes(
    56,
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);

// RFC 9496 Appendix B.1 reference curve points.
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

// RFC 9496 Appendix B.2 invalid encodings covering all 3 rejection classes.
const vec_invalid_encodings = [_][56]u8{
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
    field_p,
    all_ff,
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
};

test "C header parity: macros, status enum values, struct layouts, and signatures" {
    const c = @import("c_header");

    // Comptime checks verifying exact ABI parity between `include/x448decaf.h`
    // (plus included `decaf448.h`) and `src/c_api.zig`.
    comptime {
        std.debug.assert(c.X448DECAF_SHARED_KEY_LEN == X448DECAF_SHARED_KEY_LEN);
        std.debug.assert(c.X448DECAF_SHARED_KEY_LEN == 32);
        std.debug.assert(c.DECAF448_SCALAR_LEN == 56);
        std.debug.assert(c.DECAF448_PUBKEY_LEN == 56);

        std.debug.assert(@as(c_int, c.X448DECAF_OK) == X448DECAF_OK);
        std.debug.assert(@as(c_int, c.X448DECAF_ERR_NULL_PTR) == X448DECAF_ERR_NULL_PTR);
        std.debug.assert(@as(c_int, c.X448DECAF_ERR_INVALID_SECRET_KEY) == X448DECAF_ERR_INVALID_SECRET_KEY);
        std.debug.assert(@as(c_int, c.X448DECAF_ERR_INVALID_PUBLIC_KEY) == X448DECAF_ERR_INVALID_PUBLIC_KEY);
        std.debug.assert(@as(c_int, c.X448DECAF_ERR_INVALID_OUTPUT_LEN) == X448DECAF_ERR_INVALID_OUTPUT_LEN);
        std.debug.assert(@as(c_int, c.X448DECAF_ERR_IDENTITY_SECRET) == X448DECAF_ERR_IDENTITY_SECRET);

        std.debug.assert(@sizeOf(c.decaf448_seckey_t) == @sizeOf(Decaf448Seckey));
        std.debug.assert(@alignOf(c.decaf448_seckey_t) == @alignOf(Decaf448Seckey));
        std.debug.assert(@offsetOf(c.decaf448_seckey_t, "bytes") == @offsetOf(Decaf448Seckey, "bytes"));

        std.debug.assert(@sizeOf(c.decaf448_pubkey_t) == @sizeOf(Decaf448Pubkey));
        std.debug.assert(@alignOf(c.decaf448_pubkey_t) == @alignOf(Decaf448Pubkey));
        std.debug.assert(@offsetOf(c.decaf448_pubkey_t, "bytes") == @offsetOf(Decaf448Pubkey, "bytes"));

        std.debug.assert(@sizeOf(c.x448decaf_shared_key_t) == @sizeOf(X448DecafSharedKey));
        std.debug.assert(@alignOf(c.x448decaf_shared_key_t) == @alignOf(X448DecafSharedKey));
        std.debug.assert(@offsetOf(c.x448decaf_shared_key_t, "bytes") == @offsetOf(X448DecafSharedKey, "bytes"));

        // Function signature parity: calling convention, return types, parameter counts & scalar types.
        const c_ex = @typeInfo(@TypeOf(c.x448decaf_exchange)).@"fn";
        const z_ex = @typeInfo(@TypeOf(x448decaf_exchange)).@"fn";
        const c_cc = @TypeOf(c_ex.attrs.@"callconv").c;
        std.debug.assert(std.meta.eql(c_ex.attrs.@"callconv", c_cc) and std.meta.eql(z_ex.attrs.@"callconv", c_cc));
        std.debug.assert(!c_ex.attrs.varargs and !z_ex.attrs.varargs);
        std.debug.assert(c_ex.return_type.? == c_int and z_ex.return_type.? == c_int);
        std.debug.assert(c_ex.param_types.len == 5 and z_ex.param_types.len == 5);
        std.debug.assert(c_ex.param_types[4].? == usize and z_ex.param_types[4].? == usize);

        const c_dk = @typeInfo(@TypeOf(c.x448decaf_derive_key)).@"fn";
        const z_dk = @typeInfo(@TypeOf(x448decaf_derive_key)).@"fn";
        std.debug.assert(std.meta.eql(c_dk.attrs.@"callconv", c_cc) and std.meta.eql(z_dk.attrs.@"callconv", c_cc));
        std.debug.assert(!c_dk.attrs.varargs and !z_dk.attrs.varargs);
        std.debug.assert(c_dk.return_type.? == c_int and z_dk.return_type.? == c_int);
        std.debug.assert(c_dk.param_types.len == 6 and z_dk.param_types.len == 6);
        std.debug.assert(c_dk.param_types[1].? == usize and z_dk.param_types[1].? == usize);
        std.debug.assert(c_dk.param_types[5].? == usize and z_dk.param_types[5].? == usize);

        const c_zr = @typeInfo(@TypeOf(c.x448decaf_zeroize)).@"fn";
        const z_zr = @typeInfo(@TypeOf(x448decaf_zeroize)).@"fn";
        std.debug.assert(std.meta.eql(c_zr.attrs.@"callconv", c_cc) and std.meta.eql(z_zr.attrs.@"callconv", c_cc));
        std.debug.assert(!c_zr.attrs.varargs and !z_zr.attrs.varargs);
        std.debug.assert(c_zr.return_type.? == void and z_zr.return_type.? == void);
        std.debug.assert(c_zr.param_types.len == 2 and z_zr.param_types.len == 2);
        std.debug.assert(c_zr.param_types[1].? == usize and z_zr.param_types[1].? == usize);
    }

    // Runtime assertions mirroring all comptime checks.
    try testing.expectEqual(@as(usize, 32), c.X448DECAF_SHARED_KEY_LEN);
    try testing.expectEqual(@as(usize, 56), c.DECAF448_SCALAR_LEN);
    try testing.expectEqual(@as(usize, 56), c.DECAF448_PUBKEY_LEN);

    try testing.expectEqual(X448DECAF_OK, @as(c_int, c.X448DECAF_OK));
    try testing.expectEqual(X448DECAF_ERR_NULL_PTR, @as(c_int, c.X448DECAF_ERR_NULL_PTR));
    try testing.expectEqual(X448DECAF_ERR_INVALID_SECRET_KEY, @as(c_int, c.X448DECAF_ERR_INVALID_SECRET_KEY));
    try testing.expectEqual(X448DECAF_ERR_INVALID_PUBLIC_KEY, @as(c_int, c.X448DECAF_ERR_INVALID_PUBLIC_KEY));
    try testing.expectEqual(X448DECAF_ERR_INVALID_OUTPUT_LEN, @as(c_int, c.X448DECAF_ERR_INVALID_OUTPUT_LEN));
    try testing.expectEqual(X448DECAF_ERR_IDENTITY_SECRET, @as(c_int, c.X448DECAF_ERR_IDENTITY_SECRET));

    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_seckey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_seckey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_pubkey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_pubkey_t, "bytes"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(c.x448decaf_shared_key_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.x448decaf_shared_key_t, "bytes"));

    // Verify all Zig errors map to their documented C status codes.
    try testing.expectEqual(X448DECAF_ERR_INVALID_SECRET_KEY, statusFromError(error.InvalidSecretKey));
    try testing.expectEqual(X448DECAF_ERR_INVALID_PUBLIC_KEY, statusFromError(error.InvalidPublicKey));
    try testing.expectEqual(X448DECAF_ERR_INVALID_OUTPUT_LEN, statusFromError(error.InvalidOutputLength));
    try testing.expectEqual(X448DECAF_ERR_IDENTITY_SECRET, statusFromError(error.IdentitySharedSecret));
}

test "C API reference vectors, commutativity, tweaking, and parity with Zig core" {
    const c = @import("c_header");

    const sk2: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(2) };
    const sk3: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(3) };
    const sk5: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(5) };
    const pk2: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b2 };
    const pk3: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b3 };
    const pk5: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b5 };

    // Vector 1: sk_A = 2, sk_B = 3, ctx = "", out_len = 32.
    const expected_v1 = hexBytes(
        32,
        "a6774ed1479e7cefaa8b01d1e1c730916a3d7e75b05612c6d5b427473082c7d9",
    );
    var out_ab: c.x448decaf_shared_key_t = undefined;
    var out_ba: c.x448decaf_shared_key_t = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&out_ab, &sk2, &pk3, null, 0));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&out_ba, &sk3, &pk2, "", 0));
    try testing.expectEqual(expected_v1, out_ab.bytes);
    try testing.expectEqual(expected_v1, out_ba.bytes);
    try testing.expectEqual(try root.exchange(sk2.bytes, pk3.bytes, ""), out_ab.bytes);
    // Must never return raw S.encode() bytes.
    try testing.expect(!std.mem.eql(u8, &out_ab.bytes, rfc9496_b6[0..32]));

    // x448decaf_derive_key(..., 32, ...) matches x448decaf_exchange verbatim.
    var dk32: [32]u8 = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&dk32, dk32.len, &sk2, &pk3, null, 0));
    try testing.expectEqual(expected_v1, dk32);

    // Vector 2: ctx = "x448decaf-test-context", out_len = 64 vs 32 (non-prefix independence).
    const ctx2 = "x448decaf-test-context";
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
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&out64_ab, out64_ab.len, &sk2, &pk3, ctx2.ptr, ctx2.len),
    );
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&out64_ba, out64_ba.len, &sk3, &pk2, ctx2.ptr, ctx2.len),
    );
    try testing.expectEqual(expected_v2_64, out64_ab);
    try testing.expectEqual(expected_v2_64, out64_ba);

    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ab, &sk2, &pk3, ctx2.ptr, ctx2.len),
    );
    try testing.expectEqual(expected_v2_32, out_ab.bytes);
    try testing.expect(!std.mem.eql(u8, &out_ab.bytes, out64_ab[0..32]));

    // Vector 3: Self-DH (sk = 3, peer_pk = B[3], ctx = "self-dh").
    const ctx3 = "self-dh";
    const expected_v3 = hexBytes(
        32,
        "b7a985ecdc4ef8d1225c4a949ce6a64c66654e8af0805565707742e4d68e8a3f",
    );
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ab, &sk3, &pk3, ctx3.ptr, ctx3.len),
    );
    try testing.expectEqual(expected_v3, out_ab.bytes);

    // Vector 4: Multi-block absorb & squeeze (> 136B SHAKE256 rate).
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
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&out150_ab, out150_ab.len, &sk3, &pk5, &ctx4, ctx4.len),
    );
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&out150_ba, out150_ba.len, &sk5, &pk3, &ctx4, ctx4.len),
    );
    try testing.expectEqual(expected_v4, out150_ab);
    try testing.expectEqual(expected_v4, out150_ba);

    // Output-length boundaries: 1, 136 (rate), 137 (rate + 1), and 512 bytes.
    var out1: [1]u8 = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&out1, 1, &sk2, &pk3, null, 0));
    try testing.expectEqual(@as(u8, 0x74), out1[0]);

    var out136: [136]u8 = undefined;
    var out137: [137]u8 = undefined;
    var zig136: [136]u8 = undefined;
    var zig137: [137]u8 = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&out136, out136.len, &sk2, &pk3, null, 0));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&out137, out137.len, &sk2, &pk3, null, 0));
    try root.deriveKey(sk2.bytes, pk3.bytes, "", &zig136);
    try root.deriveKey(sk2.bytes, pk3.bytes, "", &zig137);
    try testing.expectEqual(zig136, out136);
    try testing.expectEqual(zig137, out137);
    try testing.expect(!std.mem.eql(u8, &out136, out137[0..136]));

    var out512_c: [512]u8 = undefined;
    var out512_z: [512]u8 = undefined;
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&out512_c, out512_c.len, &sk2, &pk3, ctx2.ptr, ctx2.len),
    );
    try root.deriveKey(sk2.bytes, pk3.bytes, ctx2, &out512_z);
    try testing.expectEqual(out512_z, out512_c);

    // Boundary scalars (l - 1, l - 2) and decaf448 additive tweaking interop.
    const sk_lm1: c.decaf448_seckey_t = .{ .bytes = scalar_l_minus_1 };
    const sk_lm2: c.decaf448_seckey_t = .{ .bytes = scalar_l_minus_2 };
    const pk_lm1: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(scalar_l_minus_1) };
    const pk_lm2: c.decaf448_pubkey_t = .{ .bytes = try decaf448.derivePublicKey(scalar_l_minus_2) };
    const ctx_bnd = "c-boundary";
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ab, &sk_lm1, &pk_lm2, ctx_bnd.ptr, ctx_bnd.len),
    );
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ba, &sk_lm2, &pk_lm1, ctx_bnd.ptr, ctx_bnd.len),
    );
    try testing.expectEqual(out_ab.bytes, out_ba.bytes);
    try testing.expectEqual(try root.exchange(sk_lm1.bytes, pk_lm2.bytes, ctx_bnd), out_ab.bytes);

    var tweak: decaf448.Tweak = @splat(0);
    for (0..55) |i| {
        tweak[i] = @truncate(i * 41 + 9);
    }
    tweak[55] = 0x25;
    const sk_a_tw: c.decaf448_seckey_t = .{ .bytes = try decaf448.tweakAddSecret(sk_lm1.bytes, tweak) };
    const pk_a_tw: c.decaf448_pubkey_t = .{ .bytes = try decaf448.tweakAddPublic(pk_lm1.bytes, tweak) };
    const ctx_tw = "c-tweak";
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ab, &sk_a_tw, &pk_lm2, ctx_tw.ptr, ctx_tw.len),
    );
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&out_ba, &sk_lm2, &pk_a_tw, ctx_tw.ptr, ctx_tw.len),
    );
    try testing.expectEqual(out_ab.bytes, out_ba.bytes);
}

test "C API null guards, zero output length, and context separation" {
    const c = @import("c_header");

    const sk: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(2) };
    const pk: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b3 };
    const sk_bad: c.decaf448_seckey_t = .{ .bytes = scalar_zero };
    const pk_bad: c.decaf448_pubkey_t = .{ .bytes = scalar_zero };
    const ctx = "ctx";

    const sentinel32: [32]u8 = @splat(0xA5);
    var out_ex: c.x448decaf_shared_key_t = .{ .bytes = sentinel32 };

    // x448decaf_exchange null pointer guards.
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(null, &sk, &pk, ctx.ptr, ctx.len));
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(null, &sk, &pk, null, 0));
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(&out_ex, null, &pk, ctx.ptr, ctx.len));
    try testing.expectEqual(sentinel32, out_ex.bytes);
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(&out_ex, &sk, null, ctx.ptr, ctx.len));
    try testing.expectEqual(sentinel32, out_ex.bytes);
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(&out_ex, &sk, &pk, null, 1));
    try testing.expectEqual(sentinel32, out_ex.bytes);
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_exchange(&out_ex, &sk, &pk, null, 200));
    try testing.expectEqual(sentinel32, out_ex.bytes);

    // x448decaf_derive_key null pointer guards (including out == NULL with out_len == 0).
    const sentinel48: [48]u8 = @splat(0x5A);
    var out_dk: [48]u8 = sentinel48;
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(null, 32, &sk, &pk, ctx.ptr, ctx.len));
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(null, 0, &sk, &pk, null, 0));
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(&out_dk, 32, null, &pk, ctx.ptr, ctx.len));
    try testing.expectEqual(sentinel48, out_dk);
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(&out_dk, 32, &sk, null, ctx.ptr, ctx.len));
    try testing.expectEqual(sentinel48, out_dk);
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(&out_dk, 32, &sk, &pk, null, 1));
    try testing.expectEqual(sentinel48, out_dk);

    // Zero output length with non-null pointers returns INVALID_OUTPUT_LEN
    // (including when keys are invalid) and never mutates `out`.
    try testing.expectEqual(c.X448DECAF_ERR_INVALID_OUTPUT_LEN, c.x448decaf_derive_key(&out_dk, 0, &sk, &pk, null, 0));
    try testing.expectEqual(sentinel48, out_dk);
    try testing.expectEqual(c.X448DECAF_ERR_INVALID_OUTPUT_LEN, c.x448decaf_derive_key(&out_dk, 0, &sk_bad, &pk_bad, ctx.ptr, ctx.len));
    try testing.expectEqual(sentinel48, out_dk);
    // Null context with context_len > 0 takes null-pointer precedence even when out_len == 0.
    try testing.expectEqual(c.X448DECAF_ERR_NULL_PTR, c.x448decaf_derive_key(&out_dk, 0, &sk, &pk, null, 5));
    try testing.expectEqual(sentinel48, out_dk);

    // Empty context equivalence (`NULL, 0` vs `non-null, 0`) and context separation.
    var k_null_empty: c.x448decaf_shared_key_t = undefined;
    var k_ptr_empty: c.x448decaf_shared_key_t = undefined;
    var k_zero_byte: c.x448decaf_shared_key_t = undefined;
    var k_ctx_a: c.x448decaf_shared_key_t = undefined;
    var k_ctx_b: c.x448decaf_shared_key_t = undefined;
    const zero_byte = [_]u8{0};
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&k_null_empty, &sk, &pk, null, 0));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&k_ptr_empty, &sk, &pk, ctx.ptr, 0));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&k_zero_byte, &sk, &pk, &zero_byte, 1));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&k_ctx_a, &sk, &pk, "ctx-a", 5));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&k_ctx_b, &sk, &pk, "ctx-b", 5));

    try testing.expectEqual(k_null_empty.bytes, k_ptr_empty.bytes);
    try testing.expect(!std.mem.eql(u8, &k_null_empty.bytes, &k_zero_byte.bytes));
    try testing.expect(!std.mem.eql(u8, &k_null_empty.bytes, &k_ctx_a.bytes));
    try testing.expect(!std.mem.eql(u8, &k_ctx_a.bytes, &k_ctx_b.bytes));
}

test "C API invalid secret and public keys return documented codes and leave output untouched" {
    const c = @import("c_header");

    const valid_sk: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(2) };
    const valid_pk: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b3 };
    const ctx = "err-check";

    const sentinel32: [32]u8 = @splat(0xE7);
    const sentinel64: [64]u8 = @splat(0x7E);
    var out_ex: c.x448decaf_shared_key_t = .{ .bytes = sentinel32 };
    var out_dk: [64]u8 = sentinel64;

    const invalid_sks = [_][56]u8{
        scalar_zero,
        scalar_l,
        scalar_l_plus_1,
        scalar_pow446,
        all_ff,
    };
    for (invalid_sks) |bad_sk_bytes| {
        const bad_sk: c.decaf448_seckey_t = .{ .bytes = bad_sk_bytes };
        out_ex.bytes = sentinel32;
        out_dk = sentinel64;

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_SECRET_KEY,
            c.x448decaf_exchange(&out_ex, &bad_sk, &valid_pk, ctx.ptr, ctx.len),
        );
        try testing.expectEqual(sentinel32, out_ex.bytes);

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_SECRET_KEY,
            c.x448decaf_derive_key(&out_dk, out_dk.len, &bad_sk, &valid_pk, ctx.ptr, ctx.len),
        );
        try testing.expectEqual(sentinel64, out_dk);
    }

    // Identity public key (all zeros) plus RFC 9496 Appendix B.2 invalid encodings.
    const identity_pk: c.decaf448_pubkey_t = .{ .bytes = scalar_zero };
    out_ex.bytes = sentinel32;
    out_dk = sentinel64;
    try testing.expectEqual(
        c.X448DECAF_ERR_INVALID_PUBLIC_KEY,
        c.x448decaf_exchange(&out_ex, &valid_sk, &identity_pk, ctx.ptr, ctx.len),
    );
    try testing.expectEqual(sentinel32, out_ex.bytes);
    try testing.expectEqual(
        c.X448DECAF_ERR_INVALID_PUBLIC_KEY,
        c.x448decaf_derive_key(&out_dk, out_dk.len, &valid_sk, &identity_pk, ctx.ptr, ctx.len),
    );
    try testing.expectEqual(sentinel64, out_dk);

    for (vec_invalid_encodings) |bad_pk_bytes| {
        const bad_pk: c.decaf448_pubkey_t = .{ .bytes = bad_pk_bytes };
        out_ex.bytes = sentinel32;
        out_dk = sentinel64;

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_PUBLIC_KEY,
            c.x448decaf_exchange(&out_ex, &valid_sk, &bad_pk, ctx.ptr, ctx.len),
        );
        try testing.expectEqual(sentinel32, out_ex.bytes);

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_PUBLIC_KEY,
            c.x448decaf_derive_key(&out_dk, out_dk.len, &valid_sk, &bad_pk, ctx.ptr, ctx.len),
        );
        try testing.expectEqual(sentinel64, out_dk);
    }

    // When both sk and peer_pk are invalid, sk validation fails first and output is untouched.
    const bad_sk: c.decaf448_seckey_t = .{ .bytes = scalar_l };
    out_ex.bytes = sentinel32;
    try testing.expectEqual(
        c.X448DECAF_ERR_INVALID_SECRET_KEY,
        c.x448decaf_exchange(&out_ex, &bad_sk, &identity_pk, ctx.ptr, ctx.len),
    );
    try testing.expectEqual(sentinel32, out_ex.bytes);
}

test "C API pointer aliasing safety across all sk, peer_pk, context, and out overlaps" {
    const c = @import("c_header");

    const sk_bytes = scalarFromU8(3);
    const pk_bytes = rfc9496_b5;
    const sk_ref: c.decaf448_seckey_t = .{ .bytes = sk_bytes };
    const pk_ref: c.decaf448_pubkey_t = .{ .bytes = pk_bytes };

    var ctx_long: [200]u8 = undefined;
    for (0..ctx_long.len) |i| {
        ctx_long[i] = @truncate(i * 37 + 11);
    }

    // Reference non-aliased outputs for exchange (32B) and derive_key (32B, 56B, 180B, 200B, 220B, 312B, 320B).
    var ref_ex: c.x448decaf_shared_key_t = undefined;
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&ref_ex, &sk_ref, &pk_ref, &ctx_long, ctx_long.len),
    );

    var ref_56: [56]u8 = undefined;
    var ref_180: [180]u8 = undefined;
    var ref_200: [200]u8 = undefined;
    var ref_220: [220]u8 = undefined;
    var ref_312: [312]u8 = undefined;
    var ref_320: [320]u8 = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_56, ref_56.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_180, ref_180.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_200, ref_200.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_220, ref_220.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_312, ref_312.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_320, ref_320.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len));

    // 1. x448decaf_exchange: out overlaps sk (start and interior offset), preserving canaries.
    {
        var arena: [96]u8 = @splat(0xCC);
        @memcpy(arena[16 .. 16 + 56], &sk_bytes);
        const out_p: *c.x448decaf_shared_key_t = @ptrCast(&arena[16]);
        const sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[16]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_p, sk_p, &pk_ref, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_ex.bytes, arena[16 .. 16 + 32].*);
        for (arena[0..16]) |b| try testing.expectEqual(@as(u8, 0xCC), b);
        for (arena[72..96]) |b| try testing.expectEqual(@as(u8, 0xCC), b);

        // Partial tail overlap on sk (out at offset 40 overlaps sk[24..56]).
        arena = @splat(0xCC);
        @memcpy(arena[16 .. 16 + 56], &sk_bytes);
        const out_mid: *c.x448decaf_shared_key_t = @ptrCast(&arena[40]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_mid, sk_p, &pk_ref, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_ex.bytes, arena[40 .. 40 + 32].*);
        for (arena[72..96]) |b| try testing.expectEqual(@as(u8, 0xCC), b);
    }

    // 2. x448decaf_exchange: out overlaps peer_pk (start and partial offset).
    {
        var arena: [96]u8 = @splat(0xDD);
        @memcpy(arena[16 .. 16 + 56], &pk_bytes);
        const out_p: *c.x448decaf_shared_key_t = @ptrCast(&arena[16]);
        const pk_p: *const c.decaf448_pubkey_t = @ptrCast(&arena[16]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_p, &sk_ref, pk_p, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_ex.bytes, arena[16 .. 16 + 32].*);

        arena = @splat(0xDD);
        @memcpy(arena[16 .. 16 + 56], &pk_bytes);
        const out_pre: *c.x448decaf_shared_key_t = @ptrCast(&arena[4]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_pre, &sk_ref, pk_p, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_ex.bytes, arena[4 .. 4 + 32].*);
        for (arena[0..4]) |b| try testing.expectEqual(@as(u8, 0xDD), b);
    }

    // 3. x448decaf_exchange: out overlaps multi-block context (start, prefix, interior).
    {
        var arena: [240]u8 = @splat(0xEE);
        @memcpy(arena[20 .. 20 + 200], &ctx_long);
        const out_p: *c.x448decaf_shared_key_t = @ptrCast(&arena[20]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_p, &sk_ref, &pk_ref, &arena[20], 200));
        try testing.expectEqual(ref_ex.bytes, arena[20 .. 20 + 32].*);

        arena = @splat(0xEE);
        @memcpy(arena[20 .. 20 + 200], &ctx_long);
        const out_mid: *c.x448decaf_shared_key_t = @ptrCast(&arena[120]);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(out_mid, &sk_ref, &pk_ref, &arena[20], 200));
        try testing.expectEqual(ref_ex.bytes, arena[120 .. 120 + 32].*);
    }

    // 4. x448decaf_derive_key: exact & shifted overlaps with multi-block context (> 136B rate).
    {
        // Exact overlap: out == context (200 bytes).
        var arena: [260]u8 = @splat(0xAA);
        @memcpy(arena[20 .. 20 + 200], &ctx_long);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&arena[20], 200, &sk_ref, &pk_ref, &arena[20], 200));
        try testing.expectEqual(ref_200, arena[20 .. 20 + 200].*);
        for (arena[0..20]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
        for (arena[220..260]) |b| try testing.expectEqual(@as(u8, 0xAA), b);

        // Prefix overlap: out starts 16 bytes before context and overwrites 164 bytes of context.
        arena = @splat(0xAA);
        @memcpy(arena[20 .. 20 + 200], &ctx_long);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&arena[4], 180, &sk_ref, &pk_ref, &arena[20], 200));
        try testing.expectEqual(ref_180, arena[4 .. 4 + 180].*);
        for (arena[0..4]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
        for (arena[220..260]) |b| try testing.expectEqual(@as(u8, 0xAA), b);

        // Suffix overlap: out starts inside context and extends past its end.
        arena = @splat(0xAA);
        @memcpy(arena[20 .. 20 + 200], &ctx_long);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&arena[36], 220, &sk_ref, &pk_ref, &arena[20], 200));
        try testing.expectEqual(ref_220, arena[36 .. 36 + 220].*);
        for (arena[0..20]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
        for (arena[256..260]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
    }

    // 5. x448decaf_derive_key: out overlaps sk and peer_pk individually.
    {
        var sk_buf: c.decaf448_seckey_t = sk_ref;
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&sk_buf.bytes, 56, &sk_buf, &pk_ref, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_56, sk_buf.bytes);

        var pk_buf: c.decaf448_pubkey_t = pk_ref;
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&pk_buf.bytes, 56, &sk_ref, &pk_buf, &ctx_long, ctx_long.len));
        try testing.expectEqual(ref_56, pk_buf.bytes);
    }

    // 6. x448decaf_derive_key: single contiguous arena containing [sk | peer_pk | context]
    //    completely overwritten by `out` (both exact 312B and extending 320B).
    {
        var arena: [352]u8 = @splat(0xBB);
        // Layout: [0..16 canary] [16..72 sk] [72..128 peer_pk] [128..328 ctx_long] [328..352 canary]
        @memcpy(arena[16 .. 16 + 56], &sk_bytes);
        @memcpy(arena[72 .. 72 + 56], &pk_bytes);
        @memcpy(arena[128 .. 128 + 200], &ctx_long);
        const sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[16]);
        const pk_p: *const c.decaf448_pubkey_t = @ptrCast(&arena[72]);

        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&arena[16], 312, sk_p, pk_p, &arena[128], 200));
        try testing.expectEqual(ref_312, arena[16 .. 16 + 312].*);
        for (arena[0..16]) |b| try testing.expectEqual(@as(u8, 0xBB), b);
        for (arena[328..352]) |b| try testing.expectEqual(@as(u8, 0xBB), b);

        // Extending past all three inputs (out starts at 8, length 320 -> [8..328]).
        arena = @splat(0xBB);
        @memcpy(arena[16 .. 16 + 56], &sk_bytes);
        @memcpy(arena[72 .. 72 + 56], &pk_bytes);
        @memcpy(arena[128 .. 128 + 200], &ctx_long);
        try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&arena[8], 320, sk_p, pk_p, &arena[128], 200));
        try testing.expectEqual(ref_320, arena[8 .. 8 + 320].*);
        for (arena[0..8]) |b| try testing.expectEqual(@as(u8, 0xBB), b);
        for (arena[328..352]) |b| try testing.expectEqual(@as(u8, 0xBB), b);
    }

    // 7. Error paths with aliased buffers must leave EVERY byte completely untouched.
    {
        var arena: [128]u8 = @splat(0x69);
        @memcpy(arena[0..56], &scalar_l); // invalid sk
        @memcpy(arena[56..112], &pk_bytes);
        const snapshot = arena;

        const bad_sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[0]);
        const pk_p: *const c.decaf448_pubkey_t = @ptrCast(&arena[56]);
        const out_ex_p: *c.x448decaf_shared_key_t = @ptrCast(&arena[0]);

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_SECRET_KEY,
            c.x448decaf_exchange(out_ex_p, bad_sk_p, pk_p, &arena[0], 128),
        );
        try testing.expectEqual(snapshot, arena);

        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_SECRET_KEY,
            c.x448decaf_derive_key(&arena[0], 128, bad_sk_p, pk_p, &arena[0], 128),
        );
        try testing.expectEqual(snapshot, arena);

        // Invalid peer_pk aliased with out.
        @memcpy(arena[0..56], &sk_bytes);
        @memcpy(arena[56..112], &scalar_zero); // identity pk
        const snapshot2 = arena;
        const good_sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[0]);
        const bad_pk_p: *const c.decaf448_pubkey_t = @ptrCast(&arena[56]);
        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_PUBLIC_KEY,
            c.x448decaf_derive_key(&arena[0], 128, good_sk_p, bad_pk_p, &arena[0], 128),
        );
        try testing.expectEqual(snapshot2, arena);
    }
}

test "C API odd-offset unaligned aliasing regression across sk, peer_pk, context, and out" {
    const c = @import("c_header");

    const sk_bytes = scalarFromU8(3);
    const pk_bytes = rfc9496_b5;
    const sk_ref: c.decaf448_seckey_t = .{ .bytes = sk_bytes };
    const pk_ref: c.decaf448_pubkey_t = .{ .bytes = pk_bytes };

    var ctx_long: [201]u8 = undefined;
    for (0..ctx_long.len) |i| {
        ctx_long[i] = @truncate(i * 41 + 7);
    }

    var ref_ex: c.x448decaf_shared_key_t = undefined;
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_exchange(&ref_ex, &sk_ref, &pk_ref, &ctx_long, ctx_long.len),
    );

    var ref_333: [333]u8 = undefined;
    try testing.expectEqual(
        c.X448DECAF_OK,
        c.x448decaf_derive_key(&ref_333, ref_333.len, &sk_ref, &pk_ref, &ctx_long, ctx_long.len),
    );

    // Layout: [canary | sk (56) | peer_pk (56) | context (201) | tail], with every offset odd.
    // `out` (333 bytes) overlaps all three inputs simultaneously at odd, non-4-byte-aligned
    // addresses and extends past the context, so the arena must hold `off + 333` bytes plus a canary.
    const odd_offsets = [_]usize{ 1, 3, 5, 7 };
    for (odd_offsets) |off| {
        var arena: [8 + 333 + 1]u8 = @splat(0xC5);
        const sk_off = off;
        const pk_off = sk_off + 56;
        const ctx_off = pk_off + 56;
        @memcpy(arena[sk_off .. sk_off + 56], &sk_bytes);
        @memcpy(arena[pk_off .. pk_off + 56], &pk_bytes);
        @memcpy(arena[ctx_off .. ctx_off + ctx_long.len], &ctx_long);

        const sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[sk_off]);
        const pk_p: *const c.decaf448_pubkey_t = @ptrCast(&arena[pk_off]);

        // exchange: out at the same odd offset as sk (overlaps sk only).
        const out_ex_p: *c.x448decaf_shared_key_t = @ptrCast(&arena[sk_off]);
        try testing.expectEqual(
            c.X448DECAF_OK,
            c.x448decaf_exchange(out_ex_p, sk_p, pk_p, &arena[ctx_off], ctx_long.len),
        );
        try testing.expectEqual(ref_ex.bytes, arena[sk_off..][0..32].*);
        try testing.expectEqual(@as(u8, 0xC5), arena[0]);
        try testing.expectEqual(@as(u8, 0xC5), arena[arena.len - 1]);

        // derive_key: out overlaps sk, peer_pk, and context simultaneously, extending past all inputs.
        @memset(&arena, 0xC5);
        @memcpy(arena[sk_off .. sk_off + 56], &sk_bytes);
        @memcpy(arena[pk_off .. pk_off + 56], &pk_bytes);
        @memcpy(arena[ctx_off .. ctx_off + ctx_long.len], &ctx_long);
        const out_dk = arena[sk_off .. sk_off + ref_333.len];
        try testing.expectEqual(
            c.X448DECAF_OK,
            c.x448decaf_derive_key(out_dk.ptr, out_dk.len, sk_p, pk_p, &arena[ctx_off], ctx_long.len),
        );
        try testing.expectEqualSlices(u8, &ref_333, out_dk);
        try testing.expectEqual(@as(u8, 0xC5), arena[0]);

        // Error path: out_len == 0 and invalid sk with odd-offset aliasing must leave the arena byte-identical.
        @memset(&arena, 0xC5);
        @memcpy(arena[sk_off .. sk_off + 56], &scalar_l);
        @memcpy(arena[pk_off .. pk_off + 56], &pk_bytes);
        @memcpy(arena[ctx_off .. ctx_off + ctx_long.len], &ctx_long);
        const snapshot = arena;
        const bad_sk_p: *const c.decaf448_seckey_t = @ptrCast(&arena[sk_off]);
        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_SECRET_KEY,
            c.x448decaf_derive_key(&arena[sk_off], 333, bad_sk_p, pk_p, &arena[ctx_off], ctx_long.len),
        );
        try testing.expectEqual(snapshot, arena);
        try testing.expectEqual(
            c.X448DECAF_ERR_INVALID_OUTPUT_LEN,
            c.x448decaf_derive_key(&arena[sk_off], 0, bad_sk_p, pk_p, &arena[ctx_off], ctx_long.len),
        );
        try testing.expectEqual(snapshot, arena);
    }
}

test "C API x448decaf_zeroize wipes exact range and handles null/zero length safely" {
    const c = @import("c_header");

    // Null pointer and zero-length calls must be safe no-ops.
    c.x448decaf_zeroize(null, 0);
    c.x448decaf_zeroize(null, 64);

    var buf: [64]u8 = @splat(0xCC);
    c.x448decaf_zeroize(&buf, 0);
    for (buf) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }

    // Wiping an interior slice clears only those bytes and preserves surrounding canaries.
    c.x448decaf_zeroize(&buf[8], 32);
    for (buf[0..8]) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }
    for (buf[8..40]) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
    for (buf[40..64]) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }

    // Wiping an entire shared key struct zeroes every byte.
    var shared: c.x448decaf_shared_key_t = .{ .bytes = @splat(0x5A) };
    c.x448decaf_zeroize(&shared, @sizeOf(c.x448decaf_shared_key_t));
    for (shared.bytes) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "C API constant-time taint check with timing_safe classify/declassify" {
    const c = @import("c_header");
    const ts = std.crypto.timing_safe;

    var sk: c.decaf448_seckey_t = .{ .bytes = scalarFromU8(3) };
    const pk: c.decaf448_pubkey_t = .{ .bytes = rfc9496_b5 };
    const ctx = "c-api-ct-check";

    // Compute reference outputs before classifying secret bytes.
    var ref_ex: c.x448decaf_shared_key_t = undefined;
    var ref_dk: [64]u8 = undefined;
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_exchange(&ref_ex, &sk, &pk, ctx.ptr, ctx.len));
    try testing.expectEqual(c.X448DECAF_OK, c.x448decaf_derive_key(&ref_dk, ref_dk.len, &sk, &pk, ctx.ptr, ctx.len));

    // Classify secret input.
    ts.classify(&sk.bytes);

    var out_ex: c.x448decaf_shared_key_t = undefined;
    defer c.x448decaf_zeroize(&out_ex, @sizeOf(c.x448decaf_shared_key_t));
    const rc_ex = c.x448decaf_exchange(&out_ex, &sk, &pk, ctx.ptr, ctx.len);

    var out_dk: [64]u8 = undefined;
    defer c.x448decaf_zeroize(&out_dk, out_dk.len);
    const rc_dk = c.x448decaf_derive_key(&out_dk, out_dk.len, &sk, &pk, ctx.ptr, ctx.len);

    // Declassify prior to assertions.
    ts.declassify(&sk.bytes);
    ts.declassify(&out_ex.bytes);
    ts.declassify(&out_dk);

    try testing.expectEqual(c.X448DECAF_OK, rc_ex);
    try testing.expectEqual(c.X448DECAF_OK, rc_dk);
    try testing.expectEqual(ref_ex.bytes, out_ex.bytes);
    try testing.expectEqual(ref_dk, out_dk);
}
