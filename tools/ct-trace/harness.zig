//! Bare-metal & host constant-time trace harness for `x448decaf` (`zig build ct-check`).
//!
//! Executes every secret-dependent operation in both the pure-Zig `x448decaf`
//! module (`KeyPair`, `exchange`, `deriveKey`, `zeroize`) and the `libx448decaf`
//! C ABI (`x448decaf_exchange`, `x448decaf_derive_key`, `x448decaf_zeroize`)
//! across 16 canonical secrets (including boundary scalars, signed-window carry
//! extremes, zero tweaks, and self-DH where `pk_self == peer_pk`).
//!
//! All inputs and outputs reside in fixed global buffers so memory addresses
//! cannot vary unless the code under test indexes memory by secret values.

const std = @import("std");
const builtin = @import("builtin");
const ct_options = @import("ct_options");
const decaf448 = @import("decaf448");
const x448decaf = @import("x448decaf");

extern fn plat_puts(s: [*:0]const u8) callconv(.c) void;
extern fn plat_exit() callconv(.c) noreturn;

// C ABI symbols linked from the standalone `src/c_api.zig` object file, plus
// pure-Zig entry points linked from `zig_shim.zig` compiled at `config.optimize`.
const CSeckey = extern struct { bytes: [56]u8 };
const CPubkey = extern struct { bytes: [56]u8 };
const CSharedKey = extern struct { bytes: [32]u8 };
const CtKeyPair = extern struct {
    secret_key: [56]u8,
    public_key: [56]u8,
};

extern fn ct_zig_kp_from_seckey(out: *CtKeyPair, sk: *const [56]u8) callconv(.c) c_int;
extern fn ct_zig_kp_from_seed_wide(out: *CtKeyPair, seed: *const [112]u8) callconv(.c) c_int;
extern fn ct_zig_kp_tweak_add(out: *CtKeyPair, kp_in: *const CtKeyPair, tweak: *const [56]u8) callconv(.c) c_int;
extern fn ct_zig_kp_exchange(out: *[32]u8, kp_in: *const CtKeyPair, peer_pk: *const [56]u8, ctx_ptr: [*]const u8, ctx_len: usize) callconv(.c) c_int;
extern fn ct_zig_decaf_kp_exchange(out: *[32]u8, kp_in: *const CtKeyPair, peer_pk: *const [56]u8, ctx_ptr: [*]const u8, ctx_len: usize) callconv(.c) c_int;
extern fn ct_zig_kp_validate_and_ops(out: *CtKeyPair, kp_a_in: *const CtKeyPair, kp_b_in: *const CtKeyPair, cond: u8) callconv(.c) c_int;
extern fn ct_zig_kp_derive_key(out_ptr: [*]u8, out_len: usize, kp_in: *const CtKeyPair, peer_pk: *const [56]u8, ctx_ptr: [*]const u8, ctx_len: usize) callconv(.c) c_int;
extern fn ct_zig_exchange(out: *[32]u8, sk: *const [56]u8, peer_pk: *const [56]u8, ctx_ptr: [*]const u8, ctx_len: usize) callconv(.c) c_int;
extern fn ct_zig_derive_key(out_ptr: [*]u8, out_len: usize, sk: *const [56]u8, peer_pk: *const [56]u8, ctx_ptr: [*]const u8, ctx_len: usize) callconv(.c) c_int;
extern fn ct_zig_kp_zeroize(kp_ptr: *CtKeyPair) callconv(.c) void;

extern fn x448decaf_exchange(
    out: ?*CSharedKey,
    sk: ?*const CSeckey,
    peer_pk: ?*const CPubkey,
    context: ?[*]const u8,
    context_len: usize,
) callconv(.c) c_int;

extern fn x448decaf_derive_key(
    out: ?[*]u8,
    out_len: usize,
    sk: ?*const CSeckey,
    peer_pk: ?*const CPubkey,
    context: ?[*]const u8,
    context_len: usize,
) callconv(.c) c_int;

extern fn x448decaf_zeroize(ptr: ?*anyopaque, len: usize) callconv(.c) void;

fn bareMetalPanic(_: []const u8, _: ?usize) noreturn {
    plat_puts("FAULT\n");
    plat_exit();
}

pub const panic = if (ct_options.is_host)
    std.debug.FullPanic(std.debug.defaultPanic)
else
    std.debug.FullPanic(bareMetalPanic);

// Marker addresses matching `deps/decaf448/tools/ct-trace/ct_marker.h`.
const marker_base: usize = if (ct_options.is_host) 0 else switch (builtin.cpu.arch) {
    .thumb, .arm => 0x203F0000,
    .aarch64 => 0x4F000000,
    .x86_64 => 0x0F000000,
    .riscv64 => 0x8F000000,
    else => @compileError("unsupported ct-check target architecture"),
};
const marker_end_offset: usize = 8;

noinline fn ctTraceBegin() void {
    if (comptime ct_options.is_host) return;
    asm volatile ("" ::: .{ .memory = true });
    const ptr: *volatile u32 = @ptrFromInt(marker_base);
    ptr.* = 1;
    asm volatile ("" ::: .{ .memory = true });
}

noinline fn ctTraceEnd() void {
    if (comptime ct_options.is_host) return;
    asm volatile ("" ::: .{ .memory = true });
    const ptr: *volatile u32 = @ptrFromInt(marker_base + marker_end_offset);
    ptr.* = 1;
    asm volatile ("" ::: .{ .memory = true });
}

const N_SECRETS: usize = 16;

// Fixed global buffers (addresses never depend on the secret index).
var g_sk: x448decaf.SecretKey = @splat(0);
var g_peer_pk: x448decaf.PublicKey = @splat(0);
var g_tweak: x448decaf.Tweak = @splat(0);
var g_wide: [112]u8 = @splat(0);
var g_kp: CtKeyPair = .{ .secret_key = @splat(0), .public_key = @splat(0) };
var g_kp2: CtKeyPair = .{ .secret_key = @splat(0), .public_key = @splat(0) };
var g_out_kp: CtKeyPair = .{ .secret_key = @splat(0), .public_key = @splat(0) };
var g_cond: u8 = 0;
var g_tampered_pk: [56]u8 = @splat(0);
var g_shared: x448decaf.SharedKey = @splat(0);
var g_out150: [150]u8 = @splat(0);
var g_ctx32: [32]u8 = @splat(0);
var g_ctx200: [200]u8 = @splat(0);

var g_c_sk: CSeckey = .{ .bytes = @splat(0) };
var g_c_pk: CPubkey = .{ .bytes = @splat(0) };
var g_c_shared: CSharedKey = .{ .bytes = @splat(0) };

var g_sink: u8 = 0;
const g_table: [16]u8 = .{ 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3 };

var secrets: [N_SECRETS][56]u8 = @splat(@splat(0));
var tweaks: [N_SECRETS][56]u8 = @splat(@splat(0));
var wides: [N_SECRETS][112]u8 = @splat(@splat(0));
var keypairs: [N_SECRETS]x448decaf.KeyPair = @splat(.{ .secret_key = @splat(0), .public_key = @splat(0) });
var points: [N_SECRETS][56]u8 = @splat(@splat(0));

var rng_state: u64 = 0x0123456789ABCDEF;

fn rng() u64 {
    rng_state +%= 0x9E3779B97F4A7C15;
    var z = rng_state;
    z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

fn fill(buf: []u8) void {
    for (buf) |*b| b.* = @truncate(rng());
}

fn copyBytes(dst: []u8, src: []const u8) void {
    for (dst, src) |*d, s| d.* = s;
}

var line_buf: [512]u8 = @splat(0);

fn emit(op: []const u8, idx: usize, rc: c_int, out: []const u8) void {
    const hexd = "0123456789abcdef";
    var pos: usize = 0;
    line_buf[pos] = 'T';
    pos += 1;
    line_buf[pos] = ' ';
    pos += 1;
    for (op) |ch| {
        line_buf[pos] = ch;
        pos += 1;
    }
    line_buf[pos] = ' ';
    pos += 1;
    line_buf[pos] = @intCast('0' + (idx / 10));
    pos += 1;
    line_buf[pos] = @intCast('0' + (idx % 10));
    pos += 1;
    line_buf[pos] = ' ';
    pos += 1;
    var code = rc;
    if (code < 0) {
        line_buf[pos] = '-';
        pos += 1;
        code = -code;
    }
    line_buf[pos] = @intCast('0' + @as(usize, @intCast(code)));
    pos += 1;
    line_buf[pos] = ' ';
    pos += 1;
    for (out) |b| {
        line_buf[pos] = hexd[b >> 4];
        pos += 1;
        line_buf[pos] = hexd[b & 0x0F];
        pos += 1;
    }
    line_buf[pos] = '\n';
    pos += 1;
    line_buf[pos] = 0;
    plat_puts(line_buf[0..pos :0]);
}

// Deliberately leaky positive controls: `ct-analyze` fails if either goes undetected.
noinline fn leakyBranch(secret: *const [56]u8) u8 {
    var acc: u32 = 0;
    const ptr: *volatile u32 = &acc;
    const limit: usize = secret[0] & 15;
    var i: usize = 0;
    while (i < limit) : (i += 1) {
        ptr.* +%= @truncate(i);
    }
    return @truncate(ptr.*);
}

noinline fn leakyLookup(secret: *const [56]u8) u8 {
    const table_ptr: [*]const volatile u8 = &g_table;
    return table_ptr[secret[0] & 15];
}

fn initInputs() void {
    rng_state = 0x0123456789ABCDEF;
    for (&g_ctx32, 0..) |*b, i| b.* = @truncate(i *% 29 +% 7);
    for (&g_ctx200, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);

    for (0..N_SECRETS) |i| {
        fill(&wides[i]);
        secrets[i] = decaf448.Scalar.fromBytesWide(wides[i]).toBytes();
        var tw_wide: [112]u8 = undefined;
        fill(&tw_wide);
        tweaks[i] = decaf448.Scalar.fromBytesWide(tw_wide).toBytes();
        var pt_wide: [112]u8 = undefined;
        fill(&pt_wide);
        const pt_scalar = decaf448.Scalar.fromBytesWide(pt_wide);
        points[i] = decaf448.Element.scalarMulBase(pt_scalar).encode();
    }

    // Edge-shaped valid canonical scalars (< l, non-zero):
    secrets[0] = @splat(0);
    secrets[0][0] = 1; // 1
    secrets[1] = @splat(0);
    secrets[1][0] = 2; // 2
    secrets[2] = decaf448.Scalar.one.neg().toBytes(); // l - 1
    secrets[3] = @splat(0);
    secrets[3][55] = 0x20; // 2^445 (single top bit)
    secrets[4] = @splat(0x88);
    secrets[4][55] = 0x08; // every 4-bit window = 8 (signed carry chain)
    secrets[5] = @splat(0x77);
    secrets[5][55] = 0x07; // every 4-bit window = 7 (max positive digit)
    secrets[6] = @splat(0);
    secrets[6][0] = 0x0F; // 15
    secrets[7] = @splat(0);
    secrets[7][27] = 0x80; // 2^223
    secrets[8] = @splat(0xFF);
    secrets[8][55] = 0x1F; // 2^445 - 1

    // Fixed peer scalar/public key; set secrets[9] == peer_sk so self-DH (`pk_self == peer_pk`)
    // is traced in the exact same constant-time group alongside `<` and `>` key orderings.
    var peer_wide: [112]u8 = undefined;
    fill(&peer_wide);
    const peer_sk = decaf448.Scalar.fromBytesWide(peer_wide).toBytes();
    const fixed_peer_pk = decaf448.derivePublicKey(peer_sk) catch unreachable;
    secrets[9] = peer_sk;
    copyBytes(&g_peer_pk, &fixed_peer_pk);

    // Edge wide seeds (all non-zero mod l):
    wides[0] = @splat(0);
    wides[0][0] = 1; // wide 1
    wides[1] = @splat(0xFF); // wide 2^896 - 1
    wides[2] = @splat(0);
    copyBytes(wides[2][0..56], &decaf448.Scalar.one.neg().toBytes());
    wides[2][0] +%= 2; // wide l + 1 -> 1 mod l
    wides[3] = @splat(0);
    wides[3][55] = 0x40; // wide 2^446 -> c mod l

    // Edge tweaks: tweaks[0] = 0 (identity tweak), tweaks[1] = 1, tweaks[2] = l - 1 (with sk != 1).
    tweaks[0] = @splat(0);
    tweaks[1] = @splat(0);
    tweaks[1][0] = 1;
    tweaks[2] = decaf448.Scalar.one.neg().toBytes(); // secrets[2] = l - 1, (l - 1) + (l - 1) = l - 2 != 0

    for (0..N_SECRETS) |i| {
        keypairs[i] = x448decaf.KeyPair.fromSecretKey(secrets[i]) catch unreachable;
    }

    // Tampered cached public key matching `keypairs[0].public_key` on bytes `0..55`
    // and differing only at byte `55` (while differing at byte `0` for `i = 1..15`),
    // exposing any variable-time prefix comparison on secret-derived `derived_pk`.
    copyBytes(&g_tampered_pk, &keypairs[0].public_key);
    g_tampered_pk[55] ^= 0x02;
}

pub export fn main() callconv(.c) c_int {
    initInputs();

    // 1. KeyPair.fromSecretKey (pure Zig)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_sk, &secrets[i]);
        ctTraceBegin();
        const rc = ct_zig_kp_from_seckey(&g_out_kp, &g_sk);
        ctTraceEnd();
        emit("kp_from_seckey", i, rc, &g_out_kp.public_key);
    }

    // 2. KeyPair.fromSeedWide (pure Zig)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_wide, &wides[i]);
        ctTraceBegin();
        const rc = ct_zig_kp_from_seed_wide(&g_out_kp, &g_wide);
        ctTraceEnd();
        emit("kp_from_seed_wide", i, rc, &g_out_kp.public_key);
    }

    // 3. KeyPair.tweakAdd (pure Zig, secret KeyPair + secret Tweak including 0)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        copyBytes(&g_tweak, &tweaks[i]);
        ctTraceBegin();
        const rc = ct_zig_kp_tweak_add(&g_out_kp, &g_kp, &g_tweak);
        ctTraceEnd();
        emit("kp_tweak_add", i, rc, &g_out_kp.public_key);
    }

    // 4. KeyPair.exchange & exchangeKeyPair (pure Zig, cached pk check + ECDH + KDF)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        ctTraceBegin();
        const rc = ct_zig_kp_exchange(&g_shared, &g_kp, &g_peer_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("kp_exchange", i, rc, &g_shared);
    }
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        ctTraceBegin();
        const rc = ct_zig_decaf_kp_exchange(&g_shared, &g_kp, &g_peer_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("decaf_kp_exchange", i, rc, &g_shared);
    }
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        const j = (i + 1) % N_SECRETS;
        copyBytes(&g_kp2.secret_key, &keypairs[j].secret_key);
        copyBytes(&g_kp2.public_key, &keypairs[j].public_key);
        g_cond = @truncate(i & 1);
        ctTraceBegin();
        const rc = ct_zig_kp_validate_and_ops(&g_out_kp, &g_kp, &g_kp2, g_cond);
        ctTraceEnd();
        emit("kp_validate_ops", i, rc, &g_out_kp.public_key);
    }

    // 5. KeyPair.exchange with tampered cached public key (prefix-mismatch oracle check)
    for (&g_shared) |*b| b.* = 0xA5;
    copyBytes(&g_kp.public_key, &g_tampered_pk);
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        ctTraceBegin();
        const rc = ct_zig_kp_exchange(&g_shared, &g_kp, &g_peer_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("kp_tampered_pk", i, rc, g_shared[0..8]);
    }

    // 6. KeyPair.deriveKey (pure Zig, multi-block context & multi-block output)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        ctTraceBegin();
        const rc = ct_zig_kp_derive_key(&g_out150, g_out150.len, &g_kp, &g_peer_pk, &g_ctx200, g_ctx200.len);
        ctTraceEnd();
        emit("kp_derive_key", i, rc, g_out150[0..32]);
    }

    // 7. Stateless x448decaf.exchange (pure Zig, includes self-DH and both pk orderings)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_sk, &secrets[i]);
        ctTraceBegin();
        const rc = ct_zig_exchange(&g_shared, &g_sk, &g_peer_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("zig_exchange", i, rc, &g_shared);
    }

    // 8. Stateless x448decaf.deriveKey (pure Zig, multi-block)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_sk, &secrets[i]);
        ctTraceBegin();
        const rc = ct_zig_derive_key(&g_out150, g_out150.len, &g_sk, &g_peer_pk, &g_ctx200, g_ctx200.len);
        ctTraceEnd();
        emit("zig_derive_key", i, rc, g_out150[0..32]);
    }

    // 9. C ABI x448decaf_exchange (secret sk, fixed peer_pk)
    copyBytes(&g_c_pk.bytes, &g_peer_pk);
    for (0..N_SECRETS) |i| {
        copyBytes(&g_c_sk.bytes, &secrets[i]);
        ctTraceBegin();
        const rc = x448decaf_exchange(&g_c_shared, &g_c_sk, &g_c_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("c_exchange", i, rc, &g_c_shared.bytes);
    }

    // 10. C ABI x448decaf_exchange with varying peer_pk (fixed sk, varying valid points)
    copyBytes(&g_c_sk.bytes, &secrets[11]);
    for (0..N_SECRETS) |i| {
        copyBytes(&g_c_pk.bytes, &points[i]);
        ctTraceBegin();
        const rc = x448decaf_exchange(&g_c_shared, &g_c_sk, &g_c_pk, &g_ctx32, g_ctx32.len);
        ctTraceEnd();
        emit("c_exchange_varpeer", i, rc, &g_c_shared.bytes);
    }

    // 11. C ABI x448decaf_derive_key (multi-block context & multi-block output)
    copyBytes(&g_c_pk.bytes, &g_peer_pk);
    for (0..N_SECRETS) |i| {
        copyBytes(&g_c_sk.bytes, &secrets[i]);
        ctTraceBegin();
        const rc = x448decaf_derive_key(&g_out150, g_out150.len, &g_c_sk, &g_c_pk, &g_ctx200, g_ctx200.len);
        ctTraceEnd();
        emit("c_derive_key", i, rc, g_out150[0..32]);
    }

    // 12. Constant-time zeroization (Zig KeyPair.zeroize & C ABI x448decaf_zeroize)
    for (0..N_SECRETS) |i| {
        copyBytes(&g_kp.secret_key, &keypairs[i].secret_key);
        copyBytes(&g_kp.public_key, &keypairs[i].public_key);
        ctTraceBegin();
        ct_zig_kp_zeroize(&g_kp);
        ctTraceEnd();
        emit("kp_zeroize", i, 0, g_kp.secret_key[0..16]);
    }
    for (0..N_SECRETS) |i| {
        copyBytes(&g_c_sk.bytes, &secrets[i]);
        ctTraceBegin();
        x448decaf_zeroize(&g_c_sk, @sizeOf(CSeckey));
        ctTraceEnd();
        emit("c_zeroize", i, 0, g_c_sk.bytes[0..16]);
    }

    // 12. Positive controls that MUST diverge across secrets.
    for (0..N_SECRETS) |i| {
        copyBytes(&g_sk, &secrets[i]);
        ctTraceBegin();
        const r = leakyBranch(&g_sk);
        ctTraceEnd();
        @as(*volatile u8, &g_sink).* = r;
        emit("control_leaky_branch", i, 0, (&r)[0..1]);
    }
    for (0..N_SECRETS) |i| {
        copyBytes(&g_sk, &secrets[i]);
        ctTraceBegin();
        const r = leakyLookup(&g_sk);
        ctTraceEnd();
        @as(*volatile u8, &g_sink).* = r;
        emit("control_leaky_lookup", i, 0, (&r)[0..1]);
    }

    plat_puts("DONE\n");
    plat_exit();
}
