//! Thin C-callable wrapper compiled at the target `OptimizeMode` (`Debug`,
//! `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall`) as a standalone object file
//! so `ct-check` traces the exact machine code emitted for every pure-Zig
//! `x448decaf` API entry point without harness-level cross-module inlining.

const x448decaf = @import("x448decaf");

pub const CtKeyPair = extern struct {
    secret_key: [56]u8,
    public_key: [56]u8,
};

pub export fn ct_zig_kp_from_seckey(out: *CtKeyPair, sk: *const [56]u8) callconv(.c) c_int {
    const kp = x448decaf.KeyPair.fromSecretKey(sk.*) catch return -1;
    out.secret_key = kp.secret_key;
    out.public_key = kp.public_key;
    return 0;
}

pub export fn ct_zig_kp_from_seed_wide(out: *CtKeyPair, seed: *const [112]u8) callconv(.c) c_int {
    const kp = x448decaf.KeyPair.fromSeedWide(seed.*) catch return -1;
    out.secret_key = kp.secret_key;
    out.public_key = kp.public_key;
    return 0;
}

pub export fn ct_zig_kp_tweak_add(
    out: *CtKeyPair,
    kp_in: *const CtKeyPair,
    tweak: *const [56]u8,
) callconv(.c) c_int {
    const kp: x448decaf.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    const tweaked = kp.tweakAdd(tweak.*) catch return -1;
    out.secret_key = tweaked.secret_key;
    out.public_key = tweaked.public_key;
    return 0;
}

pub export fn ct_zig_kp_exchange(
    out: *[32]u8,
    kp_in: *const CtKeyPair,
    peer_pk: *const [56]u8,
    ctx_ptr: [*]const u8,
    ctx_len: usize,
) callconv(.c) c_int {
    const kp: x448decaf.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    out.* = kp.exchange(peer_pk.*, ctx_ptr[0..ctx_len]) catch return -1;
    return 0;
}

pub export fn ct_zig_kp_derive_key(
    out_ptr: [*]u8,
    out_len: usize,
    kp_in: *const CtKeyPair,
    peer_pk: *const [56]u8,
    ctx_ptr: [*]const u8,
    ctx_len: usize,
) callconv(.c) c_int {
    const kp: x448decaf.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    kp.deriveKey(peer_pk.*, ctx_ptr[0..ctx_len], out_ptr[0..out_len]) catch return -1;
    return 0;
}

pub export fn ct_zig_exchange(
    out: *[32]u8,
    sk: *const [56]u8,
    peer_pk: *const [56]u8,
    ctx_ptr: [*]const u8,
    ctx_len: usize,
) callconv(.c) c_int {
    out.* = x448decaf.exchange(sk.*, peer_pk.*, ctx_ptr[0..ctx_len]) catch return -1;
    return 0;
}

pub export fn ct_zig_derive_key(
    out_ptr: [*]u8,
    out_len: usize,
    sk: *const [56]u8,
    peer_pk: *const [56]u8,
    ctx_ptr: [*]const u8,
    ctx_len: usize,
) callconv(.c) c_int {
    x448decaf.deriveKey(sk.*, peer_pk.*, ctx_ptr[0..ctx_len], out_ptr[0..out_len]) catch return -1;
    return 0;
}

pub export fn ct_zig_decaf_kp_exchange(
    out: *[32]u8,
    kp_in: *const CtKeyPair,
    peer_pk: *const [56]u8,
    ctx_ptr: [*]const u8,
    ctx_len: usize,
) callconv(.c) c_int {
    const dkp: x448decaf.decaf448.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    out.* = x448decaf.exchangeKeyPair(&dkp, peer_pk.*, ctx_ptr[0..ctx_len]) catch return -1;
    return 0;
}

pub export fn ct_zig_kp_validate_and_ops(
    out: *CtKeyPair,
    kp_a_in: *const CtKeyPair,
    kp_b_in: *const CtKeyPair,
    cond: u8,
) callconv(.c) c_int {
    var a: x448decaf.KeyPair = .{
        .secret_key = kp_a_in.secret_key,
        .public_key = kp_a_in.public_key,
    };
    var b: x448decaf.KeyPair = .{
        .secret_key = kp_b_in.secret_key,
        .public_key = kp_b_in.public_key,
    };
    a.validate() catch return -1;
    const eq_bit: u1 = @bitCast(a.eql(b));
    const sel = x448decaf.KeyPair.ctSelect(a, b, @as(u1, @truncate(cond)) ^ eq_bit);
    x448decaf.KeyPair.ctCondSwap(&a, &b, @truncate(cond));
    out.secret_key = sel.secret_key;
    out.public_key = a.public_key;
    return 0;
}

pub export fn ct_zig_kp_zeroize(kp_ptr: *CtKeyPair) callconv(.c) void {
    var kp: x448decaf.KeyPair = .{
        .secret_key = kp_ptr.secret_key,
        .public_key = kp_ptr.public_key,
    };
    kp.zeroize();
    kp_ptr.secret_key = kp.secret_key;
    kp_ptr.public_key = kp.public_key;
    x448decaf.zeroize(kp_ptr.secret_key[0..]);
    x448decaf.zeroize(kp_ptr.public_key[0..]);
}
