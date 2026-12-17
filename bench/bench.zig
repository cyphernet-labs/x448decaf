//! Native microbenchmark suite for `x448decaf` (`zig build bench -Doptimize=ReleaseFast`).
//!
//! Measures median and mean latency (`ns/op` / `us/op`) and throughput (`ops/s`)
//! across `KeyPair` derivation, homomorphic additive key tweaking, stateless
//! `x448decaf-v1` key exchange, cached-keypair exchange, and variable-length
//! SHAKE256 key derivation. Passes inputs and outputs through
//! `std.mem.doNotOptimizeAway` so LLVM cannot hoist or dead-code-eliminate
//! timed cryptographic work.

const std = @import("std");
const builtin = @import("builtin");
const x448decaf = @import("x448decaf");

const SecretKey = x448decaf.SecretKey;
const Tweak = x448decaf.Tweak;
const KeyPair = x448decaf.KeyPair;

const TRIALS: usize = 7;

fn makeScalarBytes(seed: u8, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i *% 37 +% seed);
    }
    out[55] = msb;
    return out;
}

fn makeWideBytes(seed: u8) [112]u8 {
    var out: [112]u8 = undefined;
    for (0..112) |i| {
        out[i] = @truncate(i *% 71 +% seed);
    }
    return out;
}

const Stats = struct {
    median_ns: f64,
    mean_ns: f64,
};

fn recordStats(samples_ns: *[TRIALS]u64, iters: usize) Stats {
    std.mem.sort(u64, samples_ns, {}, comptime std.sort.asc(u64));
    var total: u128 = 0;
    for (samples_ns.*) |s| total += s;
    const denom = @as(f64, @floatFromInt(iters));
    return .{
        .median_ns = @as(f64, @floatFromInt(samples_ns[TRIALS / 2])) / denom,
        .mean_ns = (@as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(TRIALS))) / denom,
    };
}

fn printRow(stdout: *std.Io.Writer, name: []const u8, iters: usize, stats: Stats) !void {
    const ops_per_sec = 1_000_000_000.0 / stats.median_ns;
    if (stats.median_ns >= 1000.0) {
        try stdout.print(
            "| {s:<34} | {d:>8} | {d:>9.2} us | {d:>9.2} us | {d:>11.0} ops/s |\n",
            .{ name, iters, stats.median_ns / 1000.0, stats.mean_ns / 1000.0, ops_per_sec },
        );
    } else {
        try stdout.print(
            "| {s:<34} | {d:>8} | {d:>9.1} ns | {d:>9.1} ns | {d:>11.0} ops/s |\n",
            .{ name, iters, stats.median_ns, stats.mean_ns, ops_per_sec },
        );
    }
}

fn elapsedNs(io: std.Io, start: std.Io.Timestamp) u64 {
    const dur = start.untilNow(io, .awake);
    return @intCast(@max(0, dur.nanoseconds));
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buf: [4096]u8 = undefined;
    var stdout_file = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_file.interface;

    try stdout.print(
        \\x448decaf Native Benchmark Suite ({s}-{s}, optimize={s}, {d} trials)
        \\+------------------------------------+----------+--------------+--------------+-------------------+
        \\| Operation                          |   Iters  |    Median    |     Mean     |     Throughput    |
        \\+------------------------------------+----------+--------------+--------------+-------------------+
        \\
    , .{
        @tagName(builtin.cpu.arch),
        @tagName(builtin.os.tag),
        @tagName(builtin.mode),
        TRIALS,
    });
    if (builtin.mode == .debug) {
        try stdout.print("| NOTE: Debug build active; run `zig build bench -Doptimize=ReleaseFast` for release timings.     |\n", .{});
        try stdout.print("+------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    }

    const scale: usize = if (builtin.mode == .debug) 20 else 1;

    var sk_a: SecretKey = makeScalarBytes(13, 0x2a);
    defer x448decaf.zeroize(&sk_a);
    var sk_b: SecretKey = makeScalarBytes(91, 0x31);
    defer x448decaf.zeroize(&sk_b);
    var tweak_bytes: Tweak = makeScalarBytes(57, 0x19);
    defer x448decaf.zeroize(&tweak_bytes);
    var seed_wide = makeWideBytes(19);
    defer x448decaf.zeroize(&seed_wide);

    var alice = try KeyPair.fromSecretKey(sk_a);
    defer alice.zeroize();
    var bob = try KeyPair.fromSecretKey(sk_b);
    defer bob.zeroize();

    var ctx_32: [32]u8 = @splat(0x42);
    var ctx_128: [128]u8 = undefined;
    for (&ctx_128, 0..) |*b, i| b.* = @truncate(i *% 29 +% 7);

    var samples: [TRIALS]u64 = undefined;

    // 1. KeyPair.fromSecretKey (56B -> KeyPair)
    {
        const iters = @max(10, 1_000 / scale);
        var sk = sk_a;
        defer x448decaf.zeroize(&sk);
        for (0..50) |_| {
            var kp = KeyPair.fromSecretKey(sk) catch unreachable;
            std.mem.doNotOptimizeAway(&kp);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk);
                var kp = KeyPair.fromSecretKey(sk) catch unreachable;
                std.mem.doNotOptimizeAway(&kp);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.fromSecretKey (56B)", iters, recordStats(&samples, iters));
    }

    // 2. KeyPair.fromSeedWide (112B -> KeyPair)
    {
        const iters = @max(10, 1_000 / scale);
        var seed = seed_wide;
        defer x448decaf.zeroize(&seed);
        for (0..50) |_| {
            var kp = KeyPair.fromSeedWide(seed) catch unreachable;
            std.mem.doNotOptimizeAway(&kp);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&seed);
                var kp = KeyPair.fromSeedWide(seed) catch unreachable;
                std.mem.doNotOptimizeAway(&kp);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.fromSeedWide (112B)", iters, recordStats(&samples, iters));
    }

    // 3. KeyPair.tweakAdd (56B tweak -> KeyPair)
    {
        const iters = @max(10, 1_000 / scale);
        var kp = alice;
        defer kp.zeroize();
        var tw = tweak_bytes;
        defer x448decaf.zeroize(&tw);
        for (0..50) |_| {
            var tweaked = kp.tweakAdd(tw) catch unreachable;
            std.mem.doNotOptimizeAway(&tweaked);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&kp);
                std.mem.doNotOptimizeAway(&tw);
                var tweaked = kp.tweakAdd(tw) catch unreachable;
                std.mem.doNotOptimizeAway(&tweaked);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.tweakAdd (56B)", iters, recordStats(&samples, iters));
    }

    // 4. exchange (stateless, 32B out, empty ctx)
    {
        const iters = @max(10, 500 / scale);
        var sk = alice.secret_key;
        defer x448decaf.zeroize(&sk);
        var peer_pk = bob.public_key;
        for (0..25) |_| {
            var shared = x448decaf.exchange(sk, peer_pk, "") catch unreachable;
            std.mem.doNotOptimizeAway(&shared);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk);
                std.mem.doNotOptimizeAway(&peer_pk);
                var shared = x448decaf.exchange(sk, peer_pk, "") catch unreachable;
                std.mem.doNotOptimizeAway(&shared);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "exchange (32B, empty ctx)", iters, recordStats(&samples, iters));
    }

    // 5. KeyPair.exchange (32B out, 32B ctx)
    {
        const iters = @max(10, 500 / scale);
        var kp = alice;
        defer kp.zeroize();
        var peer_pk = bob.public_key;
        for (0..25) |_| {
            var shared = kp.exchange(peer_pk, &ctx_32) catch unreachable;
            std.mem.doNotOptimizeAway(&shared);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&kp);
                std.mem.doNotOptimizeAway(&peer_pk);
                std.mem.doNotOptimizeAway(&ctx_32);
                var shared = kp.exchange(peer_pk, &ctx_32) catch unreachable;
                std.mem.doNotOptimizeAway(&shared);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.exchange (32B, 32B ctx)", iters, recordStats(&samples, iters));
    }

    // 6. deriveKey (64B out, 32B ctx)
    {
        const iters = @max(10, 500 / scale);
        var sk = alice.secret_key;
        defer x448decaf.zeroize(&sk);
        var peer_pk = bob.public_key;
        var out_64: [64]u8 = undefined;
        defer x448decaf.zeroize(&out_64);
        for (0..25) |_| {
            x448decaf.deriveKey(sk, peer_pk, &ctx_32, &out_64) catch unreachable;
            std.mem.doNotOptimizeAway(&out_64);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk);
                std.mem.doNotOptimizeAway(&peer_pk);
                std.mem.doNotOptimizeAway(&ctx_32);
                x448decaf.deriveKey(sk, peer_pk, &ctx_32, &out_64) catch unreachable;
                std.mem.doNotOptimizeAway(&out_64);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "deriveKey (64B, 32B ctx)", iters, recordStats(&samples, iters));
    }

    // 7. deriveKey (256B out, 128B ctx)
    {
        const iters = @max(10, 500 / scale);
        var sk = alice.secret_key;
        defer x448decaf.zeroize(&sk);
        var peer_pk = bob.public_key;
        var out_256: [256]u8 = undefined;
        defer x448decaf.zeroize(&out_256);
        for (0..25) |_| {
            x448decaf.deriveKey(sk, peer_pk, &ctx_128, &out_256) catch unreachable;
            std.mem.doNotOptimizeAway(&out_256);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk);
                std.mem.doNotOptimizeAway(&peer_pk);
                std.mem.doNotOptimizeAway(&ctx_128);
                x448decaf.deriveKey(sk, peer_pk, &ctx_128, &out_256) catch unreachable;
                std.mem.doNotOptimizeAway(&out_256);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "deriveKey (256B, 128B ctx)", iters, recordStats(&samples, iters));
    }

    try stdout.print("+------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    try stdout.flush();
}
