const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const decaf448_dep = b.dependency("decaf448", .{
        .target = target,
        .optimize = optimize,
    });
    const decaf448_mod = decaf448_dep.module("decaf448");

    // Public pure-Zig module (no exported C symbols, safe for downstream Zig
    // packages that also link libdecaf448.a or libx448decaf.a).
    const mod = b.addModule("x448decaf", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    // Static C library artifact (`libx448decaf.a`) rooted at `src/c_api.zig`
    // with zero libc runtime dependency, accompanied by `include/x448decaf.h`
    // and its required companion header `decaf448.h`.
    const c_api_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "x448decaf",
        .root_module = c_api_mod,
    });
    lib.installHeader(b.path("include/x448decaf.h"), "x448decaf.h");
    lib.installHeader(decaf448_dep.path("include/decaf448.h"), "decaf448.h");
    b.installArtifact(lib);

    // Core Zig test suite (x448, root).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Translate the standalone freestanding C header for C ABI parity tests.
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("include/x448decaf.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    translate_c.addIncludePath(decaf448_dep.path("include"));
    const c_header_mod = translate_c.createModule();

    // C API unit & header-parity test suite.
    const c_api_test_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    const c_api_tests = b.addTest(.{
        .root_module = c_api_test_mod,
    });
    const run_c_api_tests = b.addRunArtifact(c_api_tests);

    const test_step = b.step("test", "Run Zig and C ABI unit tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_c_api_tests.step);

    // Native benchmark executable (`zig build bench -Doptimize=ReleaseFast`).
    const bench_step = b.step("bench", "Run native X448-Decaf performance benchmarks");
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    });
    bench_mod.addImport("x448decaf", mod);

    const bench_exe = b.addExecutable(.{
        .name = "x448decaf-bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    bench_step.dependOn(&run_bench.step);

    // Freestanding 32-bit embedded cross-compilation verification (ARM Cortex-M4).
    const embedded_target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .none,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m4 },
    });
    const embedded_decaf448_dep = b.dependency("decaf448", .{
        .target = embedded_target,
        .optimize = optimize,
    });
    const embedded_decaf448_mod = embedded_decaf448_dep.module("decaf448");
    const embedded_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = embedded_target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = embedded_decaf448_mod },
        },
    });
    const embedded_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "x448decaf",
        .root_module = embedded_mod,
    });
    // Force full LLVM ARM codegen and static archive emission into
    // `zig-out/embedded/libx448decaf.a` (without installing on default `zig build`).
    const install_embedded = b.addInstallArtifact(embedded_lib, .{
        .dest_dir = .{ .override = .{ .custom = "embedded" } },
    });
    const check_embedded_step = b.step(
        "check-embedded",
        "Cross-compile and emit libx448decaf.a for freestanding ARM Cortex-M4",
    );
    check_embedded_step.dependOn(&install_embedded.step);
}
