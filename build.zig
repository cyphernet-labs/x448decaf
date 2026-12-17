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

    // Constant-time trace check under QEMU (`zig build ct-check`).
    addCtCheckStep(b);
}

// ============================================================================
// Constant-Time Trace Check (`zig build ct-check`)
// ============================================================================
//
// Executes every secret-dependent operation in both the pure-Zig `x448decaf`
// module and the `libx448decaf` C ABI bare-metal under QEMU across 16 secrets
// and requires identical instruction-address and memory-address traces across
// all 18 target / CPU / optimize configurations. Reuses the bare-metal platform
// startup, linker scripts, and QEMU TCG plugin from `deps/decaf448/tools/ct-trace`.

const ct_dir = "tools/ct-trace";
const ct_plat_dir = "deps/decaf448/tools/ct-trace";

const ct_plugin_include_dirs = [_][]const u8{
    "/opt/homebrew/include",
    "/opt/homebrew/include/glib-2.0",
    "/opt/homebrew/lib/glib-2.0/include",
    "/usr/local/include",
    "/usr/local/include/glib-2.0",
    "/usr/local/lib/glib-2.0/include",
    "/usr/include/glib-2.0",
    "/usr/lib/x86_64-linux-gnu/glib-2.0/include",
    "/usr/lib/aarch64-linux-gnu/glib-2.0/include",
    "/usr/lib64/glib-2.0/include",
    "/usr/lib/glib-2.0/include",
};

const CtPlatform = struct {
    triple: []const u8,
    plat_c: []const u8,
    start_asm: ?[]const u8 = null,
    linker_script: []const u8,
    entry: []const u8,
    flat_image: bool = false,
    code_model: std.builtin.CodeModel = .default,
    qemu: []const u8,
    qemu_args: []const []const u8,
};

const ct_cortex_m: CtPlatform = .{
    .triple = "thumb-freestanding-eabi",
    .plat_c = "plat_cortex_m.c",
    .linker_script = "cortex_m.ld",
    .entry = "reset_handler",
    .qemu = "qemu-system-arm",
    .qemu_args = &.{
        "-M",                  "mps2-an386",
        "-cpu",                "cortex-m4",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_aarch64: CtPlatform = .{
    .triple = "aarch64-freestanding",
    .plat_c = "plat_aarch64.c",
    .start_asm = "start_aarch64.S",
    .linker_script = "aarch64.ld",
    .entry = "_start",
    .qemu = "qemu-system-aarch64",
    .qemu_args = &.{
        "-M",                  "virt",
        "-cpu",                "max",
        "-m",                  "256M",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_x86_64: CtPlatform = .{
    .triple = "x86_64-freestanding",
    .plat_c = "plat_x86_64.c",
    .start_asm = "start_x86_64.S",
    .linker_script = "x86_64.ld",
    .entry = "_start32",
    .flat_image = true,
    .qemu = "qemu-system-x86_64",
    .qemu_args = &.{
        "-cpu",       "max",
        "-m",         "256M",
        "-serial",    "none",
        "-no-reboot", "-debugcon",
        "stdio",
    },
};

const ct_riscv64: CtPlatform = .{
    .triple = "riscv64-freestanding",
    .plat_c = "plat_riscv64.c",
    .start_asm = "start_riscv64.S",
    .linker_script = "riscv64.ld",
    .entry = "_start",
    .code_model = .medium,
    .qemu = "qemu-system-riscv64",
    .qemu_args = &.{
        "-M",      "virt",
        "-m",      "256M",
        "-bios",   "none",
        "-serial", "stdio",
    },
};

const CtConfig = struct {
    platform: *const CtPlatform,
    cpu: []const u8,
    optimize: std.builtin.OptimizeMode,
};

const ct_matrix = [_]CtConfig{
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseFast },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSafe },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSmall },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSafe },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSmall },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "apple_m1", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "neoverse_n1", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSafe },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .Debug },
    .{ .platform = &ct_x86_64, .cpu = "x86_64_v3", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .Debug },
};

fn ctModeName(optimize: std.builtin.OptimizeMode) []const u8 {
    return switch (optimize) {
        .Debug => "Debug",
        .ReleaseSafe => "ReleaseSafe",
        .ReleaseFast => "ReleaseFast",
        .ReleaseSmall => "ReleaseSmall",
    };
}

fn ctTarget(b: *std.Build, triple: []const u8, cpu: []const u8) std.Build.ResolvedTarget {
    const query = std.Target.Query.parse(.{ .arch_os_abi = triple, .cpu_features = cpu }) catch
        @panic("invalid ct-check target");
    return b.resolveTargetQuery(query);
}

fn ctDecafModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("deps/decaf448/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .code_model = code_model,
    });
}

fn ctX448Module(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
    decaf_mod: *std.Build.Module,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .code_model = code_model,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf_mod },
        },
    });
}

fn ctCApiObject(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
    decaf_mod: *std.Build.Module,
) *std.Build.Step.Compile {
    return b.addObject(.{
        .name = "x448decaf",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
            .imports = &.{
                .{ .name = "decaf448", .module = decaf_mod },
            },
        }),
    });
}

fn ctZigShimObject(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
    x448_mod: *std.Build.Module,
) *std.Build.Step.Compile {
    return b.addObject(.{
        .name = "x448decaf-zig-shim",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/zig_shim.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
            .imports = &.{
                .{ .name = "x448decaf", .module = x448_mod },
            },
        }),
    });
}

const CtContext = struct {
    step: *std.Build.Step,
    report: *std.Build.Step.Run,
    plugin: *std.Build.Step.Compile,
    guest_opts: *std.Build.Step.Options,
    diff: ?[]const u8,
};

fn addCtRun(
    b: *std.Build,
    ctx: CtContext,
    config: CtConfig,
    target: std.Build.ResolvedTarget,
    name: []const u8,
) void {
    const platform = config.platform;
    // Standalone objects compiled at `config.optimize` (exact machine code under test).
    const decaf_dut = ctDecafModule(b, target, config.optimize, platform.code_model);
    const x448_dut = ctX448Module(b, target, config.optimize, platform.code_model, decaf_dut);
    const zig_shim_obj = ctZigShimObject(b, target, config.optimize, platform.code_model, x448_dut);
    const c_api_obj = ctCApiObject(b, target, config.optimize, platform.code_model, decaf_dut);

    // Harness setup helpers compiled at `ReleaseFast` so `initInputs` stays fast even in `Debug` runs.
    const decaf_setup = ctDecafModule(b, target, .ReleaseFast, platform.code_model);
    const x448_setup = ctX448Module(b, target, .ReleaseFast, platform.code_model, decaf_setup);

    const mod = b.createModule(.{
        .root_source_file = b.path(ct_dir ++ "/harness.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = false,
        .code_model = platform.code_model,
    });
    mod.addOptions("ct_options", ctx.guest_opts);
    mod.addImport("decaf448", decaf_setup);
    mod.addImport("x448decaf", x448_setup);
    mod.addCSourceFile(.{
        .file = b.path(b.fmt("{s}/{s}", .{ ct_plat_dir, platform.plat_c })),
        .flags = &.{"-ffreestanding"},
    });
    if (platform.start_asm) |start_asm| {
        mod.addAssemblyFile(b.path(b.fmt("{s}/{s}", .{ ct_plat_dir, start_asm })));
    }
    mod.addObject(zig_shim_obj);
    mod.addObject(c_api_obj);

    const harness = b.addExecutable(.{ .name = "ct-harness", .root_module = mod });
    harness.setLinkerScript(b.path(b.fmt("{s}/{s}", .{ ct_plat_dir, platform.linker_script })));
    harness.entry = .{ .symbol_name = platform.entry };
    const image = if (platform.flat_image)
        harness.addObjCopy(.{ .format = .binary }).getOutput()
    else
        harness.getEmittedBin();

    const qemu = b.addSystemCommand(&.{ platform.qemu, "-display", "none", "-monitor", "none" });
    qemu.addArgs(platform.qemu_args);
    qemu.addArg("-kernel");
    qemu.addFileArg(image);
    qemu.addArg("-plugin");
    qemu.addFileArg(ctx.plugin.getEmittedBin());
    if (ctx.diff) |indices| {
        qemu.setEnvironmentVariable("CTTRACE_DIFF", indices);
        const install = b.addInstallFile(harness.getEmittedBin(), b.fmt("ct-trace/{s}.elf", .{name}));
        ctx.step.dependOn(&install.step);
    }

    ctx.report.addArg(name);
    ctx.report.addFileArg(qemu.captureStdOut(.{}));
    ctx.report.addFileArg(qemu.captureStdErr(.{}));
}

fn addCtCheckStep(b: *std.Build) void {
    const step = b.step(
        "ct-check",
        "Trace-check constant-time execution under QEMU across all Zig & C operations",
    );
    const extra_include_dirs = b.option(
        []const []const u8,
        "ct-include",
        "ct-check: extra include directory for qemu-plugin.h / glib.h (may be repeated)",
    ) orelse &.{};
    const diff = b.option(
        []const u8,
        "ct-diff",
        "ct-check: report where two traces first diverge, e.g. -Dct-diff=0,1",
    );
    const host = b.graph.host;

    const plugin_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
    plugin_mod.addCSourceFile(.{ .file = b.path(ct_plat_dir ++ "/cttrace.c"), .flags = &.{} });
    plugin_mod.addIncludePath(b.path(ct_plat_dir));
    for (extra_include_dirs) |dir| plugin_mod.addIncludePath(.{ .cwd_relative = dir });
    for (ct_plugin_include_dirs) |dir| plugin_mod.addSystemIncludePath(.{ .cwd_relative = dir });
    const plugin = b.addLibrary(.{ .linkage = .dynamic, .name = "cttrace", .root_module = plugin_mod });
    plugin.linker_allow_shlib_undefined = true;

    const analyze = b.addExecutable(.{
        .name = "ct-analyze",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/analyze.zig"),
            .target = host,
            .optimize = .ReleaseSafe,
        }),
    });
    const report = b.addRunArtifact(analyze);
    report.has_side_effects = true;
    step.dependOn(&report.step);

    const host_opts = b.addOptions();
    host_opts.addOption(bool, "is_host", true);
    const guest_opts = b.addOptions();
    guest_opts.addOption(bool, "is_host", false);

    const ctx: CtContext = .{
        .step = step,
        .report = report,
        .plugin = plugin,
        .guest_opts = guest_opts,
        .diff = diff,
    };

    const decaf_host = ctDecafModule(b, host, .ReleaseFast, .default);
    const x448_host = ctX448Module(b, host, .ReleaseFast, .default, decaf_host);
    const zig_shim_host = ctZigShimObject(b, host, .ReleaseFast, .default, x448_host);
    const c_api_host = ctCApiObject(b, host, .ReleaseFast, .default, decaf_host);
    const reference_mod = b.createModule(.{
        .root_source_file = b.path(ct_dir ++ "/harness.zig"),
        .target = host,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    reference_mod.addOptions("ct_options", host_opts);
    reference_mod.addImport("decaf448", decaf_host);
    reference_mod.addImport("x448decaf", x448_host);
    reference_mod.addCSourceFile(.{ .file = b.path(ct_plat_dir ++ "/plat_host.c"), .flags = &.{} });
    reference_mod.addObject(zig_shim_host);
    reference_mod.addObject(c_api_host);
    const reference = b.addRunArtifact(b.addExecutable(.{ .name = "ct-reference", .root_module = reference_mod }));
    report.addFileArg(reference.captureStdOut(.{}));

    for (ct_matrix) |config| {
        const target = ctTarget(b, config.platform.triple, config.cpu);
        const name = b.fmt("zig-{s}-{s}-{s}", .{
            @tagName(target.result.cpu.arch), config.cpu, ctModeName(config.optimize),
        });
        addCtRun(b, ctx, config, target, name);
    }
}
