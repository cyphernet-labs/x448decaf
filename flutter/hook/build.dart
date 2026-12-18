import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

final class _ZigTargetSpec {
  final String variantId;
  final String zigTriple;
  final bool usePic;
  final bool allowShlibUndefined;
  final bool isIosDevice;

  const _ZigTargetSpec({
    required this.variantId,
    required this.zigTriple,
    required this.usePic,
    this.allowShlibUndefined = false,
    this.isIosDevice = false,
  });
}

_ZigTargetSpec _resolveTargetSpec(CodeConfig code) {
  final os = code.targetOS;
  final arch = code.targetArchitecture;

  if (os == OS.macOS) {
    if (arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'macos-arm64',
        zigTriple: 'aarch64-macos.14.0',
        usePic: true,
      );
    }
    if (arch == Architecture.x64) {
      return const _ZigTargetSpec(
        variantId: 'macos-x64',
        zigTriple: 'x86_64-macos.14.0',
        usePic: true,
      );
    }
  } else if (os == OS.iOS) {
    final isSim = code.iOS.targetSdk == IOSSdk.iPhoneSimulator;
    if (isSim && arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'ios-arm64-simulator',
        zigTriple: 'aarch64-ios.16.0-simulator',
        usePic: true,
        allowShlibUndefined: true,
      );
    }
    if (isSim && arch == Architecture.x64) {
      return const _ZigTargetSpec(
        variantId: 'ios-x64-simulator',
        zigTriple: 'x86_64-ios.16.0-simulator',
        usePic: true,
        allowShlibUndefined: true,
      );
    }
    if (!isSim && arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'ios-arm64',
        zigTriple: 'aarch64-ios.16.0-none',
        usePic: true,
        isIosDevice: true,
      );
    }
  } else if (os == OS.android) {
    if (arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'android-arm64',
        zigTriple: 'aarch64-linux-android',
        usePic: true,
      );
    }
    if (arch == Architecture.arm) {
      return const _ZigTargetSpec(
        variantId: 'android-arm',
        zigTriple: 'arm-linux-androideabi',
        usePic: true,
      );
    }
    if (arch == Architecture.x64) {
      return const _ZigTargetSpec(
        variantId: 'android-x64',
        zigTriple: 'x86_64-linux-android',
        usePic: true,
      );
    }
  } else if (os == OS.linux) {
    if (arch == Architecture.x64) {
      return const _ZigTargetSpec(
        variantId: 'linux-x64',
        zigTriple: 'x86_64-linux-gnu',
        usePic: true,
      );
    }
    if (arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'linux-arm64',
        zigTriple: 'aarch64-linux-gnu',
        usePic: true,
      );
    }
  } else if (os == OS.windows) {
    if (arch == Architecture.x64) {
      return const _ZigTargetSpec(
        variantId: 'windows-x64',
        zigTriple: 'x86_64-windows-gnu',
        usePic: false,
      );
    }
    if (arch == Architecture.arm64) {
      return const _ZigTargetSpec(
        variantId: 'windows-arm64',
        zigTriple: 'aarch64-windows-gnu',
        usePic: false,
      );
    }
  }

  throw UnsupportedError(
    'x448decaf: unsupported target OS/architecture combination ($os / $arch)',
  );
}

String _findZigExecutable() {
  final envZig = Platform.environment['ZIG']?.trim() ?? '';
  if (envZig.isNotEmpty) {
    if (File(envZig).existsSync()) {
      return envZig;
    }
    throw StateError(
      'x448decaf: ZIG=$envZig does not exist (install Zig 0.17.1+ or stage prebuilt binaries)',
    );
  }

  final isWin = Platform.isWindows;
  final exeName = isWin ? 'zig.exe' : 'zig';
  final pathSep = isWin ? ';' : ':';
  final pathDirs = (Platform.environment['PATH'] ?? '')
      .split(pathSep)
      .where((d) => d.isNotEmpty)
      .toList();
  if (!isWin) {
    pathDirs.addAll(const ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin']);
  }

  for (final dir in pathDirs) {
    final cand = File('$dir${Platform.pathSeparator}$exeName');
    if (cand.existsSync()) {
      return cand.path;
    }
  }

  throw StateError(
    'x448decaf: could not locate `zig` compiler and no prebuilt CodeAsset was found '
    '(install Zig 0.17.1+, set ZIG=/path/to/zig, or use a packaged release)',
  );
}

final class _ZigModuleSources {
  final File cApiFile;
  final File decafRootFile;

  const _ZigModuleSources({
    required this.cApiFile,
    required this.decafRootFile,
  });
}

_ZigModuleSources? _findZigSources(Uri packageRootUri) {
  final pkgDir = Directory.fromUri(packageRootUri).path;
  final sep = Platform.pathSeparator;
  final pairs = <(String, String)>[
    (
      '$pkgDir${sep}zig${sep}src${sep}c_api.zig',
      '$pkgDir${sep}zig${sep}decaf448_src${sep}root.zig',
    ),
    (
      '$pkgDir$sep..${sep}src${sep}c_api.zig',
      '$pkgDir$sep..${sep}deps${sep}decaf448${sep}src${sep}root.zig',
    ),
  ];

  for (final (rawCApi, rawDecaf) in pairs) {
    final cApi = File(rawCApi);
    final decaf = File(rawDecaf);
    if (cApi.existsSync() && decaf.existsSync()) {
      return _ZigModuleSources(
        cApiFile: File(cApi.resolveSymbolicLinksSync()),
        decafRootFile: File(decaf.resolveSymbolicLinksSync()),
      );
    }
  }
  return null;
}

void _addDirectorySourceDeps(BuildOutputBuilder output, Directory dir) {
  if (!dir.existsSync()) return;
  for (final entry in dir.listSync()) {
    if (entry is File &&
        (entry.path.endsWith('.zig') || entry.path.endsWith('.h'))) {
      output.dependencies.add(entry.absolute.uri);
    }
  }
}

Future<Uri> _linkIosDylibFromStatic({
  required CodeConfig code,
  required File staticArchive,
  required Directory outDir,
  required String dylibName,
}) async {
  final compilerUri = code.cCompiler?.compiler;
  final compiler = compilerUri != null
      ? File.fromUri(compilerUri).path
      : 'clang';
  final outFile = File('${outDir.path}${Platform.pathSeparator}$dylibName');

  final result = await Process.run(compiler, [
    '-dynamiclib',
    '-arch',
    'arm64',
    '-miphoneos-version-min=16.0',
    '-Wl,-force_load,${staticArchive.path}',
    '-o',
    outFile.path,
  ]);
  if (result.exitCode != 0) {
    throw StateError(
      'x448decaf: failed to link iOS dynamic library via $compiler '
      '(exit ${result.exitCode}):\n${result.stdout}\n${result.stderr}',
    );
  }
  return outFile.absolute.uri;
}

void main(List<String> args) async {
  await build(args, (input, output) async {
    if (!input.config.buildCodeAssets) {
      return;
    }

    final code = input.config.code;
    final spec = _resolveTargetSpec(code);
    final os = code.targetOS;
    final pref = code.linkModePreference;
    final wantStatic =
        pref == LinkModePreference.static ||
        pref == LinkModePreference.preferStatic;

    final dylibName = os.dylibFileName('x448decaf');
    final staticName = 'libx448decaf.a';
    final sharedOutDir = Directory.fromUri(input.outputDirectoryShared);
    await sharedOutDir.create(recursive: true);

    void addAsset(LinkMode linkMode, Uri fileUri) {
      output.assets.code.add(
        CodeAsset(
          package: input.packageName,
          name: 'src/ffi.dart',
          linkMode: linkMode,
          file: fileUri,
        ),
      );
    }

    // 1. Explicit environment override (X448DECAF_LIB_PATH or X448DECAF_LIB_DIR).
    final explicitPath = Platform.environment['X448DECAF_LIB_PATH']?.trim() ?? '';
    if (explicitPath.isNotEmpty && File(explicitPath).existsSync()) {
      final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$dylibName');
      await File(explicitPath).copy(dst.path);
      output.dependencies.add(File(explicitPath).absolute.uri);
      addAsset(DynamicLoadingBundled(), dst.absolute.uri);
      return;
    }

    final explicitDir = Platform.environment['X448DECAF_LIB_DIR']?.trim() ?? '';
    if (explicitDir.isNotEmpty) {
      final candDylib = File('$explicitDir${Platform.pathSeparator}$dylibName');
      if (candDylib.existsSync() && !wantStatic) {
        final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$dylibName');
        await candDylib.copy(dst.path);
        output.dependencies.add(candDylib.absolute.uri);
        addAsset(DynamicLoadingBundled(), dst.absolute.uri);
        return;
      }
      final candStatic = File('$explicitDir${Platform.pathSeparator}$staticName');
      if (candStatic.existsSync() && pref != LinkModePreference.dynamic) {
        final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$staticName');
        await candStatic.copy(dst.path);
        output.dependencies.add(candStatic.absolute.uri);
        addAsset(StaticLinking(), dst.absolute.uri);
        return;
      }
    }

    // 2. Precompiled zero-Zig binaries bundled in prebuilt/<variant-id>/.
    final pkgDir = Directory.fromUri(input.packageRoot).path;
    final prebuiltDir =
        '$pkgDir${Platform.pathSeparator}prebuilt${Platform.pathSeparator}${spec.variantId}';
    final prebuiltDylib = File('$prebuiltDir${Platform.pathSeparator}$dylibName');
    final prebuiltStatic = File('$prebuiltDir${Platform.pathSeparator}$staticName');

    if (wantStatic && prebuiltStatic.existsSync()) {
      final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$staticName');
      await prebuiltStatic.copy(dst.path);
      output.dependencies.add(prebuiltStatic.absolute.uri);
      addAsset(StaticLinking(), dst.absolute.uri);
      return;
    }
    if (prebuiltDylib.existsSync() && pref != LinkModePreference.static) {
      final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$dylibName');
      await prebuiltDylib.copy(dst.path);
      output.dependencies.add(prebuiltDylib.absolute.uri);
      addAsset(DynamicLoadingBundled(), dst.absolute.uri);
      return;
    }
    if (prebuiltStatic.existsSync()) {
      output.dependencies.add(prebuiltStatic.absolute.uri);
      if (pref != LinkModePreference.dynamic) {
        final dst = File('${sharedOutDir.path}${Platform.pathSeparator}$staticName');
        await prebuiltStatic.copy(dst.path);
        addAsset(StaticLinking(), dst.absolute.uri);
        return;
      }
      if (spec.isIosDevice) {
        final linkedUri = await _linkIosDylibFromStatic(
          code: code,
          staticArchive: prebuiltStatic,
          outDir: sharedOutDir,
          dylibName: dylibName,
        );
        addAsset(DynamicLoadingBundled(), linkedUri);
        return;
      }
    }

    // 3. On-demand Zig multi-module compilation (`src/c_api.zig` + `decaf448/src/root.zig`).
    final sources = _findZigSources(input.packageRoot);
    if (sources == null) {
      throw StateError(
        'x448decaf: missing prebuilt binary at $prebuiltDir and could not find '
        'src/c_api.zig + deps/decaf448/src/root.zig',
      );
    }

    final x448SrcDir = sources.cApiFile.parent;
    final decafSrcDir = sources.decafRootFile.parent;
    _addDirectorySourceDeps(output, x448SrcDir);
    _addDirectorySourceDeps(
      output,
      Directory('${x448SrcDir.parent.path}${Platform.pathSeparator}include'),
    );
    _addDirectorySourceDeps(output, decafSrcDir);
    _addDirectorySourceDeps(
      output,
      Directory('${decafSrcDir.parent.path}${Platform.pathSeparator}include'),
    );

    final zigBin = _findZigExecutable();
    final optimize =
        (Platform.environment['X448DECAF_ZIG_OPTIMIZE']?.trim().isNotEmpty ??
            false)
        ? Platform.environment['X448DECAF_ZIG_OPTIMIZE']!.trim()
        : 'ReleaseFast';

    final localCache = Directory(
      '${sharedOutDir.path}${Platform.pathSeparator}zig-local-cache',
    )..createSync(recursive: true);
    final globalCache = Directory(
      '${sharedOutDir.path}${Platform.pathSeparator}zig-global-cache',
    )..createSync(recursive: true);

    final buildStatic =
        wantStatic || (spec.isIosDevice && pref != LinkModePreference.dynamic);
    final emitStatic = buildStatic || spec.isIosDevice;
    final outName = emitStatic ? staticName : dylibName;
    final outFile = File(
      '${sharedOutDir.path}${Platform.pathSeparator}${spec.variantId}-$outName',
    );

    if (!outFile.existsSync()) {
      final zigArgs = <String>[
        'build-lib',
        emitStatic ? '-static' : '-dynamic',
        if (!spec.isIosDevice) '-fstrip',
        if (!emitStatic && spec.allowShlibUndefined) '-fallow-shlib-undefined',
        '-femit-bin=${outFile.path}',
        '--dep',
        'decaf448',
        '-target',
        spec.zigTriple,
        '-O$optimize',
        if (spec.usePic) '-fPIC',
        '-Mroot=${sources.cApiFile.path}',
        '-target',
        spec.zigTriple,
        '-O$optimize',
        if (spec.usePic) '-fPIC',
        '-Mdecaf448=${sources.decafRootFile.path}',
      ];

      final res = await Process.run(
        zigBin,
        zigArgs,
        environment: {
          ...Platform.environment,
          'ZIG_LOCAL_CACHE_DIR': localCache.path,
          'ZIG_GLOBAL_CACHE_DIR': globalCache.path,
        },
      );
      if (res.exitCode != 0) {
        throw StateError(
          'x448decaf: zig build-lib failed for ${spec.variantId} (${spec.zigTriple}, '
          'exit ${res.exitCode}):\n${res.stdout}\n${res.stderr}',
        );
      }
    }

    if (buildStatic) {
      final finalStatic = File(
        '${sharedOutDir.path}${Platform.pathSeparator}$staticName',
      );
      await outFile.copy(finalStatic.path);
      addAsset(StaticLinking(), finalStatic.absolute.uri);
    } else if (spec.isIosDevice) {
      final linkedUri = await _linkIosDylibFromStatic(
        code: code,
        staticArchive: outFile,
        outDir: sharedOutDir,
        dylibName: dylibName,
      );
      addAsset(DynamicLoadingBundled(), linkedUri);
    } else {
      final finalDylib = File(
        '${sharedOutDir.path}${Platform.pathSeparator}$dylibName',
      );
      await outFile.copy(finalDylib.path);
      addAsset(DynamicLoadingBundled(), finalDylib.absolute.uri);
    }
  });
}
