package io.cyphernet.x448decaf

import io.cyphernet.decaf448.Decaf448Native
import java.io.File
import java.lang.foreign.Arena
import java.lang.foreign.Linker
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

/**
 * Cross-platform native shared library loader and Panama `Linker` helpers for `libx448decaf`.
 *
 * Reuses [Decaf448Native.platform], [Decaf448Native.linker], and [Decaf448Native.sizeTLayout],
 * and supports:
 * 1. `X448DECAF_LIB_PATH`
 * 2. `X448DECAF_LIB_DIR`
 * 3. Embedded JAR resource `/io/cyphernet/x448decaf/native/<platform>/<libFilename>`
 * 4. Cached on-demand multi-module `zig build-lib -dynamic` compiling both `x448decaf` (`-Mroot`)
 *    and `decaf448` (`-Mdecaf448`), fingerprinting both source/header trees.
 */
object X448DecafNative {
    private const val BASE_NAME = "x448decaf"
    private const val EXPLICIT_PATH_ENV = "X448DECAF_LIB_PATH"
    private const val EXPLICIT_DIR_ENV = "X448DECAF_LIB_DIR"
    private const val OPTIMIZE_ENV = "X448DECAF_ZIG_OPTIMIZE"
    private const val RESOURCE_ROOT = "/io/cyphernet/x448decaf/native"

    private data class ZigModuleTree(
        val cApiPath: Path,
        val x448IncludeDir: Path,
        val decafRootPath: Path,
        val decafIncludeDir: Path,
    )

    val platform: Decaf448Native.PlatformInfo
        get() = Decaf448Native.platform

    val linker: Linker = Decaf448Native.linker

    val sizeTLayout: ValueLayout = Decaf448Native.sizeTLayout

    private val libraryArena: Arena = Arena.global()

    val lookup: SymbolLookup by lazy { loadLibrary() }

    private fun loadLibrary(): SymbolLookup {
        val plat = platform
        val libFilename = plat.sharedLibName(BASE_NAME)

        System.getenv(EXPLICIT_PATH_ENV)?.takeIf { it.isNotBlank() }?.let { raw ->
            val p = Path.of(raw)
            if (Files.isRegularFile(p)) {
                return SymbolLookup.libraryLookup(p.toAbsolutePath(), libraryArena)
            }
        }

        System.getenv(EXPLICIT_DIR_ENV)?.takeIf { it.isNotBlank() }?.let { dir ->
            val candidate = Path.of(dir).resolve(libFilename)
            if (Files.isRegularFile(candidate)) {
                return SymbolLookup.libraryLookup(candidate.toAbsolutePath(), libraryArena)
            }
        }

        val resourcePath = "$RESOURCE_ROOT/${plat.resourceId}/$libFilename"
        X448DecafNative::class.java.getResourceAsStream(resourcePath)?.use { stream ->
            val tempDir = Files.createTempDirectory("$BASE_NAME-jni-")
            val extracted = tempDir.resolve(libFilename)
            Files.copy(stream, extracted, StandardCopyOption.REPLACE_EXISTING)
            extracted.toFile().deleteOnExit()
            tempDir.toFile().deleteOnExit()
            return SymbolLookup.libraryLookup(extracted, libraryArena)
        }

        val candidates = listOf(
            ZigModuleTree(
                cApiPath = Path.of("zig/src/c_api.zig"),
                x448IncludeDir = Path.of("zig/include"),
                decafRootPath = Path.of("zig/decaf448_src/root.zig"),
                decafIncludeDir = Path.of("zig/decaf448_include"),
            ),
            ZigModuleTree(
                cApiPath = Path.of("kotlin/zig/src/c_api.zig"),
                x448IncludeDir = Path.of("kotlin/zig/include"),
                decafRootPath = Path.of("kotlin/zig/decaf448_src/root.zig"),
                decafIncludeDir = Path.of("kotlin/zig/decaf448_include"),
            ),
            ZigModuleTree(
                cApiPath = Path.of("src/c_api.zig"),
                x448IncludeDir = Path.of("include"),
                decafRootPath = Path.of("deps/decaf448/src/root.zig"),
                decafIncludeDir = Path.of("deps/decaf448/include"),
            ),
            ZigModuleTree(
                cApiPath = Path.of("../src/c_api.zig"),
                x448IncludeDir = Path.of("../include"),
                decafRootPath = Path.of("../deps/decaf448/src/root.zig"),
                decafIncludeDir = Path.of("../deps/decaf448/include"),
            ),
        )

        val resolved = candidates.firstOrNull { tree ->
            Files.isRegularFile(tree.cApiPath.toAbsolutePath().normalize()) &&
                Files.isRegularFile(tree.decafRootPath.toAbsolutePath().normalize())
        } ?: error(
            "Could not find bundled $resourcePath on classpath or Zig sources for x448decaf + decaf448 " +
                "(set $EXPLICIT_DIR_ENV or bundle native resources)"
        )

        val realCApi = resolved.cApiPath.toAbsolutePath().normalize().toRealPath()
        val realDecafRoot = resolved.decafRootPath.toAbsolutePath().normalize().toRealPath()
        val zigBin = findZigExecutable()
        val optimize = normalizeZigOptimize(
            System.getenv(OPTIMIZE_ENV)?.takeIf { it.isNotBlank() } ?: "ReleaseFast"
        )
        val fingerprint = sourceFingerprint(
            listOf(
                "x448_src" to realCApi.parent,
                "x448_inc" to resolved.x448IncludeDir,
                "decaf_src" to realDecafRoot.parent,
                "decaf_inc" to resolved.decafIncludeDir,
            )
        )
        val hash = fnv1a64Hex("$BASE_NAME-kt-0.2.0|${plat.zigTriple}|$optimize|$fingerprint")
        val cacheDir = Path.of(System.getProperty("java.io.tmpdir")).resolve("$BASE_NAME-kotlin-$hash")
        val outLib = cacheDir.resolve(libFilename)

        if (!Files.isRegularFile(outLib)) {
            Files.createDirectories(cacheDir)
            val localCache = cacheDir.resolve("zig-local-cache").also { Files.createDirectories(it) }
            val globalCache = cacheDir.resolve("zig-global-cache").also { Files.createDirectories(it) }
            val tmpLib = cacheDir.resolve("$libFilename.${ProcessHandle.current().pid()}.tmp")
            val usePic = !plat.resourceId.startsWith("windows")

            val cmd = mutableListOf(
                zigBin,
                "build-lib",
                "-dynamic",
                "-fstrip",
                "-femit-bin=${tmpLib.toAbsolutePath()}",
                "--dep",
                "decaf448",
                "-target",
                plat.zigTriple,
                "-O$optimize",
            )
            if (usePic) {
                cmd.add("-fPIC")
            }
            cmd.add("-Mroot=${realCApi.toAbsolutePath()}")
            cmd.add("-target")
            cmd.add(plat.zigTriple)
            cmd.add("-O$optimize")
            cmd.add("-fstrip")
            if (usePic) {
                cmd.add("-fPIC")
            }
            cmd.add("-Mdecaf448=${realDecafRoot.toAbsolutePath()}")

            val pb = ProcessBuilder(cmd)
            pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.toAbsolutePath().toString()
            pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.toAbsolutePath().toString()
            pb.redirectErrorStream(true)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            val rc = proc.waitFor()
            check(rc == 0) {
                "zig build-lib failed for $BASE_NAME (${plat.zigTriple}, rc=$rc):\n$output"
            }
            Files.move(tmpLib, outLib, StandardCopyOption.REPLACE_EXISTING)
        }

        return SymbolLookup.libraryLookup(outLib, libraryArena)
    }

    private fun normalizeZigOptimize(raw: String): String = when (raw.trim()) {
        "fast" -> "ReleaseFast"
        "safe" -> "ReleaseSafe"
        "small" -> "ReleaseSmall"
        "debug" -> "Debug"
        else -> raw.trim()
    }

    private fun findZigExecutable(): String {
        System.getenv("ZIG")?.takeIf { it.isNotBlank() }?.let { explicit ->
            val f = File(explicit)
            if (f.canExecute()) return f.absolutePath
            error("Configured ZIG executable is not valid or not executable: $explicit")
        }
        val exe = if (platform.resourceId.startsWith("windows")) "zig.exe" else "zig"
        val dirs = (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() } +
            listOf("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
        for (dir in dirs) {
            val f = File(dir, exe)
            if (f.canExecute()) return f.absolutePath
        }
        error("Failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
    }

    private fun sourceFingerprint(labeledDirs: List<Pair<String, Path?>>): String {
        val entries = mutableListOf<String>()
        for ((label, dir) in labeledDirs) {
            if (dir == null) continue
            val normalized = dir.toAbsolutePath().normalize()
            if (!Files.isDirectory(normalized)) continue
            val realDir = normalized.toRealPath()
            Files.list(realDir).use { stream ->
                stream.sorted().forEach { p ->
                    val name = p.fileName.toString()
                    if ((name.endsWith(".zig") || name.endsWith(".h")) && Files.isRegularFile(p)) {
                        entries.add("$label/$name:${Files.size(p)}:${Files.getLastModifiedTime(p).toMillis()}")
                    }
                }
            }
        }
        return entries.joinToString("|")
    }

    private fun fnv1a64Hex(input: String): String {
        var hash = -0x340d631b7bdddcdbL // 0xcbf29ce484222325uL
        val prime = 0x100000001b3L
        for (b in input.encodeToByteArray()) {
            hash = hash xor (b.toLong() and 0xffL)
            hash *= prime
        }
        return java.lang.Long.toUnsignedString(hash, 16).padStart(16, '0')
    }
}
