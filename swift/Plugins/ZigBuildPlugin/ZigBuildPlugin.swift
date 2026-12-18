import Foundation
import PackagePlugin

@main
struct ZigBuildPlugin: BuildToolPlugin {
    private static func findZigPath(env: [String: String]) throws -> String {
        if let explicit = env["ZIG"], !explicit.isEmpty, FileManager.default.isExecutableFile(atPath: explicit) {
            return explicit
        }
        var searchDirs: [String] = []
        if let pathEnv = env["PATH"] {
            searchDirs.append(contentsOf: pathEnv.split(separator: ":").map(String.init))
        }
        searchDirs.append(contentsOf: ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"])
        for dir in searchDirs {
            let candidate = "\(dir)/zig"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        throw ZigPluginError.zigNotFound
    }

    private static func collectInputs(in directory: URL) -> [URL] {
        var files: [URL] = []
        let resolved = directory.resolvingSymlinksInPath()
        guard let enumerator = FileManager.default.enumerator(
            at: resolved,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        ) else {
            return files
        }
        for case let url as URL in enumerator {
            if url.pathExtension == "zig" || url.pathExtension == "h" {
                files.append(url)
            }
        }
        files.sort { $0.path < $1.path }
        return files
    }

    private static func hostTarget(env: [String: String]) -> String {
        if let explicit = env["X448DECAF_ZIG_TARGET"], !explicit.isEmpty {
            return explicit
        }
        #if os(macOS)
        #if arch(arm64)
        return "aarch64-macos.14.0"
        #elseif arch(x86_64)
        return "x86_64-macos.14.0"
        #else
        return ""
        #endif
        #else
        return ""
        #endif
    }

    private static func fnv1a64Hex(_ s: String) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for b in s.utf8 {
            hash ^= UInt64(b)
            hash &*= 0x0000_0100_0000_01b3
        }
        return String(hash, radix: 16)
    }

    func createBuildCommands(context: PluginContext, target: Target) throws -> [Command] {
        let env = ProcessInfo.processInfo.environment
        let zigPath = try Self.findZigPath(env: env)
        let optimize = env["X448DECAF_ZIG_OPTIMIZE"] ?? "ReleaseFast"
        let targetTriple = Self.hostTarget(env: env)

        let pkgDir = context.package.directoryURL
        let bundledZigDir = pkgDir.appendingPathComponent("zig")
        let repoRoot = pkgDir.deletingLastPathComponent()

        let x448Src: URL
        let x448Include: URL
        let decafSrc: URL
        let decafInclude: URL

        let bundledCApi = bundledZigDir.appendingPathComponent("src/c_api.zig").resolvingSymlinksInPath()
        let bundledDecafRoot = bundledZigDir.appendingPathComponent("decaf448_src/root.zig").resolvingSymlinksInPath()
        if FileManager.default.fileExists(atPath: bundledCApi.path),
           FileManager.default.fileExists(atPath: bundledDecafRoot.path)
        {
            x448Src = bundledZigDir.appendingPathComponent("src").resolvingSymlinksInPath()
            x448Include = bundledZigDir.appendingPathComponent("include").resolvingSymlinksInPath()
            decafSrc = bundledZigDir.appendingPathComponent("decaf448_src").resolvingSymlinksInPath()
            decafInclude = bundledZigDir.appendingPathComponent("decaf448_include").resolvingSymlinksInPath()
        } else {
            x448Src = repoRoot.appendingPathComponent("src")
            x448Include = repoRoot.appendingPathComponent("include")
            decafSrc = repoRoot.appendingPathComponent("deps/decaf448/src")
            decafInclude = repoRoot.appendingPathComponent("deps/decaf448/include")
        }

        let x448CApi = x448Src.appendingPathComponent("c_api.zig")
        let decafRootZig = decafSrc.appendingPathComponent("root.zig")

        let keyHash = Self.fnv1a64Hex("x448decaf-0.2.0|\(optimize)|\(targetTriple)")
        let outLibDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("x448decaf-swift-\(keyHash)").path

        let workDir = context.pluginWorkDirectoryURL
        let stampSwift = workDir.appendingPathComponent("_ZigBuildStamp.swift")
        let localCache = workDir.appendingPathComponent("zig-local-cache").path
        let globalCache = workDir.appendingPathComponent("zig-global-cache").path

        let inputs = Self.collectInputs(in: x448Src)
            + Self.collectInputs(in: x448Include)
            + Self.collectInputs(in: decafSrc)
            + Self.collectInputs(in: decafInclude)

        let inlineScript = """
        out_dir="$1"
        shift
        mkdir -p "$out_dir" "$1" "$2"
        export ZIG_LOCAL_CACHE_DIR="$1"
        export ZIG_GLOBAL_CACHE_DIR="$2"
        if [ -n "$5" ]; then
            "$3" build-lib -static "-femit-bin=$out_dir/libx448decaf.a" --dep decaf448 -target "$5" "-O$4" -fPIC "-Mroot=$6" -target "$5" "-O$4" -fPIC "-Mdecaf448=$7"
        else
            "$3" build-lib -static "-femit-bin=$out_dir/libx448decaf.a" --dep decaf448 "-O$4" -fPIC "-Mroot=$6" "-O$4" -fPIC "-Mdecaf448=$7"
        fi
        rm -f "$out_dir"/*.o "$out_dir"/*.a.o
        printf '%s\\n' 'internal enum _X448DecafZigBuildStamp {}' > "$8"
        """

        return [
            .buildCommand(
                displayName: "Compile freestanding libx448decaf.a via Zig (\(optimize))",
                executable: URL(fileURLWithPath: "/bin/sh"),
                arguments: [
                    "-eu",
                    "-c",
                    inlineScript,
                    "zig-build",
                    outLibDir,
                    localCache,
                    globalCache,
                    zigPath,
                    optimize,
                    targetTriple,
                    x448CApi.path,
                    decafRootZig.path,
                    stampSwift.path,
                ],
                inputFiles: inputs,
                outputFiles: [stampSwift]
            ),
        ]
    }
}

enum ZigPluginError: Error, CustomStringConvertible {
    case zigNotFound

    var description: String {
        "Failed to locate `zig` executable (install Zig 0.17.1+, set `ZIG=/path/to/zig`, or set `X448DECAF_LIB_DIR`)"
    }
}
