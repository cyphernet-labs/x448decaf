// swift-tools-version: 6.0

import Foundation
import PackageDescription

private func hostTarget(env: [String: String]) -> String {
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

private func fnv1a64Hex(_ s: String) -> String {
    var hash: UInt64 = 0xcbf2_9ce4_8422_2325
    for b in s.utf8 {
        hash ^= UInt64(b)
        hash &*= 0x0000_0100_0000_01b3
    }
    return String(hash, radix: 16)
}

private func packageIdentity(forURL urlString: String) -> String {
    let last = URL(string: urlString)?.lastPathComponent ?? "decaf448"
    if last.lowercased().hasSuffix(".git") {
        return String(last.dropLast(4)).lowercased()
    }
    return last.lowercased()
}

let env = ProcessInfo.processInfo.environment
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let artifactBundleRelPath = "Artifacts/_CX448Decaf.artifactbundle"
let hasArtifactBundle = FileManager.default.fileExists(
    atPath: packageDir
        .appendingPathComponent(artifactBundleRelPath)
        .appendingPathComponent("info.json")
        .path
)

let defaultLocalDecafRelPath = "zig/decaf448"
let hasLocalDecafSubmodule = FileManager.default.fileExists(
    atPath: packageDir
        .appendingPathComponent(defaultLocalDecafRelPath)
        .appendingPathComponent("Package.swift")
        .path
)

let packageDependencies: [Package.Dependency]
let decafPackageIdentity: String

if let customDecafPath = env["X448DECAF_DECAF448_SWIFTPM_PATH"], !customDecafPath.isEmpty {
    packageDependencies = [.package(path: customDecafPath)]
    decafPackageIdentity = URL(fileURLWithPath: customDecafPath).lastPathComponent.lowercased()
} else if hasLocalDecafSubmodule {
    packageDependencies = [.package(path: defaultLocalDecafRelPath)]
    decafPackageIdentity = "decaf448"
} else if let customDecafURL = env["X448DECAF_DECAF448_SWIFTPM_URL"], !customDecafURL.isEmpty {
    packageDependencies = [.package(url: customDecafURL, from: "0.2.0")]
    decafPackageIdentity = packageIdentity(forURL: customDecafURL)
} else {
    packageDependencies = [.package(id: "cyphernet.decaf448", from: "0.2.0")]
    decafPackageIdentity = "cyphernet.decaf448"
}

let decafProductDep: Target.Dependency = .product(name: "decaf448", package: decafPackageIdentity)

var targets: [Target] = []

if hasArtifactBundle {
    targets.append(
        .binaryTarget(
            name: "_CX448Decaf",
            path: artifactBundleRelPath
        )
    )
    targets.append(
        .target(
            name: "X448Decaf",
            dependencies: [decafProductDep, "_CX448Decaf"],
            path: "Sources/X448Decaf"
        )
    )
} else {
    let optimize = env["X448DECAF_ZIG_OPTIMIZE"] ?? "ReleaseFast"
    let targetTriple = hostTarget(env: env)
    let ffiPlugins: [Target.PluginUsage]
    let linkerFlags: [String]

    if let libDir = env["X448DECAF_LIB_DIR"], !libDir.isEmpty {
        linkerFlags = ["\(libDir)/libx448decaf.a"]
        ffiPlugins = []
    } else {
        let keyHash = fnv1a64Hex("x448decaf-0.2.0|\(optimize)|\(targetTriple)")
        let outLibDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("x448decaf-swift-\(keyHash)").path
        linkerFlags = ["\(outLibDir)/libx448decaf.a"]
        ffiPlugins = [.plugin(name: "X448DecafZigBuildPlugin")]
        targets.append(
            .plugin(
                name: "X448DecafZigBuildPlugin",
                capability: .buildTool(),
                path: "Plugins/ZigBuildPlugin"
            )
        )
    }

    targets.append(
        .target(
            name: "_CX448Decaf",
            path: "Sources/_CX448Decaf",
            publicHeadersPath: "include"
        )
    )
    targets.append(
        .target(
            name: "X448Decaf",
            dependencies: [decafProductDep, "_CX448Decaf"],
            path: "Sources/X448Decaf",
            linkerSettings: [.unsafeFlags(linkerFlags)],
            plugins: ffiPlugins
        )
    )
}

var testSwiftSettings: [SwiftSetting] = []
var testLinkerSettings: [LinkerSetting] = []
#if os(macOS)
if !hasArtifactBundle && !(env["DEVELOPER_DIR"] ?? "").contains("Xcode.app") {
    testSwiftSettings.append(.unsafeFlags([
        "-plugin-path",
        "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing",
    ]))
    testLinkerSettings.append(.unsafeFlags([
        "-Xlinker", "-rpath",
        "-Xlinker", "/Library/Developer/CommandLineTools/Library/Developer/Frameworks",
    ]))
}
#endif

targets.append(
    .testTarget(
        name: "X448DecafTests",
        dependencies: ["X448Decaf", "_CX448Decaf", decafProductDep],
        path: "Tests/X448DecafTests",
        swiftSettings: testSwiftSettings,
        linkerSettings: testLinkerSettings
    )
)

let package = Package(
    name: "x448decaf",
    platforms: [
        .macOS(.v14),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "x448decaf",
            targets: ["X448Decaf"]
        ),
    ],
    dependencies: packageDependencies,
    targets: targets
)
