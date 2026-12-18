import org.gradle.api.tasks.testing.Test
import java.io.File

plugins {
    kotlin("jvm") version "2.1.10"
    `java-library`
    `maven-publish`
    signing
}

group = providers.gradleProperty("mavenGroup").orElse("io.cyphernet").get()
version = providers.gradleProperty("mavenVersion").orElse("0.2.0").get()

repositories {
    mavenCentral()
}

dependencies {
    api("io.cyphernet:decaf448:0.2.0")
    testImplementation(kotlin("test"))
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(22))
    }
    withSourcesJar()
    withJavadocJar()
}

kotlin {
    jvmToolchain(22)
}

private data class ZigTargetSpec(
    val resourceId: String,
    val zigTriple: String,
    val libFilename: String,
    val usePic: Boolean,
)

private val allZigTargets = listOf(
    ZigTargetSpec("macos-aarch64", "aarch64-macos.14.0", "libx448decaf.dylib", usePic = true),
    ZigTargetSpec("macos-x86_64", "x86_64-macos.14.0", "libx448decaf.dylib", usePic = true),
    ZigTargetSpec("linux-x86_64", "x86_64-linux-gnu", "libx448decaf.so", usePic = true),
    ZigTargetSpec("linux-aarch64", "aarch64-linux-gnu", "libx448decaf.so", usePic = true),
    ZigTargetSpec("windows-x86_64", "x86_64-windows-gnu", "x448decaf.dll", usePic = false),
    ZigTargetSpec("windows-aarch64", "aarch64-windows-gnu", "x448decaf.dll", usePic = false),
)

private fun hostZigTarget(): ZigTargetSpec {
    val osName = System.getProperty("os.name").lowercase()
    val archName = System.getProperty("os.arch").lowercase()
    val osPart = when {
        osName.contains("mac") || osName.contains("darwin") -> "macos"
        osName.contains("linux") -> "linux"
        osName.contains("win") -> "windows"
        else -> error("Unsupported host OS: $osName")
    }
    val archPart = when (archName) {
        "aarch64", "arm64" -> "aarch64"
        "amd64", "x86_64" -> "x86_64"
        else -> error("Unsupported host CPU architecture: $archName")
    }
    val key = "$osPart-$archPart"
    return allZigTargets.first { it.resourceId == key }
}

private fun locateZig(): String {
    System.getenv("ZIG")?.takeIf { it.isNotBlank() && File(it).canExecute() }?.let { return it }
    val pathDirs = (System.getenv("PATH") ?: "").split(File.pathSeparator).filter { it.isNotBlank() }
    val exe = if (System.getProperty("os.name").lowercase().contains("win")) "zig.exe" else "zig"
    for (dir in pathDirs + listOf("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")) {
        val f = File(dir, exe)
        if (f.canExecute()) return f.absolutePath
    }
    error("Failed to locate `zig` executable (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
}

private fun resolveCApiSource(): File {
    val bundled = projectDir.resolve("zig/src/c_api.zig").canonicalFile
    if (bundled.isFile) return bundled
    val repo = projectDir.parentFile.resolve("src/c_api.zig").canonicalFile
    if (repo.isFile) return repo
    error("Unable to locate x448decaf src/c_api.zig")
}

private fun resolveDecaf448RootSource(): File {
    val bundled = projectDir.resolve("zig/decaf448_src/root.zig").canonicalFile
    if (bundled.isFile) return bundled
    val repo = projectDir.parentFile.resolve("deps/decaf448/src/root.zig").canonicalFile
    if (repo.isFile) return repo
    error("Unable to locate decaf448 src/root.zig")
}

private fun buildZigDynamicLib(
    zig: String,
    cApi: File,
    decafRoot: File,
    spec: ZigTargetSpec,
    optimize: String,
    outDir: File,
    localCache: File,
    globalCache: File,
) {
    outDir.mkdirs()
    val outBin = outDir.resolve(spec.libFilename)
    val cmd = mutableListOf(
        zig,
        "build-lib",
        "-dynamic",
        "-fstrip",
        "-femit-bin=${outBin.absolutePath}",
        "--dep",
        "decaf448",
        "-target",
        spec.zigTriple,
        "-O$optimize",
    )
    if (spec.usePic) {
        cmd.add("-fPIC")
    }
    cmd.add("-Mroot=${cApi.absolutePath}")
    cmd.add("-target")
    cmd.add(spec.zigTriple)
    cmd.add("-O$optimize")
    cmd.add("-fstrip")
    if (spec.usePic) {
        cmd.add("-fPIC")
    }
    cmd.add("-Mdecaf448=${decafRoot.absolutePath}")

    val pb = ProcessBuilder(cmd)
    pb.environment()["ZIG_LOCAL_CACHE_DIR"] = localCache.absolutePath
    pb.environment()["ZIG_GLOBAL_CACHE_DIR"] = globalCache.absolutePath
    pb.inheritIO()
    val rc = pb.start().waitFor()
    check(rc == 0) { "zig build-lib (${spec.resourceId}) failed with exit code $rc" }
    outDir.listFiles()?.filter { it.extension in setOf("lib", "pdb", "o") }?.forEach { it.delete() }
}

val generatedNativesDir = layout.buildDirectory.dir("generated/zig-natives")

val compileZigNative by tasks.registering {
    val optimize = System.getenv("X448DECAF_ZIG_OPTIMIZE") ?: "ReleaseFast"
    outputs.dir(generatedNativesDir)
    doLast {
        val zig = locateZig()
        val cApi = resolveCApiSource()
        val decafRoot = resolveDecaf448RootSource()
        val spec = hostZigTarget()
        val outDir = generatedNativesDir.get().asFile.resolve("io/cyphernet/x448decaf/native/${spec.resourceId}")
        val localCache = layout.buildDirectory.dir("tmp/zig-local-cache").get().asFile.apply { mkdirs() }
        val globalCache = layout.buildDirectory.dir("tmp/zig-global-cache").get().asFile.apply { mkdirs() }
        buildZigDynamicLib(zig, cApi, decafRoot, spec, optimize, outDir, localCache, globalCache)
    }
}

val compileAllZigNatives by tasks.registering {
    val optimize = System.getenv("X448DECAF_ZIG_OPTIMIZE") ?: "ReleaseFast"
    outputs.dir(generatedNativesDir)
    doLast {
        val zig = locateZig()
        val cApi = resolveCApiSource()
        val decafRoot = resolveDecaf448RootSource()
        val localCache = layout.buildDirectory.dir("tmp/zig-local-cache").get().asFile.apply { mkdirs() }
        val globalCache = layout.buildDirectory.dir("tmp/zig-global-cache").get().asFile.apply { mkdirs() }

        for (spec in allZigTargets) {
            val outDir = generatedNativesDir.get().asFile.resolve("io/cyphernet/x448decaf/native/${spec.resourceId}")
            buildZigDynamicLib(zig, cApi, decafRoot, spec, optimize, outDir, localCache, globalCache)
        }
    }
}

sourceSets {
    main {
        resources.srcDir(generatedNativesDir)
    }
}

tasks.named("processResources") {
    dependsOn(
        if (providers.gradleProperty("bundleAllNatives").isPresent) {
            compileAllZigNatives
        } else {
            compileZigNative
        }
    )
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "x448decaf"
            from(components["java"])
            pom {
                name.set("x448decaf")
                description.set(
                    "X448-Decaf (x448decaf-v1) prime-order Elliptic Curve Diffie-Hellman key exchange over RFC 9496 Decaf448 and SHAKE256 via Project Panama FFM."
                )
                url.set("https://github.com/cyphernet-labs/x448decaf")
                licenses {
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        id.set("dr-orlovsky")
                        name.set("Dr Maxim Orlovsky")
                        email.set("orlovsky@cyphernet.io")
                        organization.set("Cyphernet Labs")
                        organizationUrl.set("https://cyphernet.io")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/cyphernet-labs/x448decaf.git")
                    developerConnection.set("scm:git:ssh://git@github.com/cyphernet-labs/x448decaf.git")
                    url.set("https://github.com/cyphernet-labs/x448decaf")
                }
            }
        }
    }
}

signing {
    isRequired = providers.gradleProperty("signArtifacts").isPresent
    useGpgCmd()
    sign(publishing.publications["mavenJava"])
}
