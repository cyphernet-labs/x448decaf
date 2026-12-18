#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KOTLIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$KOTLIN_DIR/.." && pwd)"

GROUP_ID="${MAVEN_GROUP:-io.cyphernet}"
ARTIFACT_ID="x448decaf"
VERSION="${MAVEN_VERSION:-0.2.0}"
DECAF448_VERSION="${DECAF448_VERSION:-$VERSION}"
KOTLIN_STDLIB_VERSION="${KOTLIN_STDLIB_VERSION:-2.1.10}"
OUT_DIR="$KOTLIN_DIR/dist"
ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${X448DECAF_ZIG_OPTIMIZE:-ReleaseFast}"
GPG_SIGN="${GPG_SIGN:-0}"
GPG_KEY="${GPG_KEY:-}"
HOST_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --group)
            GROUP_ID="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            DECAF448_VERSION="${DECAF448_VERSION:-$2}"
            shift 2
            ;;
        --out|-o)
            OUT_DIR="$2"
            shift 2
            ;;
        --host-only)
            HOST_ONLY=1
            shift
            ;;
        --sign)
            GPG_SIGN="1"
            shift
            ;;
        --gpg-key)
            GPG_SIGN="1"
            GPG_KEY="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Usage: $0 [--group <groupId>] [--version <semver>] [--out <dir>] [--host-only] [--sign] [--gpg-key <keyId>]" >&2
            exit 1
            ;;
    esac
done

java_major_version() {
    local java_bin="$1"
    "$java_bin" -version 2>&1 | awk -F '[\".-]' '/version/ { print $2; exit }'
}

detect_java_home() {
    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
        local ver
        ver="$(java_major_version "$JAVA_HOME/bin/java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            echo "$JAVA_HOME"
            return 0
        fi
    fi

    local candidates=(
        "/Applications/IntelliJ IDEA.app/Contents/jbr/Contents/Home"
        "/Applications/IntelliJ IDEA CE.app/Contents/jbr/Contents/Home"
        "/Applications/RustRover.app/Contents/jbr/Contents/Home"
        "/Applications/CLion.app/Contents/jbr/Contents/Home"
        "/Applications/GoLand.app/Contents/jbr/Contents/Home"
        "/Applications/PyCharm.app/Contents/jbr/Contents/Home"
        "/Applications/PyCharm CE.app/Contents/jbr/Contents/Home"
        "/Applications/Android Studio.app/Contents/jbr/Contents/Home"
        "/Applications/Android Studio Preview.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/IntelliJ IDEA.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/RustRover.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/CLion.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/GoLand.app/Contents/jbr/Contents/Home"
        "$HOME/Applications/PyCharm.app/Contents/jbr/Contents/Home"
    )
    if command -v /usr/libexec/java_home >/dev/null 2>&1; then
        local mac_jh
        mac_jh="$(/usr/libexec/java_home -v 22+ 2>/dev/null || true)"
        if [[ -n "$mac_jh" ]]; then
            candidates=("$mac_jh" "${candidates[@]}")
        fi
    fi
    if command -v java >/dev/null 2>&1; then
        local path_java
        path_java="$(command -v java)"
        local ver
        ver="$(java_major_version "$path_java" || echo 0)"
        if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
            local resolved_home
            resolved_home="$("$path_java" -XshowSettings:properties -version 2>&1 | awk -F ' = ' '/java.home/ { print $2; exit }')"
            if [[ -n "$resolved_home" && -x "$resolved_home/bin/java" ]]; then
                echo "$resolved_home"
                return 0
            fi
        fi
    fi

    for cand in "${candidates[@]}"; do
        if [[ -x "$cand/bin/java" ]]; then
            local ver
            ver="$(java_major_version "$cand/bin/java" || echo 0)"
            if [[ "$ver" =~ ^[0-9]+$ ]] && (( ver >= 22 )); then
                echo "$cand"
                return 0
            fi
        fi
    done

    echo "ERROR: OpenJDK 22+ is required." >&2
    exit 1
}

detect_kotlinc() {
    if [[ -n "${KOTLINC:-}" && -x "$KOTLINC" ]]; then
        echo "$KOTLINC"
        return 0
    fi
    if command -v kotlinc >/dev/null 2>&1; then
        command -v kotlinc
        return 0
    fi
    local candidates=(
        "/opt/homebrew/bin/kotlinc"
        "/usr/local/bin/kotlinc"
        "/Applications/IntelliJ IDEA.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/IntelliJ IDEA CE.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/RustRover.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/CLion.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/GoLand.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/PyCharm.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/PyCharm CE.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
        "/Applications/Android Studio Preview.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
    )
    for cand in "${candidates[@]}"; do
        if [[ -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done

    echo "ERROR: kotlinc not found on PATH or standard installation paths." >&2
    exit 1
}

JAVA_HOME="$(detect_java_home)"
export JAVA_HOME
KOTLINC_BIN="$(detect_kotlinc)"

create_jar() {
    local out_jar="$1"
    local src_dir="$2"
    if [[ -x "$JAVA_HOME/bin/jar" ]]; then
        "$JAVA_HOME/bin/jar" --create --file "$out_jar" -C "$src_dir" .
    else
        mkdir -p "$src_dir/META-INF"
        if [[ ! -f "$src_dir/META-INF/MANIFEST.MF" ]]; then
            printf 'Manifest-Version: 1.0\r\nCreated-By: x448decaf-package-maven\r\n\r\n' > "$src_dir/META-INF/MANIFEST.MF"
        fi
        rm -f "$out_jar"
        (
            cd "$src_dir"
            zip -qr "$out_jar" META-INF/MANIFEST.MF .
        )
    fi
}

C_API_ZIG="$KOTLIN_DIR/zig/src/c_api.zig"
if [[ ! -f "$C_API_ZIG" ]]; then
    C_API_ZIG="$REPO_ROOT/src/c_api.zig"
fi
if [[ ! -f "$C_API_ZIG" ]]; then
    echo "ERROR: Missing $C_API_ZIG" >&2
    exit 1
fi

DECAF448_ROOT_ZIG="$KOTLIN_DIR/zig/decaf448_src/root.zig"
if [[ ! -f "$DECAF448_ROOT_ZIG" ]]; then
    DECAF448_ROOT_ZIG="$REPO_ROOT/deps/decaf448/src/root.zig"
fi
if [[ ! -f "$DECAF448_ROOT_ZIG" ]]; then
    echo "ERROR: Missing $DECAF448_ROOT_ZIG" >&2
    exit 1
fi

DECAF448_KT_DIR="$REPO_ROOT/deps/decaf448/kotlin/src/main/kotlin/io/cyphernet/decaf448"
if [[ ! -d "$DECAF448_KT_DIR" ]]; then
    echo "ERROR: Missing $DECAF448_KT_DIR" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/x448decaf-maven-pkg.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

export ZIG_LOCAL_CACHE_DIR="$WORK_DIR/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="$WORK_DIR/zig-global-cache"
mkdir -p "$ZIG_LOCAL_CACHE_DIR" "$ZIG_GLOBAL_CACHE_DIR"

CLASSES_DIR="$WORK_DIR/classes"
SOURCES_STAGE="$WORK_DIR/sources"
JAVADOC_STAGE="$WORK_DIR/javadoc"
mkdir -p "$CLASSES_DIR/META-INF" "$SOURCES_STAGE/META-INF" "$JAVADOC_STAGE/META-INF"

cp "$REPO_ROOT/LICENSE" "$CLASSES_DIR/META-INF/LICENSE"
cp "$REPO_ROOT/LICENSE" "$SOURCES_STAGE/META-INF/LICENSE"
cp "$REPO_ROOT/LICENSE" "$JAVADOC_STAGE/META-INF/LICENSE"

ALL_TARGETS=(
    "macos-aarch64|aarch64-macos.14.0|libx448decaf.dylib|1"
    "macos-x86_64|x86_64-macos.14.0|libx448decaf.dylib|1"
    "linux-x86_64|x86_64-linux-gnu|libx448decaf.so|1"
    "linux-aarch64|aarch64-linux-gnu|libx448decaf.so|1"
    "windows-x86_64|x86_64-windows-gnu|x448decaf.dll|0"
    "windows-aarch64|aarch64-windows-gnu|x448decaf.dll|0"
)

if [[ "$HOST_ONLY" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)              TARGETS=("macos-aarch64|aarch64-macos.14.0|libx448decaf.dylib|1") ;;
        Darwin-x86_64)             TARGETS=("macos-x86_64|x86_64-macos.14.0|libx448decaf.dylib|1") ;;
        Linux-x86_64)              TARGETS=("linux-x86_64|x86_64-linux-gnu|libx448decaf.so|1") ;;
        Linux-aarch64|Linux-arm64) TARGETS=("linux-aarch64|aarch64-linux-gnu|libx448decaf.so|1") ;;
        *)
            echo "ERROR: Unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r pdir ztarget lib_name use_pic <<< "$entry"
    echo "Cross-compiling native JVM resource: $pdir ($ztarget)..."
    res_dir="$CLASSES_DIR/io/cyphernet/x448decaf/native/$pdir"
    mkdir -p "$res_dir"

    pic_flag=()
    if [[ "$use_pic" == "1" ]]; then
        pic_flag=(-fPIC)
    fi

    "$ZIG_BIN" build-lib -dynamic -fstrip \
        "-femit-bin=$res_dir/$lib_name" \
        --dep decaf448 \
        -target "$ztarget" "-O$OPTIMIZE" ${pic_flag[@]+"${pic_flag[@]}"} \
        "-Mroot=$C_API_ZIG" \
        -target "$ztarget" "-O$OPTIMIZE" -fstrip ${pic_flag[@]+"${pic_flag[@]}"} \
        "-Mdecaf448=$DECAF448_ROOT_ZIG"
    rm -f "$res_dir"/*.lib "$res_dir"/*.pdb "$res_dir"/*.o
done

DECAF448_CP_JAR="$WORK_DIR/decaf448-cp.jar"
echo "Compiling dependency classpath ($GROUP_ID:decaf448:$DECAF448_VERSION)..."
"$KOTLINC_BIN" -Werror -jvm-target 22 -module-name decaf448 \
    "$DECAF448_KT_DIR"/*.kt \
    -d "$DECAF448_CP_JAR"

echo "Compiling Kotlin classes ($GROUP_ID:$ARTIFACT_ID:$VERSION)..."
"$KOTLINC_BIN" -Werror -jvm-target 22 -module-name "$ARTIFACT_ID" \
    -cp "$DECAF448_CP_JAR" \
    "$KOTLIN_DIR"/src/main/kotlin/io/cyphernet/x448decaf/*.kt \
    -d "$CLASSES_DIR"

mkdir -p "$SOURCES_STAGE/io/cyphernet/x448decaf"
cp "$KOTLIN_DIR"/src/main/kotlin/io/cyphernet/x448decaf/*.kt "$SOURCES_STAGE/io/cyphernet/x448decaf/"

cat > "$JAVADOC_STAGE/index.html" <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>$GROUP_ID:$ARTIFACT_ID $VERSION API Documentation</title>
</head>
<body>
  <h1>$ARTIFACT_ID ($GROUP_ID:$ARTIFACT_ID:$VERSION)</h1>
  <p>X448-Decaf (x448decaf-v1) prime-order Elliptic Curve Diffie-Hellman key exchange over RFC 9496 Decaf448 and SHAKE256 for Kotlin/JVM (Java 22+ Project Panama FFM).</p>
  <p>Source &amp; KDoc documentation: <a href="https://github.com/cyphernet-labs/x448decaf/tree/main/kotlin">https://github.com/cyphernet-labs/x448decaf/tree/main/kotlin</a></p>
</body>
</html>
EOF

rm -rf "$OUT_DIR"
GROUP_PATH="$(printf '%s' "$GROUP_ID" | tr '.' '/')"
MAVEN_STAGE="$OUT_DIR/staging/$GROUP_PATH/$ARTIFACT_ID/$VERSION"
mkdir -p "$MAVEN_STAGE"

BASE_NAME="$ARTIFACT_ID-$VERSION"
MAIN_JAR="$MAVEN_STAGE/$BASE_NAME.jar"
SOURCES_JAR="$MAVEN_STAGE/$BASE_NAME-sources.jar"
JAVADOC_JAR="$MAVEN_STAGE/$BASE_NAME-javadoc.jar"
POM_FILE="$MAVEN_STAGE/$BASE_NAME.pom"

create_jar "$MAIN_JAR" "$CLASSES_DIR"
create_jar "$SOURCES_JAR" "$SOURCES_STAGE"
create_jar "$JAVADOC_JAR" "$JAVADOC_STAGE"

cat > "$POM_FILE" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>$GROUP_ID</groupId>
  <artifactId>$ARTIFACT_ID</artifactId>
  <version>$VERSION</version>
  <packaging>jar</packaging>

  <name>$ARTIFACT_ID</name>
  <description>X448-Decaf (x448decaf-v1) prime-order Elliptic Curve Diffie-Hellman key exchange over RFC 9496 Decaf448 and SHAKE256 via Project Panama FFM.</description>
  <url>https://github.com/cyphernet-labs/x448decaf</url>

  <licenses>
    <license>
      <name>Apache-2.0</name>
      <url>https://www.apache.org/licenses/LICENSE-2.0.txt</url>
      <distribution>repo</distribution>
    </license>
  </licenses>

  <developers>
    <developer>
      <id>dr-orlovsky</id>
      <name>Dr Maxim Orlovsky</name>
      <email>orlovsky@cyphernet.io</email>
      <organization>Cyphernet Labs</organization>
      <organizationUrl>https://cyphernet.io</organizationUrl>
    </developer>
  </developers>

  <scm>
    <connection>scm:git:https://github.com/cyphernet-labs/x448decaf.git</connection>
    <developerConnection>scm:git:ssh://git@github.com/cyphernet-labs/x448decaf.git</developerConnection>
    <url>https://github.com/cyphernet-labs/x448decaf</url>
  </scm>

  <dependencies>
    <dependency>
      <groupId>$GROUP_ID</groupId>
      <artifactId>decaf448</artifactId>
      <version>$DECAF448_VERSION</version>
      <scope>compile</scope>
    </dependency>
    <dependency>
      <groupId>org.jetbrains.kotlin</groupId>
      <artifactId>kotlin-stdlib</artifactId>
      <version>$KOTLIN_STDLIB_VERSION</version>
      <scope>compile</scope>
    </dependency>
  </dependencies>
</project>
EOF

compute_checksums() {
    local file="$1"
    if command -v md5 >/dev/null 2>&1; then
        md5 -q "$file" | tr -d '\n' > "$file.md5"
    else
        md5sum "$file" | awk '{ printf "%s", $1 }' > "$file.md5"
    fi
    shasum -a 1 "$file" | awk '{ printf "%s", $1 }' > "$file.sha1"
    shasum -a 256 "$file" | awk '{ printf "%s", $1 }' > "$file.sha256"
    shasum -a 512 "$file" | awk '{ printf "%s", $1 }' > "$file.sha512"
}

for artifact in "$MAIN_JAR" "$SOURCES_JAR" "$JAVADOC_JAR" "$POM_FILE"; do
    compute_checksums "$artifact"
    if [[ "$GPG_SIGN" == "1" ]]; then
        gpg_args=(--batch --yes --armor --detach-sign)
        if [[ -n "$GPG_KEY" ]]; then
            gpg_args+=(--local-user "$GPG_KEY")
        fi
        gpg "${gpg_args[@]}" "$artifact"
    fi
done

BUNDLE_ZIP="$OUT_DIR/$BASE_NAME-central-bundle.zip"
(
    cd "$OUT_DIR/staging"
    zip -qr "$BUNDLE_ZIP" "$GROUP_PATH"
)

echo "Built Maven Central deployment bundle: $BUNDLE_ZIP"
