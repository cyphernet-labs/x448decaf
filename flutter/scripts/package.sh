#!/usr/bin/env bash
# Cross-compile zero-libc `libx448decaf` binaries across all 12 Flutter/Dart
# platforms (Android, iOS, macOS, Linux, Windows) via Zig and stage a symlink-free
# `pub.dev` package that requires zero Zig installation on consumer machines.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/.." && pwd)"

ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${X448DECAF_ZIG_OPTIMIZE:-ReleaseFast}"
VERSION="0.2.0"
HOST_ONLY=0
SKIP_VERIFY=0
OUT_DIR="${FLUTTER_DIR}/dist/x448decaf"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out-dir|-o)
            OUT_DIR="$2"
            shift 2
            ;;
        --host-only)
            HOST_ONLY=1
            shift
            ;;
        --skip-verify)
            SKIP_VERIFY=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./flutter/scripts/package.sh [options]

Options:
  --version <ver>   Package version to stamp in pubspec.yaml (default: 0.2.0)
  --out-dir <dir>   Output directory for staged pub.dev package (default: flutter/dist/x448decaf)
  --host-only       Only compile the host target binary (fast local verification)
  --skip-verify     Skip running ZIG=/nonexistent `dart analyze` + `dart test`
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v "${ZIG_BIN}" >/dev/null 2>&1; then
    echo "error: '${ZIG_BIN}' not found on PATH (set ZIG=/path/to/zig)" >&2
    exit 1
fi

detect_dart() {
    if [[ -n "${DART:-}" && -x "${DART}" ]]; then
        echo "${DART}"
        return 0
    fi
    if command -v dart >/dev/null 2>&1; then
        command -v dart
        return 0
    fi
    local cand
    for cand in \
        "/opt/homebrew/bin/dart" \
        "/usr/local/bin/dart" \
        "${HOME}/development/flutter/bin/cache/dart-sdk/bin/dart" \
        "${HOME}/flutter/bin/cache/dart-sdk/bin/dart" \
        "${HOME}/fvm/default/bin/cache/dart-sdk/bin/dart"
    do
        if [[ -x "${cand}" ]]; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

C_API_ZIG="${REPO_ROOT}/src/c_api.zig"
DECAF_ROOT_ZIG="${REPO_ROOT}/deps/decaf448/src/root.zig"
if [[ ! -f "${C_API_ZIG}" || ! -f "${DECAF_ROOT_ZIG}" ]]; then
    echo "error: missing ${C_API_ZIG} or ${DECAF_ROOT_ZIG}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/x448decaf-flutter-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

export ZIG_LOCAL_CACHE_DIR="${WORK_DIR}/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="${WORK_DIR}/zig-global-cache"

# Format: "<variant-id>|<zig-triple>|<kind:dynamic|static>|<out-filename>|<use_pic>|<allow_undef>"
ALL_TARGETS=(
    "macos-arm64|aarch64-macos.14.0|dynamic|libx448decaf.dylib|1|0"
    "macos-x64|x86_64-macos.14.0|dynamic|libx448decaf.dylib|1|0"
    "ios-arm64|aarch64-ios.16.0-none|static|libx448decaf.a|1|0"
    "ios-arm64-simulator|aarch64-ios.16.0-simulator|dynamic|libx448decaf.dylib|1|1"
    "ios-x64-simulator|x86_64-ios.16.0-simulator|dynamic|libx448decaf.dylib|1|1"
    "android-arm64|aarch64-linux-android|dynamic|libx448decaf.so|1|0"
    "android-arm|arm-linux-androideabi|dynamic|libx448decaf.so|1|0"
    "android-x64|x86_64-linux-android|dynamic|libx448decaf.so|1|0"
    "linux-x64|x86_64-linux-gnu|dynamic|libx448decaf.so|1|0"
    "linux-arm64|aarch64-linux-gnu|dynamic|libx448decaf.so|1|0"
    "windows-x64|x86_64-windows-gnu|dynamic|x448decaf.dll|0|0"
    "windows-arm64|aarch64-windows-gnu|dynamic|x448decaf.dll|0|0"
)

if [[ "${HOST_ONLY}" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)              TARGETS=("macos-arm64|aarch64-macos.14.0|dynamic|libx448decaf.dylib|1|0") ;;
        Darwin-x86_64)             TARGETS=("macos-x64|x86_64-macos.14.0|dynamic|libx448decaf.dylib|1|0") ;;
        Linux-x86_64)              TARGETS=("linux-x64|x86_64-linux-gnu|dynamic|libx448decaf.so|1|0") ;;
        Linux-aarch64|Linux-arm64) TARGETS=("linux-arm64|aarch64-linux-gnu|dynamic|libx448decaf.so|1|0") ;;
        *)
            echo "error: unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/hook" "${OUT_DIR}/lib/src" "${OUT_DIR}/test"

# Emit a publish-clean pubspec.yaml without monorepo `dependency_overrides:`.
awk -v ver="${VERSION}" '
    /^dependency_overrides:/ { exit }
    /^version:/ { print "version: " ver; next }
    { print }
' "${FLUTTER_DIR}/pubspec.yaml" > "${OUT_DIR}/pubspec.yaml"

cp "${FLUTTER_DIR}/analysis_options.yaml" "${OUT_DIR}/analysis_options.yaml"
cp "${FLUTTER_DIR}/CHANGELOG.md" "${OUT_DIR}/CHANGELOG.md"
cp "${FLUTTER_DIR}/README.md" "${OUT_DIR}/README.md"
cp "${REPO_ROOT}/LICENSE" "${OUT_DIR}/LICENSE"
cp "${FLUTTER_DIR}/hook/build.dart" "${OUT_DIR}/hook/build.dart"
cp "${FLUTTER_DIR}/lib/x448decaf.dart" "${OUT_DIR}/lib/x448decaf.dart"
cp "${FLUTTER_DIR}"/lib/src/*.dart "${OUT_DIR}/lib/src/"
cp "${FLUTTER_DIR}"/test/*.dart "${OUT_DIR}/test/"

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r variant_id zig_triple lib_kind out_name use_pic allow_undef <<< "${entry}"
    echo "==> Building ${out_name} (${lib_kind}) for ${variant_id} (${zig_triple}, ${OPTIMIZE})..."

    variant_dir="${OUT_DIR}/prebuilt/${variant_id}"
    mkdir -p "${variant_dir}"

    extra_flags=()
    if [[ "${lib_kind}" == "static" ]]; then
        extra_flags+=(-static)
    else
        extra_flags+=(-dynamic -fstrip)
    fi
    if [[ "${allow_undef}" == "1" ]]; then
        extra_flags+=(-fallow-shlib-undefined)
    fi

    pic_flag=()
    if [[ "${use_pic}" == "1" ]]; then
        pic_flag=(-fPIC)
    fi

    "${ZIG_BIN}" build-lib \
        "${extra_flags[@]}" \
        "-femit-bin=${variant_dir}/${out_name}" \
        --dep decaf448 \
        -target "${zig_triple}" \
        "-O${OPTIMIZE}" \
        ${pic_flag[@]+"${pic_flag[@]}"} \
        "-Mroot=${C_API_ZIG}" \
        -target "${zig_triple}" \
        "-O${OPTIMIZE}" \
        ${pic_flag[@]+"${pic_flag[@]}"} \
        "-Mdecaf448=${DECAF_ROOT_ZIG}"

    rm -f "${variant_dir}"/*.o "${variant_dir}"/*.a.o "${variant_dir}"/*.lib "${variant_dir}"/*.pdb
done

echo "==> Staged standalone pub.dev package at: ${OUT_DIR} (version ${VERSION})"

if [[ "${SKIP_VERIFY}" -eq 0 ]] && DART_BIN="$(detect_dart)"; then
    echo "==> Verifying staged package with ZIG=/nonexistent..."
    DECAF_PKG_SCRIPT="${REPO_ROOT}/deps/decaf448/flutter/scripts/package.sh"
    DECAF_STAGE="${WORK_DIR}/decaf448-flutter"
    VERIFY_DIR="${WORK_DIR}/pub-verify"

    ZIG="${ZIG_BIN}" "${DECAF_PKG_SCRIPT}" --version "${VERSION}" --host-only --skip-verify --out-dir "${DECAF_STAGE}"
    cp -R "${OUT_DIR}" "${VERIFY_DIR}"
    cat >> "${VERIFY_DIR}/pubspec.yaml" <<EOF

dependency_overrides:
  decaf448:
    path: ${DECAF_STAGE}
EOF
    (
        cd "${VERIFY_DIR}"
        ZIG=/nonexistent \
            DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" \
            X448DECAF_LIB_DIR="" X448DECAF_LIB_PATH="" \
            "${DART_BIN}" pub get
        ZIG=/nonexistent \
            DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" \
            X448DECAF_LIB_DIR="" X448DECAF_LIB_PATH="" \
            "${DART_BIN}" analyze --fatal-infos
        ZIG=/nonexistent \
            DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" \
            X448DECAF_LIB_DIR="" X448DECAF_LIB_PATH="" \
            "${DART_BIN}" test
    )
fi

echo "==> Done! Ready to publish '${OUT_DIR}' with 'dart pub publish' (version ${VERSION})."
