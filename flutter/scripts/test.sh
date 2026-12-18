#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

detect_dart() {
    if [[ -n "${DART:-}" && -x "${DART}" ]]; then
        echo "${DART}"
        return 0
    fi
    if command -v dart >/dev/null 2>&1; then
        command -v dart
        return 0
    fi
    if command -v flutter >/dev/null 2>&1; then
        local flutter_bin
        flutter_bin="$(command -v flutter)"
        local cand
        cand="$(cd "$(dirname "${flutter_bin}")" && pwd)/cache/dart-sdk/bin/dart"
        if [[ -x "${cand}" ]]; then
            echo "${cand}"
            return 0
        fi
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
    echo "ERROR: 'dart' or 'flutter' SDK not found on PATH (install Flutter 3.38+ / Dart 3.10+ or set DART=/path/to/dart)." >&2
    exit 1
}

DART_BIN="$(detect_dart)"
export PATH="$(dirname "${DART_BIN}"):/opt/homebrew/bin:/usr/local/bin:${PATH}"

cd "${FLUTTER_DIR}"
echo "==> Resolving Dart dependencies ($( "${DART_BIN}" --version 2>&1 ))..."
"${DART_BIN}" pub get

echo "==> Running dart analyze..."
"${DART_BIN}" analyze --fatal-infos

echo "==> Running X448-Decaf Dart & Flutter FFI tests..."
"${DART_BIN}" test
