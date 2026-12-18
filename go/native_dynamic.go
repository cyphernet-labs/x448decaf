//go:build !x448decaf_static

package x448decaf

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/zig/decaf448_include -I${SRCDIR}/include
#cgo linux LDFLAGS: -ldl

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "x448decaf.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static void *x448decaf_dlopen(const char *path, const char **err_out) {
    HMODULE h = LoadLibraryA(path);
    if (!h && err_out) {
        *err_out = "LoadLibraryA failed";
    }
    return (void *)h;
}

static void *x448decaf_dlsym(void *handle, const char *sym) {
    return (void *)GetProcAddress((HMODULE)handle, sym);
}
#else
#include <dlfcn.h>

static void *x448decaf_dlopen(const char *path, const char **err_out) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h && err_out) {
        *err_out = dlerror();
    }
    return h;
}

static void *x448decaf_dlsym(void *handle, const char *sym) {
    return dlsym(handle, sym);
}
#endif

typedef struct {
    int (*exchange)(
        x448decaf_shared_key_t *,
        const decaf448_seckey_t *,
        const decaf448_pubkey_t *,
        const uint8_t *,
        size_t
    );
    int (*derive_key)(
        uint8_t *,
        size_t,
        const decaf448_seckey_t *,
        const decaf448_pubkey_t *,
        const uint8_t *,
        size_t
    );
    void (*zeroize)(void *, size_t);
} x448decaf_dispatch_t;

static x448decaf_dispatch_t g_x448decaf_fn;

#define X448_BIND_SYM(field, name) do { \
    void *p = x448decaf_dlsym(handle, name); \
    if (!p) { \
        if (missing_out) *missing_out = name; \
        return -1; \
    } \
    g_x448decaf_fn.field = p; \
} while (0)

static int x448decaf_bind_all(void *handle, const char **missing_out) {
    X448_BIND_SYM(exchange, "x448decaf_exchange");
    X448_BIND_SYM(derive_key, "x448decaf_derive_key");
    X448_BIND_SYM(zeroize, "x448decaf_zeroize");
    return 0;
}

static int c_x448_exchange(
    void *out,
    const void *sk,
    const void *peer_pk,
    const void *context,
    size_t context_len
) {
    return g_x448decaf_fn.exchange(
        (x448decaf_shared_key_t *)out,
        (const decaf448_seckey_t *)sk,
        (const decaf448_pubkey_t *)peer_pk,
        (const uint8_t *)context,
        context_len
    );
}

static int c_x448_derive_key(
    void *out,
    size_t out_len,
    const void *sk,
    const void *peer_pk,
    const void *context,
    size_t context_len
) {
    return g_x448decaf_fn.derive_key(
        (uint8_t *)out,
        out_len,
        (const decaf448_seckey_t *)sk,
        (const decaf448_pubkey_t *)peer_pk,
        (const uint8_t *)context,
        context_len
    );
}

static void c_x448_zeroize(void *ptr, size_t len) {
    g_x448decaf_fn.zeroize(ptr, len);
}

#define X448_ALIGNOF(T) offsetof(struct { char c; T x; }, x)

static size_t c_sizeof_seckey(void)     { return sizeof(decaf448_seckey_t); }
static size_t c_alignof_seckey(void)    { return X448_ALIGNOF(decaf448_seckey_t); }
static size_t c_sizeof_pubkey(void)     { return sizeof(decaf448_pubkey_t); }
static size_t c_alignof_pubkey(void)    { return X448_ALIGNOF(decaf448_pubkey_t); }
static size_t c_sizeof_shared_key(void) { return sizeof(x448decaf_shared_key_t); }
static size_t c_alignof_shared_key(void){ return X448_ALIGNOF(x448decaf_shared_key_t); }
*/
import "C"

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unsafe"
)

func openSharedLibrary(path string) (uintptr, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var cErr *C.char
	handle := C.x448decaf_dlopen(cPath, &cErr)
	if handle == nil {
		msg := "unknown dlopen error"
		if cErr != nil {
			msg = C.GoString(cErr)
		}
		return 0, fmt.Errorf("x448decaf: failed to load native library %q: %s", path, msg)
	}
	return uintptr(handle), nil
}

type zigModuleSources struct {
	cApiZig      string
	x448SrcDir   string
	x448IncDir   string
	decafRootZig string
	decafSrcDir  string
	decafIncDir  string
}

func resolveZigSources(pkgDir string) (zigModuleSources, error) {
	type candPair struct {
		cApi      string
		decafRoot string
		x448Inc   string
		decafInc  string
	}
	var pairs []candPair
	if pkgDir != "" {
		pairs = append(
			pairs,
			candPair{
				cApi:      filepath.Join(pkgDir, "zig", "src", "c_api.zig"),
				decafRoot: filepath.Join(pkgDir, "zig", "decaf448_src", "root.zig"),
				x448Inc:   filepath.Join(pkgDir, "zig", "include"),
				decafInc:  filepath.Join(pkgDir, "zig", "decaf448_include"),
			},
			candPair{
				cApi:      filepath.Join(pkgDir, "..", "src", "c_api.zig"),
				decafRoot: filepath.Join(pkgDir, "..", "deps", "decaf448", "src", "root.zig"),
				x448Inc:   filepath.Join(pkgDir, "..", "include"),
				decafInc:  filepath.Join(pkgDir, "..", "deps", "decaf448", "include"),
			},
		)
	}
	pairs = append(
		pairs,
		candPair{
			cApi:      filepath.Join("zig", "src", "c_api.zig"),
			decafRoot: filepath.Join("zig", "decaf448_src", "root.zig"),
			x448Inc:   filepath.Join("zig", "include"),
			decafInc:  filepath.Join("zig", "decaf448_include"),
		},
		candPair{
			cApi:      filepath.Join("go", "zig", "src", "c_api.zig"),
			decafRoot: filepath.Join("go", "zig", "decaf448_src", "root.zig"),
			x448Inc:   filepath.Join("go", "zig", "include"),
			decafInc:  filepath.Join("go", "zig", "decaf448_include"),
		},
		candPair{
			cApi:      filepath.Join("src", "c_api.zig"),
			decafRoot: filepath.Join("deps", "decaf448", "src", "root.zig"),
			x448Inc:   "include",
			decafInc:  filepath.Join("deps", "decaf448", "include"),
		},
		candPair{
			cApi:      filepath.Join("..", "src", "c_api.zig"),
			decafRoot: filepath.Join("..", "deps", "decaf448", "src", "root.zig"),
			x448Inc:   filepath.Join("..", "include"),
			decafInc:  filepath.Join("..", "deps", "decaf448", "include"),
		},
	)

	for _, p := range pairs {
		realCApi, err1 := filepath.EvalSymlinks(p.cApi)
		realDecaf, err2 := filepath.EvalSymlinks(p.decafRoot)
		if err1 != nil || err2 != nil {
			continue
		}
		info1, st1 := os.Stat(realCApi)
		info2, st2 := os.Stat(realDecaf)
		if st1 != nil || st2 != nil || info1.IsDir() || info2.IsDir() {
			continue
		}
		absCApi, err1 := filepath.Abs(realCApi)
		absDecaf, err2 := filepath.Abs(realDecaf)
		if err1 != nil || err2 != nil {
			continue
		}
		return zigModuleSources{
			cApiZig:      absCApi,
			x448SrcDir:   filepath.Dir(absCApi),
			x448IncDir:   p.x448Inc,
			decafRootZig: absDecaf,
			decafSrcDir:  filepath.Dir(absDecaf),
			decafIncDir:  p.decafInc,
		}, nil
	}

	return zigModuleSources{}, fmt.Errorf(
		"x448decaf: could not locate prebuilt shared library or Zig sources (`src/c_api.zig` + `decaf448/src/root.zig`); set X448DECAF_LIB_DIR or run ./go/scripts/package.sh",
	)
}

func findZigExecutable() (string, error) {
	if envZig := strings.TrimSpace(os.Getenv("ZIG")); envZig != "" {
		if info, err := os.Stat(envZig); err == nil && !info.IsDir() {
			return envZig, nil
		}
	}
	if p, err := exec.LookPath("zig"); err == nil {
		return p, nil
	}
	exe := "zig"
	if runtime.GOOS == "windows" {
		exe = "zig.exe"
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
		cand := filepath.Join(dir, exe)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("x448decaf: failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
}

func sourceFingerprint(dirs ...string) string {
	var parts []string
	for _, d := range dirs {
		if d == "" {
			continue
		}
		realDir, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(realDir)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".zig") || strings.HasSuffix(e.Name(), ".h")) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			info, err := os.Stat(filepath.Join(realDir, name))
			if err == nil {
				parts = append(parts, fmt.Sprintf("%s:%d:%d", name, info.Size(), info.ModTime().UnixNano()))
			}
		}
	}
	return strings.Join(parts, "|")
}

func fnv1a64Hex(s string) string {
	var hash uint64 = 0xcbf29ce484222325
	const prime uint64 = 0x100000001b3
	for i := 0; i < len(s); i++ {
		hash ^= uint64(s[i])
		hash *= prime
	}
	return fmt.Sprintf("%016x", hash)
}

func loadX448NativeLibrary(pkgDir, cwd string) (uintptr, error) {
	plat, err := DetectPlatform()
	if err != nil {
		return 0, err
	}
	libFilename := plat.SharedLibName("x448decaf")

	if rawPath := strings.TrimSpace(os.Getenv("X448DECAF_LIB_PATH")); rawPath != "" {
		if info, statErr := os.Stat(rawPath); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(rawPath)
			if err != nil {
				return 0, err
			}
			return openSharedLibrary(abs)
		}
	}

	if rawDir := strings.TrimSpace(os.Getenv("X448DECAF_LIB_DIR")); rawDir != "" {
		cand := filepath.Join(rawDir, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return openSharedLibrary(abs)
		}
	}

	for _, dir := range []string{pkgDir, cwd} {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, "prebuilt", plat.TargetID, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return openSharedLibrary(abs)
		}
	}

	srcs, err := resolveZigSources(pkgDir)
	if err != nil {
		return 0, err
	}
	zigBin, err := findZigExecutable()
	if err != nil {
		return 0, err
	}
	optimize := strings.TrimSpace(os.Getenv("X448DECAF_ZIG_OPTIMIZE"))
	if optimize == "" {
		optimize = "ReleaseFast"
	}

	fp := sourceFingerprint(srcs.x448SrcDir, srcs.x448IncDir, srcs.decafSrcDir, srcs.decafIncDir)
	hash := fnv1a64Hex(fmt.Sprintf("x448decaf-go-0.2.0|%s|%s|%s", plat.ZigTriple, optimize, fp))
	cacheDir := filepath.Join(os.TempDir(), fmt.Sprintf("x448decaf-go-%s", hash))
	outLib := filepath.Join(cacheDir, libFilename)

	if info, statErr := os.Stat(outLib); statErr != nil || info.IsDir() {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return 0, err
		}
		localCache := filepath.Join(cacheDir, "zig-local-cache")
		globalCache := filepath.Join(cacheDir, "zig-global-cache")
		_ = os.MkdirAll(localCache, 0o755)
		_ = os.MkdirAll(globalCache, 0o755)

		tmpLib := filepath.Join(cacheDir, fmt.Sprintf("%s.%d.tmp", libFilename, os.Getpid()))
		args := []string{
			"build-lib",
			"-dynamic",
			"-fstrip",
			"-femit-bin=" + tmpLib,
			"--dep", "decaf448",
			"-target", plat.ZigTriple,
			"-O" + optimize,
		}
		if plat.UsePIC {
			args = append(args, "-fPIC")
		}
		args = append(
			args,
			"-Mroot="+srcs.cApiZig,
			"-target", plat.ZigTriple,
			"-O"+optimize,
		)
		if plat.UsePIC {
			args = append(args, "-fPIC")
		}
		args = append(args, "-Mdecaf448="+srcs.decafRootZig)

		cmd := exec.Command(zigBin, args...)
		cmd.Env = append(
			os.Environ(),
			"ZIG_LOCAL_CACHE_DIR="+localCache,
			"ZIG_GLOBAL_CACHE_DIR="+globalCache,
		)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			_ = os.Remove(tmpLib)
			return 0, fmt.Errorf("x448decaf: zig build-lib failed (%s): %v\n%s", plat.ZigTriple, runErr, string(out))
		}
		if err := os.Rename(tmpLib, outLib); err != nil {
			_ = os.Remove(tmpLib)
			return 0, err
		}
	}

	return openSharedLibrary(outLib)
}

var (
	initOnce   sync.Once
	initHandle uintptr
	initErr    error
)

func ensureNativeLoaded() {
	initOnce.Do(func() {
		var pkgDir string
		if _, file, _, ok := runtime.Caller(0); ok {
			pkgDir = filepath.Dir(file)
		}
		cwd, _ := os.Getwd()

		h, err := loadX448NativeLibrary(pkgDir, cwd)
		if err != nil {
			initErr = err
			return
		}

		var missing *C.char
		//nolint:govet // h is an opaque native library handle returned by dlopen/LoadLibraryA.
		rc := C.x448decaf_bind_all(*(*unsafe.Pointer)(unsafe.Pointer(&h)), &missing)
		if rc != 0 {
			sym := "<unknown>"
			if missing != nil {
				sym = C.GoString(missing)
			}
			initErr = fmt.Errorf("x448decaf: native library missing required C ABI symbol %q", sym)
			return
		}
		initHandle = h
	})
	if initErr != nil {
		panic(initErr)
	}
}

// NativeHandle returns the loaded libx448decaf shared library handle (or 0 in static builds).
func NativeHandle() uintptr {
	ensureNativeLoaded()
	return initHandle
}

func cCalloc(size uintptr) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		panic("x448decaf: out of native memory in calloc")
	}
	return ptr
}

func cFree(ptr unsafe.Pointer) {
	if ptr != nil {
		C.free(ptr)
	}
}

func rawStructLayouts() [3]struct{ size, align int } {
	return [3]struct{ size, align int }{
		{int(C.c_sizeof_seckey()), int(C.c_alignof_seckey())},
		{int(C.c_sizeof_pubkey()), int(C.c_alignof_pubkey())},
		{int(C.c_sizeof_shared_key()), int(C.c_alignof_shared_key())},
	}
}

func rawExchange(out, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	ensureNativeLoaded()
	return int(C.c_x448_exchange(out, sk, peerPk, context, C.size_t(contextLen)))
}

func rawDeriveKey(out unsafe.Pointer, outLen uintptr, sk, peerPk, context unsafe.Pointer, contextLen uintptr) int {
	ensureNativeLoaded()
	return int(C.c_x448_derive_key(out, C.size_t(outLen), sk, peerPk, context, C.size_t(contextLen)))
}

func rawZeroize(ptr unsafe.Pointer, n uintptr) {
	ensureNativeLoaded()
	C.c_x448_zeroize(ptr, C.size_t(n))
}
