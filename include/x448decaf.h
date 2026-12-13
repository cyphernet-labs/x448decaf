/*
 * X448-Decaf (`x448decaf-v1`) prime-order Elliptic Curve Diffie-Hellman C API.
 *
 * Freestanding C99/C11/C++ header requiring only <stddef.h>, <stdint.h>, and
 * "decaf448.h" on the include path (`zig build` installs both `x448decaf.h`
 * and `decaf448.h` together under `zig-out/include/`). The library has no
 * libc runtime dependency, issues no OS syscalls, performs no dynamic memory
 * allocation, and emits no `u128` software-emulation calls; freestanding and
 * bare-metal targets require only standard compiler-rt/libgcc memory and shift
 * helpers (`memcpy`, `memset`, and on 32-bit targets in `ReleaseSmall`, 64-bit
 * shift helpers such as `__ashldi3`/`__lshrdi3`).
 *
 * Protocol Specification (`x448decaf-v1`):
 * - Key types: Reuses canonical 56-byte `decaf448_seckey_t` (scalar x in
 *   [1, l - 1]) and `decaf448_pubkey_t` (non-identity RFC 9496 Decaf448
 *   encoding Q != I) from `decaf448.h`, preserving full compatibility with
 *   `decaf448` key derivation and homomorphic additive key tweaking.
 * - Diffie-Hellman step: Derives local public key pk_self = x * G and
 *   computes the shared point S = x * Q in constant time. Rejects invalid
 *   secret keys, invalid or identity public keys, and an identity shared
 *   secret point.
 * - Symmetric transcript ordering: Sorts (pk_self, peer_pk) lexicographically
 *   by unsigned byte comparison of the 56-byte canonical encodings into
 *   (pk_lo, pk_hi) so peers share a single role-free API.
 * - KDF-only output (SHAKE256): Never exposes raw 56-byte curve point bytes;
 *   derives `out_len` bytes (`out_len >= 1`) via SHAKE256 over the injective,
 *   length-framed transcript:
 *     "x448decaf-v1" || S.encode() || pk_lo || pk_hi
 *       || u64_le(out_len) || u64_le(context_len) || context
 *   Distinct `out_len` values produce cryptographically independent streams
 *   (never prefixes of one another).
 *
 * General API Guarantees:
 * - Return values: All int-returning functions return X448DECAF_OK (0) on
 *   success, or a negative x448decaf_status_t error code on failure.
 * - Null safety: Passing NULL for `out`, `sk`, or `peer_pk` fails with
 *   X448DECAF_ERR_NULL_PTR. Passing `context == NULL` is permitted if and
 *   only if `context_len == 0` (treated identically to an empty context);
 *   passing `context == NULL` with `context_len > 0` fails with
 *   X448DECAF_ERR_NULL_PTR.
 * - Error atomicity: On any error, the output buffer is left completely
 *   untouched.
 * - Pointer aliasing: Inputs are validated and the complete transcript
 *   (including `context`) is absorbed into the internal stack sponge before
 *   any byte is written to `out`. Overlapping `out` with `sk`, `peer_pk`,
 *   and/or `context` is always safe and produces results identical to
 *   non-aliased buffers.
 * - Constant-time execution & memory hygiene: Secret scalar multiplication
 *   runs in constant time with respect to `sk` and public-key ordering is
 *   branchless. `x448decaf` explicitly wipes all secret stack variables it
 *   owns (`Scalar`, reused `Element` buffers, raw shared point bytes, and the
 *   entire SHAKE256 sponge state including capacity and absorb/squeeze
 *   buffers) via volatile writes before returning on both success and error
 *   paths. This guarantee is scoped to those `x448decaf`-owned variables only.
 *   It does NOT cover compiler ABI parameter copies, nor stack residue left in
 *   popped internal callee frames: those inside `decaf448` (e.g. `Element.decode`,
 *   `Element.encode`, `sqrtRatioM1`, `scalarMul`) and those inside the
 *   `std.crypto` SHAKE256/Keccak implementation (`Shake256.update`,
 *   `Shake256.squeeze`, and the Keccak-f permutation frames). Callers must not
 *   rely on the library to scrub every transient stack copy.
 * - Stack usage (ARM Cortex-M4, `thumb-freestanding-none`): Worst-case
 *   full-call-chain stack depth is ~4.53 KiB (4640 B) in `ReleaseSmall` and
 *   ~4.93 KiB (5052 B) in `ReleaseFast` for `x448decaf_exchange` and
 *   `x448decaf_derive_key` (0-8 B for `x448decaf_zeroize`). Peak stack depth
 *   is set by `decaf448`'s `Element.decode`/`Element.encode` (`sqrtRatioM1`,
 *   4080 B in `ReleaseSmall` / 4492 B in `ReleaseFast`); `x448decaf` adds
 *   560 B above that baseline.
 */

#ifndef X448DECAF_H
#define X448DECAF_H

#include <stddef.h>
#include <stdint.h>
#include "decaf448.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Default derived shared key length in bytes (256 bits). */
#define X448DECAF_SHARED_KEY_LEN 32u

/* Status and error codes returned by X448-Decaf C API functions. */
typedef enum {
    X448DECAF_OK                     =  0, /* Operation succeeded. */
    X448DECAF_ERR_NULL_PTR           = -1, /* A required pointer argument was NULL. */
    X448DECAF_ERR_INVALID_SECRET_KEY = -2, /* Secret key is zero or >= l. */
    X448DECAF_ERR_INVALID_PUBLIC_KEY = -3, /* Peer public key is invalid or identity. */
    X448DECAF_ERR_INVALID_OUTPUT_LEN = -4, /* Requested output length is zero. */
    X448DECAF_ERR_IDENTITY_SECRET    = -5  /* Computed DH point equaled identity. */
} x448decaf_status_t;

/* Default 32-byte derived symmetric shared key wrapper. */
typedef struct { uint8_t bytes[32]; } x448decaf_shared_key_t;

/*
 * Perform a symmetric `x448decaf-v1` key exchange and write a 32-byte derived
 * shared key to `out`.
 *
 * Equivalent to calling `x448decaf_derive_key(out->bytes, 32, sk, peer_pk,
 * context, context_len)`. Always derives `pk_self = sk * G` internally.
 * Safe when `out` overlaps `sk`, `peer_pk`, and/or `context`. Leaves `out`
 * untouched on error.
 *
 * `context` may be NULL only when `context_len == 0`.
 *
 * Returns X448DECAF_OK on success, or a negative x448decaf_status_t code:
 * - X448DECAF_ERR_NULL_PTR if `out`, `sk`, or `peer_pk` is NULL, or if
 *   `context` is NULL while `context_len > 0`.
 * - X448DECAF_ERR_INVALID_SECRET_KEY if `sk` is zero or >= l.
 * - X448DECAF_ERR_INVALID_PUBLIC_KEY if `peer_pk` is not a valid canonical
 *   non-identity RFC 9496 Decaf448 encoding.
 * - X448DECAF_ERR_IDENTITY_SECRET if the computed DH point equals identity.
 */
int x448decaf_exchange(
    x448decaf_shared_key_t *out,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *peer_pk,
    const uint8_t *context,
    size_t context_len
);

/*
 * Perform a symmetric `x448decaf-v1` key exchange and write `out_len` bytes
 * (`out_len >= 1`) of domain-separated SHAKE256 key material to `out`.
 *
 * Distinct `out_len` values are bound into the transcript via `u64_le(out_len)`
 * and produce cryptographically independent output streams. Safe when `out`
 * overlaps `sk`, `peer_pk`, and/or `context`. Leaves `out` untouched on error.
 *
 * `context` may be NULL only when `context_len == 0`.
 *
 * Returns X448DECAF_OK on success, or a negative x448decaf_status_t code:
 * - X448DECAF_ERR_NULL_PTR if `out`, `sk`, or `peer_pk` is NULL, or if
 *   `context` is NULL while `context_len > 0`.
 * - X448DECAF_ERR_INVALID_OUTPUT_LEN if `out_len == 0`.
 * - X448DECAF_ERR_INVALID_SECRET_KEY if `sk` is zero or >= l.
 * - X448DECAF_ERR_INVALID_PUBLIC_KEY if `peer_pk` is not a valid canonical
 *   non-identity RFC 9496 Decaf448 encoding.
 * - X448DECAF_ERR_IDENTITY_SECRET if the computed DH point equals identity.
 */
int x448decaf_derive_key(
    uint8_t *out,
    size_t out_len,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *peer_pk,
    const uint8_t *context,
    size_t context_len
);

/*
 * Overwrite `len` bytes starting at `ptr` with zeros in a manner resistant to
 * compiler dead-store elimination. Safe to call with `ptr == NULL` or
 * `len == 0` (both are no-ops).
 */
void x448decaf_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* X448DECAF_H */
