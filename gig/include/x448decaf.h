/*
 * X448-Decaf (`x448decaf-v1`) prime-order Elliptic Curve Diffie-Hellman C API
 * (Gig 0.2 implementation — ABI-identical to `include/x448decaf.h`).
 *
 * Freestanding C99/C11/C++ header requiring only <stddef.h>, <stdint.h>, and
 * "decaf448.h" on the include path. Exports strictly 3 `x448decaf_*` symbols
 * (`x448decaf_exchange`, `x448decaf_derive_key`, `x448decaf_zeroize`) with
 * zero `libc` dependency, zero dynamic memory allocation, and zero `decaf448_*`
 * symbol collisions when linked alongside `libdecaf448.a`.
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

int x448decaf_exchange(
    x448decaf_shared_key_t *out,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *peer_pk,
    const uint8_t *context,
    size_t context_len
);

int x448decaf_derive_key(
    uint8_t *out,
    size_t out_len,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *peer_pk,
    const uint8_t *context,
    size_t context_len
);

void x448decaf_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* X448DECAF_H */
