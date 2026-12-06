/* mlkem-native build configuration for the WireGuard hybrid handshake
 * (ML-KEM-768 only; portable C plus the ESP32-S3 Keccak assembly). Selected by
 * MLK_CONFIG_FILE in wg_kem.c; see crypto/mlkem/README.md.
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT */
#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX wg_mlkem

/* One Keccak state at a time: the batched (x4) form only pays off with a
 * vector backend, and costs 600 more bytes of stack. */
#define MLK_CONFIG_SERIAL_FIPS202_ONLY

/* ESP32-S3: Keccak-f[1600] in Xtensa assembly, checked against the C code
 * before first use (crypto/mlkem_xtensa). WG_KEM_NO_ASM keeps portable C. */
#if defined(__XTENSA__) && !defined(WG_KEM_NO_ASM)
#define MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLK_CONFIG_FIPS202_BACKEND_FILE "crypto/mlkem_xtensa/wg_mlkem_fips202_xtensa.h"
#define WG_KEM_XTENSA_KECCAK 1
#endif

/* Randomness: the platform RNG of WireGuard (esp_fill_random on the ESP32). */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "crypto/mlkem/src/sys.h"
void wg_kem_random(uint8_t *out, size_t len);
static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
    wg_kem_random(ptr, len);
    return 0;
}
#endif

/* Large temporaries on the heap (PSRAM on the ESP32) instead of the stack of
 * the caller; a failed allocation fails the operation (MLK_ERR_OUT_OF_MEMORY). */
#if defined(WG_KEM_HEAP_TEMPS) && !defined(__ASSEMBLER__)
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
void *wg_kem_alloc(size_t len);
void wg_kem_free(void *p);
#define MLK_CUSTOM_ALLOC(v, T, N) \
    T *(v) = (T *)wg_kem_alloc(MLK_ALIGN_UP(sizeof(T) * (N)))
#define MLK_CUSTOM_FREE(v, T, N) wg_kem_free(v)

/* Matrix cache hook (patched into mlk_gen_matrix, see crypto/mlkem/README.md):
 * copies a matrix precomputed by wg_kem.c for this seed; 0 = compute it. */
#define MLK_CONFIG_WG_MATRIX_CACHE
int wg_mlkem_matrix_cached(void *a, const unsigned char *seed, int transposed);
#endif

#endif /* MLK_CONFIG_H */
