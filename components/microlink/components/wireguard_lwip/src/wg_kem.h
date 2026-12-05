/* ML-KEM-768 for the hybrid (post-quantum) WireGuard handshake.
 * Thin wrapper over the vendored mlkem-native (crypto/mlkem).
 * SPDX-License-Identifier: BSD-3-Clause */
#ifndef WG_KEM_H
#define WG_KEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WG_KEM_EK_LEN 1184   /* encapsulation (public) key */
#define WG_KEM_DK_LEN 2400   /* decapsulation (private) key */
#define WG_KEM_CT_LEN 1088   /* ciphertext */
#define WG_KEM_SS_LEN 32     /* shared secret */

/* Each returns false on failure (allocation, invalid key); outputs are then
 * unusable. On the ESP32 the work runs on a dedicated worker stack (see
 * wg_kem.c); the caller blocks until it is done. */
bool wg_kem_keypair(uint8_t ek[WG_KEM_EK_LEN], uint8_t dk[WG_KEM_DK_LEN]);
/* FIPS 203 encapsulation key check (the modulus check), as Go's
 * mlkem.NewEncapsulationKey768 does on a received key. */
bool wg_kem_check_ek(const uint8_t ek[WG_KEM_EK_LEN]);
bool wg_kem_encaps(uint8_t ct[WG_KEM_CT_LEN], uint8_t ss[WG_KEM_SS_LEN], const uint8_t ek[WG_KEM_EK_LEN]);
bool wg_kem_decaps(uint8_t ss[WG_KEM_SS_LEN], const uint8_t ct[WG_KEM_CT_LEN], const uint8_t dk[WG_KEM_DK_LEN]);

/* Deterministic forms (known-answer and interoperability tests). */
bool wg_kem_keypair_derand(uint8_t ek[WG_KEM_EK_LEN], uint8_t dk[WG_KEM_DK_LEN], const uint8_t coins[64]);
bool wg_kem_encaps_derand(uint8_t ct[WG_KEM_CT_LEN], uint8_t ss[WG_KEM_SS_LEN], const uint8_t ek[WG_KEM_EK_LEN],
                          const uint8_t coins[32]);

/* Heap for ML-KEM buffers (PSRAM first on the ESP32); wg_kem_free(NULL) is a no-op. */
void *wg_kem_alloc(size_t len);
void wg_kem_free(void *p);

/* Operations run since boot and the slowest one (microseconds; 0 off the
 * ESP32), for the diagnostics page. */
void wg_kem_stats(uint32_t *ops, uint32_t *max_us);

#endif
