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

/* Per-operation compute time since boot (microseconds, measured on the
 * worker; zero off the ESP32), for diagnostics. */
enum { WG_KEM_OP_KEYPAIR, WG_KEM_OP_ENCAPS, WG_KEM_OP_DECAPS, WG_KEM_OP_COUNT };
typedef struct {
    uint32_t count[WG_KEM_OP_COUNT];
    uint32_t last_us[WG_KEM_OP_COUNT];
    uint32_t max_us[WG_KEM_OP_COUNT];
    uint32_t min_us[WG_KEM_OP_COUNT];   /* wall time includes preemption; the minimum is nearest the compute cost */
    uint64_t total_us[WG_KEM_OP_COUNT];
    uint32_t spare_used;          /* initiations that took the pre-generated key pair */
    uint32_t matrix_hits;         /* decapsulations that used the precomputed matrix */
    int8_t keccak_asm;            /* ESP32-S3 Keccak assembly: 1 in use, -1 rejected (C), 0 not run yet */
    uint32_t keccak_cycles_c, keccak_cycles_asm;   /* one permutation, measured at that check */
    uint32_t keccak_cycles_asm_int;                /* the same with the state in internal RAM */
    uint32_t perms[WG_KEM_OP_COUNT];               /* Keccak permutations in the last operation (ESP32-S3) */
    uint32_t bench_gen_matrix, bench_ntt, bench_invntt;   /* cycles, measured once at that check */
} wg_kem_stats_t;
void wg_kem_get_stats(wg_kem_stats_t *out);

/* Make the spare (pre-generated) initiator key pair now if there is none;
 * true when one is ready. The ESP32 does this on a background task; host
 * tests call it directly. */
bool wg_kem_spare_fill(void);

#endif
