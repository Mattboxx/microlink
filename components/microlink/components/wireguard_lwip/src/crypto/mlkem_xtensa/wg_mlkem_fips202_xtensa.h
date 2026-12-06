/* mlkem-native FIPS 202 backend for the ESP32-S3: Keccak-f[1600] in Xtensa
 * assembly (keccakf1600_xtensa.S). wg_keccakf1600_native() (wg_kem.c)
 * compares it with the C permutation before its first use and reports
 * MLK_NATIVE_FUNC_FALLBACK, so mlkem-native keeps its C code, if they differ.
 * Selected by wg_mlkem_config.h on Xtensa only.
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT */
#ifndef WG_MLKEM_FIPS202_XTENSA_H
#define WG_MLKEM_FIPS202_XTENSA_H

#if !defined(__ASSEMBLER__)
#include <stdint.h>
#if !defined(MLK_NATIVE_FUNC_SUCCESS)
#define MLK_NATIVE_FUNC_SUCCESS (0)
#define MLK_NATIVE_FUNC_FALLBACK (-1)
#endif
int wg_keccakf1600_native(uint64_t *state);
#define MLK_USE_NATIVE_FIPS202_X1
static MLK_INLINE int mlk_keccak_f1600_x1_native(uint64_t *state)
{
    return wg_keccakf1600_native(state);
}
#endif /* !__ASSEMBLER__ */

#endif /* WG_MLKEM_FIPS202_XTENSA_H */
