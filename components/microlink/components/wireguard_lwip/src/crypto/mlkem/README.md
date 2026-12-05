# Vendored ML-KEM (mlkem-native)

ML-KEM-768 (FIPS 203) for the hybrid post-quantum WireGuard handshake
(`../../wg_kem.c`, enabled by `CONFIG_ML_PQ_HYBRID`).

- Upstream: https://github.com/pq-code-package/mlkem-native
- Version: v2.1.0, commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`
- Release tarball SHA-256:
  `7061c9415a99fce5f447c11be67497be5168e4efbfb7edba99f90981140538e5`
- License: Apache-2.0 OR ISC OR MIT (see `LICENSE`).

Only the portable C subset is vendored: `mlkem_native.c`/`.h`, `src/*.c`,
`src/*.h`, `src/*.inc` and `src/fips202/`. The architecture back-ends
(`src/native`, `src/fips202/native`, assembly) are left out. Files are
unmodified; build options live in `../../wg_mlkem_config.h` (parameter set
768, `wg_mlkem` namespace, serial FIPS 202, heap temporaries, randomness from
`wireguard_random_bytes`). An assembly back-end may be added later.
