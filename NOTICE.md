# MicroLink attribution and licensing

The Mattboxx edition is a modified distribution of MicroLink. Its lineage is
[Cameron Malone's MicroLink](https://github.com/CamM2325/microlink) →
[Csontikka's fork](https://github.com/Csontikka/microlink) →
[Mattboxx's fork](https://github.com/Mattboxx/microlink).
See the README and Git history for credited contributors and changes.

From 11 November 2026 this modified distribution is offered as a whole under
GNU GPL version 3 only with the [ESP-IDF linking permission](LICENSE-EXCEPTION.md).
Copyright in the Mattboxx contributions belongs to their respective authors.
Original code retains its existing notices and licence grants. Copies already
distributed under MIT retain those grants.

| Material | Origin | Preserved notice |
| --- | --- | --- |
| MicroLink upstream | Copyright (c) 2025–2026 Cameron Malone and upstream contributors | [Original MicroLink MIT notice](LICENSES/MicroLink-MIT.txt) |
| wireguard_lwip | Copyright (c) 2021 Daniel Hope and credited contributors | [BSD-3-Clause notice](components/microlink/components/wireguard_lwip/LICENSE) |
| Vendored X25519 implementation | Copyright (c) 2015–2016 Cryptography Research, Inc. | [MIT notice](x25519-license.txt) and [vendored copy](components/microlink/components/wireguard_lwip/src/crypto/refc/x25519-license.txt) |
| Vendored ML-KEM-768 ([mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0, from the Kyber reference) | The mlkem-native project authors; holders named in each file | [Apache-2.0 OR ISC OR MIT](components/microlink/components/wireguard_lwip/src/crypto/mlkem/LICENSE); local change in its [README](components/microlink/components/wireguard_lwip/src/crypto/mlkem/README.md) |

Other source-level notices apply where present. Tailscale and WireGuard are
marks of their respective owners. This is an independent distribution.
