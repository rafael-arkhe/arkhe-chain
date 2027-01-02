# Superfície iOS — Fronteira FFI C-ABI (`mobile/arkhe-field/ios/`)

Em conformidade com a política de inventário poliglota canônico (`LANG-001..015` e [`ADR-033`](../../../docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md)), este repositório não admite código Swift/Objective-C fora de fronteira explícita.

A verificação criptográfica e selagem MMR para dispositivos iOS consome diretamente:

1. O núcleo Rust `no_std`/portátil em [`p2p/crates/l3-evidence/arkhe-mobile-verify/`](../../../p2p/crates/l3-evidence/arkhe-mobile-verify) compilado para `aarch64-apple-ios` via cabeçalho C (`LANG-005`) ou pacote WebAssembly (`arkhe-verify-wasm`).
2. O contrato de envelope canônico validado em [`../shared/field_envelope.py`](../shared/field_envelope.py).
