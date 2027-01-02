# Arkhe Field Mobile (`mobile/arkhe-field`)

Aplicação móvel de coleta e verificação offline de evidências de campo L3 (`arkhe-mobile-wer`, `arkhe-mobile-mmr` e `arkhe-mobile-verify`).

## Estrutura Multiplataforma e Conformidade `ADR-033`

- `android/`: cliente Android nativo com escopo estritamente isolado de 5 arquivos Kotlin (`ADR-033`).
- `ios/`: contrato de integração FFI C-ABI/WebAssembly para iOS consumindo os crates Rust canônicos em `p2p/crates/l3-evidence/` sem adicionar linguagens fora do inventário `LANG-001..015`.
- `shared/`: validador multiplataforma determinístico de envelopes de campo offline (`field_envelope.py`).
- `tests/`: suíte de testes do contrato de envelope móvel.
