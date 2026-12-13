# Maturidade — 2026-10-23

| Componente | Estado | Evidência / limite |
|---|---|---|
| Núcleo JCS+BLAKE3+Ed25519 | Executado | 12 testes Rust, incluindo os 5 gates originais corrigidos e golden |
| CLI e WASM | Executado | 4 testes Node: paridade positivo/negativo, golden JCS e entradas inválidas |
| Clippy | Executado | workspace/all-targets com -D warnings |
| UI browser | Smoke executado | positivo sintético e montante adulterado; capturas em evidence/2026-10-23 |
| API PSP | Executado (sandbox/loopback) | `arkhe-pix-bcb-native` (features padrão `x509`, `psp-http`) e `arkhe-pix-gateway` cobrem AC-Raiz ICP-Brasil embutidas, revogação de cadeia (OCSP/CRL), mTLS com fingerprint SHA-256, OAuth2, `POST/PUT/GET /cob` e `cloud-kms`; credenciais de produção são providas pelo operador |
| Liquidação | Verificada via gateway (sandbox/loopback) | `GET /pix/{e2eid}` verificado ponta a ponta via `arkhe-pix-bcb` -> `arkhe-pix-gateway` -> PSP mTLS e via `arkhe-pix verify-settlement`; recibos sintéticos de `arkhe-pix-receipt` permanecem estritamente separados (ADR-001) |
| Autorização KYA | NOT_VERIFIED | digest opcional não verifica mandato nem passaporte |
| Identidade das partes | NOT_VERIFIED | nenhuma validação de CPF/CNPJ/cadastro |
| Consumidor real | PENDING | sem cliente, disputa ou pagamento real testado |
| Publicação | PENDING | workspace local, sem tag/release Hashtree |

Testes não são auditoria externa nem prova de ausência de vulnerabilidades. Assinatura por chave de fixture pública não é autenticidade de comerciante. Não foram feitas alegações legais sobre eFX ou stablecoins; são alheias ao escopo.
