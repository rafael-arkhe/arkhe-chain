# Maturidade — 2026-10-23

| Componente | Estado | Evidência / limite |
|---|---|---|
| Núcleo JCS+BLAKE3+Ed25519 | Executado | 12 testes Rust, incluindo os 5 gates originais corrigidos e golden |
| CLI e WASM | Executado | 4 testes Node: paridade positivo/negativo, golden JCS e entradas inválidas |
| Clippy | Executado | workspace/all-targets com -D warnings |
| UI browser | Smoke executado | positivo sintético e montante adulterado; capturas em evidence/2026-10-23 |
| API PSP | Executado (mTLS local) | `arkhe-pix-bcb-native` (`x509`, `psp-http` ativos por padrão) e `arkhe-pix-cli` validam cadeia ICP-Brasil (com revogação de intermediárias, OCSP/AIA e fallback CRL/CDP), OAuth2, `POST /cob`, `PUT /cob/{txid}`, `GET /cob/{txid}`, `GET /pix/{e2eid}` e backend KMS (`kms-aws`) contra servidores locais mTLS/HTTPS; produção requer credenciais do operador |
| Liquidação | Verificado via PSP (mTLS local) | `NativeBcbClient::get_pix` e `arkhe-pix verify-settlement` consultam `GET /pix/{e2eid}` via mTLS; recibos sintéticos Ed25519 (`arkhe-pix verify`) permanecem estritamente distintos conforme [ADR-011](../../../docs/adr/ADR-011-receipt-not-settlement.md) |
| Autorização KYA | NOT_VERIFIED | digest opcional não verifica mandato nem passaporte |
| Identidade das partes | NOT_VERIFIED | nenhuma validação de CPF/CNPJ/cadastro |
| Consumidor real | PENDING | sem cliente, disputa ou pagamento real testado |
| Publicação | PENDING | workspace local, sem tag/release Hashtree |

Testes não são auditoria externa nem prova de ausência de vulnerabilidades. Assinatura por chave de fixture pública não é autenticidade de comerciante. Não foram feitas alegações legais sobre eFX ou stablecoins; são alheias ao escopo.
