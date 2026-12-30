# ARKHE-OS — Protocol Catalog (WormGraph chain registry)

Registro normativo da cadeia de protocolos Arkhe-OS. Nenhum protocolo registrado constitui autorização de implementação: autorização é sempre ato do operador soberano (AGI.go: *"O agente pode propor uma ação. Não pode transformar sua própria proposta em autorização."*).

## Estado atual (v0.5, 2026-12-30)

- **Ledger**: WormGraph append-only com cadeia de hashes SHA-256, verificação fail-closed a cada append — 15 eventos, head `sha256:a8a22d37…` (inclui o registro operacional do upgrade da plataforma) (snapshot em `wormgraph-snapshot.jsonl`).
- **Catálogo corrente**: `ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.5.md` (v0.1–v0.4 permanecem imutáveis como registro histórico).
- **Último protocolo registrado**: nº 10 — `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2` (trace `950ebeb3`), motor de decisão de referência **52/52 PASS** ao nível-especificação; `IMPLEMENTATION=NOT_AUTHORIZED` mantido; E2 BLOCKED / E3 NOT SUPPORTED. **Upgrade operacional executado** (14 majors + 52 minors; Prisma 7; revalidação 159/159 + 18/18 + 13/13 + 12/12; AGI_VALIDATED preservado; todas as rotas 200) — ver `upgrade-950ebeb3.json`.

## Protocolos registrados (síntese)

| # | Protocolo | Trace | Veredito-síntese |
| --- | --- | --- | --- |
| 1 | AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft | — | interpretado |
| 2 | Diretiva "full refactor" | `a847841b` | executado |
| 3 | ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1-draft | `32ca7551` | contrato especificado; implementação NOT_AUTHORIZED |
| 4 | UCF v0.3 | `da1071ca` | 5 lacunas fechadas; catálogo emitido |
| 5 | Diretiva "merge all architecture" | `83f07194` | executado |
| 6 | AGI.go | `d811fc1b` | `IMPLEMENTATION NOT AUTHORIZED` |
| 7 | ARKHE-ANDROID-OTA-INTEGRATION-PATCH-v0.1 | `6e94cbe7` | máquina 16/16 PASS; D1 pendente |
| 8 | ARKHE-ANDROID17-AIDL-COMPILATION-BASELINE-v0.1 | `42294903` | pin externamente verificado; C001..C010 PASS; compilação não executada |
| 9 | ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1 | `8f2d9697` | motor 25/25 PASS; SPT-Txn resolvido por direção do operador |
| 10 | ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 | `950ebeb3` | motor 52/52 PASS; WIN-G1..G6; D-W1..D-W3 pendentes do operador |

## Regras comuns verificadas na cadeia

observação ≠ validação ≠ autorização · identidade ≠ autoridade · timeout ≠ falha (UNCONFIRMED ≠ FAILED) · assinatura válida ≠ validade corrente · delegação não amplia autoridade (child ⊆ pai) · indeterminação nunca autoriza (fail-closed) · contenção não estabelecida = execução não liberada · evidência ≠ finalidade (intent → observation → receipt → reconciliation).

## Proveniência dos artefatos

As adjudicações completas dos protocolos 6–9 (`AGI.go`, OTA Patch, baseline AIDL, contrato Binder) e seus validadores de referência são mantidos no catálogo do ambiente de governança Arkhe (`ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1..v0.3`); os registros compactos de todos os eventos — incluindo os vereditos dos motores 16/16, 25/25 e 52/52 — estão no snapshot do WormGraph anexo. Este diretório carrega o estado corrente da cadeia e a evidência completa do protocolo mais recente.
