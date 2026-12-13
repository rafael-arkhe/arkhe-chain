# Livro-Razão de Evidências de Release (`evidence/release-ledger/`)

Este diretório armazena exclusivamente **pacotes JSON assinados criptograficamente** que comprovam execuções externas reais exigidas pelos portões de release em [`config/release-gates.json`](../../config/release-gates.json).

> **Regra fail-closed:** nenhum portão pode ser marcado como fechado com payloads sintéticos, faturas `draft`, fixtures `gate0-lab`, autoauditorias do autor (`rafael-arkhe`) ou envelopes sem assinatura verificável. O verificador offline [`scripts/verify_release_evidence.py`](../../scripts/verify_release_evidence.py) bloqueia a promoção automaticamente diante de qualquer pacote inválido ou ausente.

---

## 1. Schemas Aceitos por Portão

| Portão | Schema JSON | Esquema de Pacote | Trilha Exigida |
|---|---|---|---|
| `M1` | [`m1-third-party-audit.v1.schema.json`](../../schemas/release-evidence/m1-third-party-audit.v1.schema.json) | `arkhe-evidence-m1-audit/v1` | `technical_preview` e `commercial_ga` |
| `windows_signed_release` | [`windows-signed-release.v1.schema.json`](../../schemas/release-evidence/windows-signed-release.v1.schema.json) | `arkhe-evidence-windows-release/v1` | `technical_preview` e `commercial_ga` |
| `M4` | [`m4-commercial-payment.v1.schema.json`](../../schemas/release-evidence/m4-commercial-payment.v1.schema.json) | `arkhe-evidence-m4-payment/v1` | `commercial_ga` |
| `salesforce_crm_bridge` | [`salesforce-sandbox-run.v1.schema.json`](../../schemas/release-evidence/salesforce-sandbox-run.v1.schema.json) | `arkhe-evidence-salesforce-sandbox/v1` | `commercial_ga` |
| `onprem_production_profile` | [`onprem-rehearsals.v1.schema.json`](../../schemas/release-evidence/onprem-rehearsals.v1.schema.json) | `arkhe-evidence-onprem-rehearsals/v1` | `commercial_ga` |
| `podman_runtime_qualification` | [`podman-runtime-qualification.v1.schema.json`](../../schemas/release-evidence/podman-runtime-qualification.v1.schema.json) | `arkhe-evidence-podman-runtime/v1` | `commercial_ga` |

Todo pacote deve incluir o objeto `signature` conforme [`signature-envelope.v1.schema.json`](../../schemas/release-evidence/signature-envelope.v1.schema.json) (`cosign-oidc-bundle-v0.3` com arquivo `.sigstore.json` adjacente ou `ed25519-detached-v1`).

---

## 2. Regras Estritas de Ingestão

1. **Sem material privado:** nunca comite chaves privadas (`arkhe-secret/v1`, `seed_hex`, JWTs ou credenciais de sandbox/banco).
2. **Independência obrigatória:** pacotes `M1` e `M4` rejeitam qualquer menção a `rafael-arkhe`, `gate0-lab`, `draft`, `synthetic`, `fixture` ou placeholders.
3. **Verificação offline antes do PR:**
   ```bash
   python3 scripts/verify_release_evidence.py --bundle evidence/release-ledger/<pacote>.json --json
   python3 scripts/verify_release_evidence.py --evaluate-release-train --tier technical_preview --json
   python3 scripts/verify_release_evidence.py --evaluate-release-train --tier commercial_ga --json
   python3 scripts/check_release_gates.py --write-manifest --sync-status
   python3 scripts/check_release_gates.py --check
   ```

---

## 3. Plano de Execução Externa em Duas Ondas

### Onda 1 — Desbloqueio de `Technical Preview`

Objetivo: fechar `M1` e `windows_signed_release` sem depender dos portões comerciais de `Commercial GA`.

1. **Auditoria independente Gate 0 (`M1`):**
   - Um auditor externo independente baixa o kit `arkhe-verify` e executa em máquina limpa (sem `DATABASE_URL` e sem sementes privadas):
     ```bash
     python3 verify_release.py \
       --kit . \
       --run-gate0 \
       --auditor "<Nome / Organização>" \
       --artifact <arkhe-verify-gate0-*.zip> \
       --sigstore-bundle attestation.json \
       --repo rafael-arkhe/arkhe-chain \
       --export-report-dir ./gate0-out
     ```
   - O auditor valida `GATE0-REPORT-<auditor>.md` com `packaging/core/scripts/verify_gate0_report.py` (`9/9` vereditos), assina o payload `m1-audit-<auditor>.json` com Cosign OIDC ou Ed25519 e envia ambos os arquivos para ingestão.
2. **Release Windows assinada (`windows_signed_release`):**
   - Executar `.github/workflows/windows-release.yml` com assinatura Authenticode baseada em hardware e atestação Cosign OIDC keyless.
   - Ingerir o pacote `ledger-windows-release.json` (e seu `.sigstore.json`) exportado automaticamente pelo workflow.
3. **Avaliação da trilha:**
   - Disparar `.github/workflows/release-train-gate.yml` com `tier: technical_preview`.

### Onda 2 — Desbloqueio de `Commercial GA`

Objetivo: fechar os quatro portões comerciais e operacionais restantes mantendo `commercial_ga` bloqueado até que todos estejam verificados.

1. **Descoberta e pilotos de parceiros (`M4`):**
   - Conduzir as 10 entrevistas de descoberta em [`docs/mercado/experimento-01.md`](../../docs/mercado/experimento-01.md) e registrar pilotos reais em [`docs/mercado/design-partners.md`](../../docs/mercado/design-partners.md).
2. **Salesforce Sandbox (`salesforce_crm_bridge`):**
   - Provisionar os segredos de `validation-qa` (mantendo intactas as proteções de revisores obrigatórios em `integration-qa` e `production`).
   - Executar `.github/workflows/salesforce-crm-bridge.yml` e ingerir `ledger-salesforce-sandbox.json` + `.sigstore.json`.
3. **6 Ensaios Operacionais On-Prem (`onprem_production_profile`):**
   - Executar os 6 itens de [`packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md`](../../packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md) no host alvo e consolidar via:
     ```bash
     python3 packaging/core/deploy/run_onprem_rehearsals.py ...
     ```
   - Assinar o pacote `arkhe-evidence-onprem-rehearsals/v1` e atualizar a tabela §6 de `ONPREM-PRODUCTION-PROFILE.md`.
4. **Qualificação Podman 22 vetores (`podman_runtime_qualification`):**
   - Executar `python3 scripts/runtime_containment.py verify --output <dir> --image sha256:<digest>` em host Linux rootless qualificado, converter o relatório com `scripts/export_ledger_bundle.py podman` e assinar o pacote.
5. **Primeira fatura comercial liquidada (`M4`):**
   - Registrar a primeira fatura emitida (`status: "issued"`, `collects_payment: true`) com pagamento externo liquidado e recibo de produção `PASS` fora de `gate0-lab`.
6. **Avaliação final:**
   - Disparar `.github/workflows/release-train-gate.yml` com `tier: commercial_ga`.
