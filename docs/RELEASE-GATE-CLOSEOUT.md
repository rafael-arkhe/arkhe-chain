# Checklists de Fechamento de Portões de Release (M1, M4 e Salesforce CRM Bridge)

Este documento consolida os critérios verificáveis para fechar os portões externos de release monitorados pelo manifesto determinístico [`config/release-gates.json`](../config/release-gates.json) e pelo verificador de drift [`scripts/check_release_gates.py`](../scripts/check_release_gates.py).

> **Regra de honestidade operacional (fail-closed):** prontidão de código no repositório é registrada separadamente da evidência externa. Nenhum script automatizado pode marcar M1, M4 ou a validação em org Salesforce como fechados usando fixtures sintéticas, faturas `draft` ou autoauditorias do autor (`rafael-arkhe`).

---

## M1 / Gate 0 — Auditoria Independente por Terceiro

**Referências canônicas:**
- Template do relatório: [`docs/evidence/2026-11-25-gate0-handoff/GATE0-REPORT-TEMPLATE.md`](evidence/2026-11-25-gate0-handoff/GATE0-REPORT-TEMPLATE.md)
- Digests oficiais (`RELEASE-SHA256SUMS`, Run `45625806852`): [`docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md`](evidence/2026-11-25-phase-b-alpha-release/RESULTS.md)
- Verificador canônico único: [`packaging/core/scripts/verify_gate0_report.py`](../packaging/core/scripts/verify_gate0_report.py)
- Workflow raiz de CI: [`.github/workflows/gate0-report-verify.yml`](../.github/workflows/gate0-report-verify.yml)

**Checklist de fechamento:**
- [ ] Um auditor externo independente (nunca `rafael-arkhe`) executa o kit da release `arkhe-verify-v0.1.0-alpha.1` em máquina limpa (sem `DATABASE_URL`, sem PostgreSQL configurado e sem acesso a `arkhe-secret/v1`).
- [ ] O SHA-256 local do `.zip` baixado corresponde exatamente a uma entrada de `RELEASE-SHA256SUMS` do commit `cebf25e00ac253fb63615bc8073fb97ac382f1a7` (Run `45625806852`).
- [ ] A verificação Sigstore OIDC (`gh attestation verify`) e `python -B verify_release.py --kit . --run-gate0` passam com código de saída `0`.
- [ ] Todos os 9 comandos manuais da Seção 3 reportam os vereditos (`PASS`/`INCONCLUSIVE`/`FAIL`) e códigos de saída (`0`/`2`/`1`) exatos, sem placeholders nem dicas `(esperado ...)` intactas.
- [ ] Ambas as fronteiras da Seção 4 (`PASS` não autoriza efeito; `fixtures/` usa chaves de laboratório `gate0-lab`) estão confirmadas.
- [ ] O relatório preenchido (`GATE0-REPORT-<auditor>.md`) é submetido em `docs/evidence/` e aprovado pelo verificador canônico:
  ```bash
  python packaging/core/scripts/verify_gate0_report.py \
    --report docs/evidence/<pasta>/GATE0-REPORT-<auditor>.md \
    --results-md docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md \
    --json
  ```

---

## M4 / Gate 1 — Primeiro Cliente Pagante Externo

**Referências canônicas:**
- Quadro de entrevistas, integrações e Gate 1: [`docs/mercado/design-partners.md`](mercado/design-partners.md)
- Código de faturamento comercial (`bill_commercial` com `status: "issued"` e `collects_payment: true`; `bill` preservado em modo `draft`): [`packaging/core/crates/arkhe-platform/src/lib.rs`](../packaging/core/crates/arkhe-platform/src/lib.rs)
- Livro-razão comercial Stripe (`BillingLedger::build_invoice` com `collects_payment: true`): [`packaging/core/crates/arkhe-platform/src/billing.rs`](../packaging/core/crates/arkhe-platform/src/billing.rs)
- Perfil operacional single-host: [`packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md`](../packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md)

**Checklist de fechamento:**
- [ ] Prontidão de código comercial mantida e testada (`bill_commercial` e `BillingLedger::build_invoice` com `collects_payment: true`; `bill` mantido como `draft` / `collects_payment: false`).
- [ ] Entrevistas de descoberta registradas na tabela §3 de [`docs/mercado/design-partners.md`](mercado/design-partners.md) (sem entradas sintéticas ou do autor).
- [ ] Integrações de parceiros reais (SDK ou MCP `arkhe-provenance-mcp`) registradas na tabela §4 com recibos fora de `gate0-lab`.
- [ ] Checklist operacional de [`ONPREM-PRODUCTION-PROFILE.md`](../packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md) cumprido antes de aceitar tráfego pagante.
- [ ] Primeira fatura comercial liquidada (`arkhe-platform bill --issue ...`) com pagamento externo verificável registrada na tabela §5 de [`docs/mercado/design-partners.md`](mercado/design-partners.md) (nunca fatura `draft`, fixture `gate0-lab` ou autopagamento).

---

## Contrato de Atestação Epistêmica ACAL para Releases com Módulos Cognitivos (`M1` e `M4`)

Sempre que um pacote de evidência `M1` ([`schemas/release-evidence/m1-third-party-audit.v1.schema.json`](../schemas/release-evidence/m1-third-party-audit.v1.schema.json)) ou `M4` ([`schemas/release-evidence/m4-commercial-payment.v1.schema.json`](../schemas/release-evidence/m4-commercial-payment.v1.schema.json)) declarar `packages_cognitive_modules: true` — ou utilizar o rótulo epistêmico `CONFIRMADO` — o bloco `acal_epistemic_attestation` é **obrigatório** e validado em modo *fail-closed* por [`scripts/verify_release_evidence.py`](../scripts/verify_release_evidence.py):

- **`tau_floor`**: piso numérico finito de disciplina epistêmica `tau` no intervalo `(0, 1]` (nunca `0`, negativo, booleano ou `NaN`).
- **`ablation_verdict`**: deve ser exatamente `"PASS"`, refletindo execução reproduzível do protocolo de ablação ACAL.
- **`ablation_seed`**: inteiro não negativo (`>= 0`) que identifica a semente determinística da execução de ablação.
- **`ablation_report_sha256`**: resumo `SHA-256` hexadecimal minúsculo de 64 caracteres (não nulo) do relatório de ablação reproduzível.
- **`epistemic_label`**: rótulo da disciplina `tau` (`"CONFIRMADO"`, `"REPORTADO"`, `"DERIVADO"`, `"HIPÓTESE"` ou `"NÃO ENCONTRADO"`):
  - Rótulos `"HIPÓTESE"` e `"NÃO ENCONTRADO"` são **bloqueados em modo *fail-closed*** e nunca fecham `M1` ou `M4`.
  - O rótulo `"CONFIRMADO"` (no nível raiz ou em `acal_epistemic_attestation`) **exige prova criptográfica** via `attestation_digest` (`SHA-256` hexadecimal minúsculo de 64 caracteres, não nulo) além do bloco `acal_epistemic_attestation` completo; qualquer uso de `"CONFIRMADO"` sem atestação válida é rejeitado em modo *fail-closed*.
  - Se `epistemic_label` for declarado tanto na raiz quanto em `acal_epistemic_attestation`, ambos devem coincidir exatamente.

---

## Salesforce CRM Bridge — Validação em Sandbox e Governança

**Referências canônicas:**
- Runbook operacional e critérios de aceite: [`integration/arkhe-crm-bridge/salesforce/docs/OPERATIONS.md`](../integration/arkhe-crm-bridge/salesforce/docs/OPERATIONS.md)
- Histórico de implementação e bloqueios de governança (HTTP 422 / 403): [`docs/SALESFORCE-IMPLEMENTATION-2026-10-25.md`](SALESFORCE-IMPLEMENTATION-2026-10-25.md)
- Workflow raiz de CI: [`.github/workflows/salesforce-crm-bridge.yml`](../.github/workflows/salesforce-crm-bridge.yml)
- Auditoria de governança GitHub: [`integration/arkhe-crm-bridge/salesforce/scripts/provision_github_governance.py`](../integration/arkhe-crm-bridge/salesforce/scripts/provision_github_governance.py)

**Checklist de fechamento:**
- [ ] Job `offline` do workflow raiz [`.github/workflows/salesforce-crm-bridge.yml`](../.github/workflows/salesforce-crm-bridge.yml) verde em pull requests que alteram `integration/arkhe-crm-bridge/salesforce/` (sintaxe Apex, 35 XMLs, testes Python, `arkhe-crm-bridge-cli` Rust e `e2e_bridge.py`).
- [ ] Org sandbox dedicada provisionada com aplicativo OAuth JWT bearer e principal dedicado sem usuário administrativo pessoal.
- [ ] Segredos `SF_JWT_KEY`, `SF_CLIENT_ID`, `SF_USERNAME` e variável `SF_INSTANCE_URL` configurados no GitHub Environment `validation-qa` (nunca expostos a pull requests de forks).
- [ ] Revisores obrigatórios mantidos intactos nos GitHub Environments `integration-qa` e `production` — **nunca** remover revisores obrigatórios para contornar HTTP 422.
- [ ] Jobs `sandbox` (`validate-sandbox.py` com compilação Apex real, `RunLocalTests` e cobertura >= 75%) e `sandbox-probes` (`race-sandbox.py` + `security-probe.py` em janela separada) concluídos com evidência verificada de org real (`Organization.IsSandbox = true`).

---

## `acal_epistemic_qualification` — Qualificação Epistêmica ACAL (Disciplina `τ` e Ablação)

**Referências canônicas:**
- Schema de evidência do ledger: [`schemas/release-evidence/acal-epistemic-qualification.v1.schema.json`](../schemas/release-evidence/acal-epistemic-qualification.v1.schema.json)
- Contrato de benchmark ACAL (`acal-bench/v1`): [`cognition/arkhe-agent/src/lib.rs`](../cognition/arkhe-agent/src/lib.rs)
- Worker de avaliação de ablação ACAL: [`cognition/arkhe-agent/src/bin/arkhe-eval-worker.rs`](../cognition/arkhe-agent/src/bin/arkhe-eval-worker.rs)
- Verificador offline do ledger de release: [`scripts/verify_release_evidence.py`](../scripts/verify_release_evidence.py)

**Checklist de fechamento (`Commercial GA`):**
- [ ] Pacote assinado (`arkhe-evidence-acal-epistemic-qualification/v1`, com `authority: false` e `synthetic: false`) ingerido em `evidence/release-ledger/acal/` e aprovado offline por `scripts/verify_release_evidence.py`.
- [ ] Disciplina epistêmica `τ` respeitada: `tau_label` e `criteria_tau_label` nunca utilizam `HIPÓTESE` (rejeição anti-`HIPÓTESE` em modo fail-closed); simulações determinísticas em memória usam `DERIVADO`, e o rótulo `CONFIRMADO` exige obrigatoriamente `runtime_hardware_attested: true` e `runtime_attestation_sha256` válido (SHA-256 de 64 caracteres hexadecimais).
- [ ] Evidência reproduzível de ablação `acal-bench/v1` cobrindo ambos os protocolos (`gwt_hot` e `attention_schema`) e todos os quatro hooks de lesão (`lesion_metacognition`, `lesion_broadcast`, `lesion_attention_schema` e `lesion_process_self_model`).
- [ ] Separação estatística multi-seed verificada com `seed_count >= 20` e `welch_p_value_upper_bound < 0.05`, acompanhada de digest `ablation_report_sha256`.
- [ ] Controle negativo no-op rejeitado (`noop_negative_control_rejected: true`), isolamento de autoavaliação confirmado (`self_eval_isolation_verified: true`) e ausência de métricas IIT `Φ` ou alegações fenomenais confirmada (`phenomenal_or_phi_claims_absent: true`).

---

## `aaca_algorithmic_competence`

**Referências canônicas:**
- Schema de evidência do ledger: [`schemas/release-evidence/aaca-algorithmic-competence.v1.schema.json`](../schemas/release-evidence/aaca-algorithmic-competence.v1.schema.json)
- Contrato `AlgorithmCard v1` e grafo de competência (`A1–A23`, famílias `F1–F7`): [`cognition/arkhe-runtime/arkhe_runtime/aaca_algorithm_card.py`](../cognition/arkhe-runtime/arkhe_runtime/aaca_algorithm_card.py)
- Máquina de gates `A-G0..A-G8` e derivação de `epistemic_state` (Seam S4): [`cognition/arkhe-runtime/arkhe_runtime/aaca_gates.py`](../cognition/arkhe-runtime/arkhe_runtime/aaca_gates.py)
- Verificador offline do ledger de release: [`scripts/verify_release_evidence.py`](../scripts/verify_release_evidence.py)

**Checklist de fechamento (`Commercial GA`):**
- [ ] Pacote assinado (`arkhe-evidence-aaca-algorithmic-competence/v1`, com `authority: false`, `synthetic: false`, `trusted_base_manifest` válido e `signature` conforme `signature-envelope.v1.schema.json`) ingerido em `evidence/release-ledger/aaca/` e aprovado offline por `scripts/verify_release_evidence.py`.
- [ ] Lista não vazia de `algorithm_cards` (`AlgorithmCard v1`) com `id` em `A1..A23`, `family` em `F1..F7`, `invariant_derivation`, `adversarial_test.mechanism_removed` (AACA-I2), `impossibility_bound` (`VC | PAC | IDENTIFIABILITY | NFL`, AACA-I3), `problem_class` e `inductive_bias` (AACA-I8).
- [ ] Mapa explícito `gate_verdicts` cobrindo todos os nove gates `A-G0..A-G8` com `verdict: "PASS"` e `inferred_from_other_gate: false` — qualquer aprovação por inferência entre gates (`REJECTED_GATE_INFERENCE`) é rejeitada em modo *fail-closed* (`EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN`, AACA-I12).
- [ ] `epistemic_state` derivado exclusivamente de artefatos verificados (`EMPIRICALLY_TESTED`, `CALIBRATED_UNDER_SHIFT`, `FORMALLY_VERIFIED` ou `PRODUCTION_CONTAINED`); `FORMALLY_VERIFIED` sem `formal_proof_sha256` hexadecimal não nulo é rejeitado em modo *fail-closed* (`EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED`, AACA-I9).

---

## Verificação Automatizada de Manifesto e Drift

Execute na raiz do repositório para emitir o manifesto determinístico, sincronizar o resumo automático em `docs/STATUS.md` e validar o alinhamento entre código, evidências externas, [`packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md`](../packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md) (6 aprovações operacionais), workflows Windows assinados/atestados e `docs/STATUS.md`:

```bash
python3 scripts/check_release_gates.py --write-manifest --sync-status
python3 scripts/check_release_gates.py --check
```
