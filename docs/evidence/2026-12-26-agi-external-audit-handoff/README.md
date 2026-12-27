# Pacote de Handoff para Auditoria Externa — Candidato a AGI (`Arkhe`)

- **Branch base:** `origin/main` (`74bb6259fb3cdd91c9c70be46b4ad04e36c3aeff`)
- **Gerado em (UTC):** `2026-12-26T08:46:01Z`
- **Autoria do pacote:** geração determinística local (nenhuma autoauditoria ou aprovação externa declarada)
- **Estado global da arquitetura (`config/capability-status.json`):** `CANDIDATE_NOT_FROZEN`

> **Honestidade operacional (fail-closed):** este pacote prepara o terreno verificável para avaliação por **auditores externos independentes**. Ele **não** afirma que AGI foi demonstrada, **não** fecha os portões `M1`/`M4`/`EST-G0..EST-G6` e **não** substitui aprovação humana dos limiares `THRESHOLD_PENDING_VALIDATION`.

## 1. Conteúdo do Pacote

| Arquivo | Finalidade |
| --- | --- |
| [`README.md`](README.md) | Runbook de verificação independente, estado real dos portões e limitações conhecidas |
| [`B0-DOSSIER.md`](B0-DOSSIER.md) | Dossiê completo `B0-01..B0-20` mapeado ao estado real do repositório |
| [`THRESHOLD-RESOLUTION-MATRIX.md`](THRESHOLD-RESOLUTION-MATRIX.md) | Tabela auditável de todas as ocorrências `THRESHOLD_PENDING_VALIDATION` |
| [`threshold-matrix.json`](threshold-matrix.json) | Versão legível por máquina da matriz de limiares (`human_approval: PENDING`) |
| [`AUDITOR-REPORT-TEMPLATE.md`](AUDITOR-REPORT-TEMPLATE.md) | Formulário de devolução para o auditor externo assinar e reportar vereditos |
| [`verify_handoff.py`](verify_handoff.py) | Verificador offline stdlib de integridade SHA-256 e regras *fail-closed* |
| [`MANIFEST.sha256`](MANIFEST.sha256) | Digests SHA-256 dos artefatos do pacote e das especificações canônicas de referência |

## 2. Estado Real dos 8 Portões (`config/release-gates.json`)

| Portão | Descrição | `code_readiness` | `external_evidence` | `overall_status` |
| --- | --- | --- | --- | --- |
| `M1` | Gate 0 — Independent Third-Party Verification | `READY` | `OPEN` | `OPEN` |
| `M4` | Gate 1 — First External Paying Customer | `READY` | `OPEN` | `OPEN` |
| `salesforce_crm_bridge` | Salesforce CRM Bridge — Org Validation & Governance | `READY` | `OPEN` | `OPEN` |
| `onprem_operational_signoffs` | On-Prem Production Profile — 6 Pre-Onboarding Operational Sign-Offs | `READY` | `OPEN` | `OPEN` |
| `windows_signed_release` | Windows Signed Release — Authenticode & Cosign OIDC Attestation | `READY` | `OPEN` | `OPEN` |
| `podman_runtime_containment` | Podman 22-Vector Runtime Containment — Rootless crun & Cosign OIDC | `READY` | `OPEN` | `OPEN` |
| `acal_epistemic_qualification` | ACAL Epistemic Qualification — Tau Discipline & Multi-Seed Ablation | `READY` | `OPEN` | `OPEN` |
| `aaca_algorithmic_competence` | AACA Algorithmic Competence — AlgorithmCard v1, Gates A-G0..A-G8 & Derived Epistemic State | `READY` | `OPEN` | `OPEN` |

## 3. Como Verificar Offline (Auditor Externo)

Execute a partir da raiz do repositório, em ambiente limpo:

```bash
python docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py
python -m unittest scripts.tests.test_aaca_est001_canonical_spec
```

O verificador `verify_handoff.py` retorna código `0` somente se:
- todos os hashes de `MANIFEST.sha256` baterem byte a byte;
- `threshold-matrix.json` refletir exatamente todas as linhas e ocorrências de `THRESHOLD_PENDING_VALIDATION` em `docs/specs/AACA-EST-001-CANONICAL.md`;
- os 20 itens `B0-01..B0-20` e os 7 portões `EST-G0..EST-G6` estiverem presentes;
- não houver marcadores proibidos nem aprovações fabricadas com `EST-I12` violado.

## 4. Bloqueadores Externos Conhecidos nesta Data

- **GitHub Actions CI:** runs remotos bloqueados por limite/pagamento na conta (*Billing & plans*); verificação deve ser executada offline pelo auditor até a regularização.
- **Limiares `AACA-EST-001`:** **127** ocorrências (`124` linhas) seguem em `THRESHOLD_PENDING_VALIDATION` aguardando calibração e aprovação humana formal (`EST-I12`).
- **Execução externa de `Gate 0 / M1` e `EST-G5`:** requer equipe independente fora de `rafael-arkhe`.
- **Modelos/runtime real:** `barrier/arkhe-barrier` permanece com `runtime_verified=false` e `rsi-general` permanece `NOT_DEMONSTRATED` em `config/capability-status.json`.
