# Ledger Imutável de Evidências de Release (`evidence/release-ledger/`)

Este diretório armazena exclusivamente pacotes de evidências criptograficamente assinados e verificados offline por [`scripts/verify_release_evidence.py`](../../scripts/verify_release_evidence.py).

## Estrutura por Portão

| Subdiretório | Schema Canônico | Portão de Release |
|---|---|---|
| `m1/` | `arkhe-evidence-m1-audit/v1` | `M1` — Auditoria independente Gate 0 (exigido para `Technical Preview` e `Commercial GA`) |
| `m4/` | `arkhe-evidence-m4-payment/v1` | `M4` — Primeiro cliente pagante externo (`Commercial GA`) |
| `salesforce/` | `arkhe-evidence-salesforce-sandbox/v1` | `salesforce_crm_bridge` — Validação real em org sandbox (`Commercial GA`) |
| `windows/` | `arkhe-evidence-windows-release/v1` | `windows_signed_release` — Assinatura Authenticode + Cosign OIDC (`Commercial GA`) |
| `podman/` | `arkhe-evidence-podman-containment/v1` | `podman_runtime_containment` — Suíte completa de 22 vetores com `runtime_verified: true` (`Commercial GA`) |
| `onprem/` | `arkhe-evidence-onprem-rehearsals/v1` | `onprem_production_profile` — 6 aprovações operacionais no host do cliente (`Commercial GA`) |
| `acal/` | `arkhe-evidence-acal-epistemic-qualification/v1` | `acal_epistemic_qualification` — Qualificação epistêmica ACAL com disciplina `τ` e ablação multi-seed (`Commercial GA`) |
| `aaca/` | `arkhe-evidence-aaca-algorithmic-competence/v1` | `aaca_algorithmic_competence` — Competência algorítmica AACA (`AlgorithmCard v1`, gates `A-G0..A-G8` e `epistemic_state` derivado; `Commercial GA`) |
| `onprem-staging/` | `arkhe-evidence-onprem-rehearsals/v1` (`environment_tier: "ephemeral_staging"`) | Ensaios efêmeros de pré-onboarding (não fecham o portão de produção) |
| `pol-g1/` | `arkhe.pol-g1.concentration-bounds.v1` | `POL-G1` — Limites segmentados de concentração econômica HHI |
| `pol-g2/` | `arkhe.pol-g2.economic-regime.v1` | `POL-G2` — Observação empírica de regime político-econômico |
| `pol-g3/` | `arkhe.pol-g3.human-atrophy-residual.v1` | `POL-G3` — Sondas longitudinais de atrofia humana e direitos residuais |

## Regras de Ingestão (Fail-Closed)

1. Utilize o workflow guiado [`.github/workflows/evidence-intake.yml`](../../.github/workflows/evidence-intake.yml) ou a CLI [`scripts/intake_release_evidence.py`](../../scripts/intake_release_evidence.py) para abrir um pull request verificado.
2. Nunca envie evidências sintéticas, faturas `draft`, fixtures `gate0-lab` ou autoauditorias do autor (`rafael-arkhe`).
3. Todo bundle `M1/Gate 0` (`m1/`) e `M4/Gate 1` (`m4/`) deve declarar o manifesto de base confiável (`trusted_base_manifest`, schema [`trusted-base-manifest.v1.schema.json`](../../schemas/release-evidence/trusted-base-manifest.v1.schema.json)) contendo `source_hash`, `binary_hash`, `proof_hash`, `compiler_version`, `trusted_keys`, `gate_id` e classificação epistêmica `tau_classification` (`CONFIRMADO` exige atestação; `HIPÓTESE` e `NÃO ENCONTRADO` são bloqueados para fechamento de portão).
4. Após ingestão, `config/release-gates.json` e `docs/STATUS.md` são sincronizados automaticamente por `python3 scripts/check_release_gates.py --sync`.
