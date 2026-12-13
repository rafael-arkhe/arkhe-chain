# Ledger Assinado de Conformidade Humanóide (`audits/humanoid/`)

Este diretório **não aceita mais relatórios JSON estáticos não assinados** versionados no Git.

## Contrato de Atestação (`humanoid-conformance-attestation/v1`)

Toda evidência de conformidade humanóide é gerada dinamicamente em CI no commit `HEAD` de cada repositório e encapsulada em um envelope JSON assinado com **Ed25519** (`*.attestation.json`):

1. `rafael-arkhe/arkhe-chain` → `aae_conformance_report.attestation.json` (`AAE-1..AAE-6`)
2. `rafael-arkhe/arkhe-chain` → `mgate_conformance_report.attestation.json` (`MG-1..MG-7`)
3. `rafael-arkhe/arkhe-chain` (bancada **Jetson Orin HIL**) → `perception_conformance_report.attestation.json` (`PC-1..PC-6`)
4. `rafael-arkhe/arkhe-chain` → `containment_conformance_report.attestation.json` (`CG-1..CG-7`)
5. `rafael-arkhe/quadratic-agi` → `containment_secondary_conformance_report.attestation.json` (verificação secundária de `ContainmentGate`: `CG-3` e `CG-7`)

Cada envelope inclui:
- `schema_version`: `humanoid-conformance-attestation/v1`
- `repository` e `repository_url`
- `commit_sha`: SHA-1 exato de 40 caracteres do `HEAD` auditado
- `generated_at_utc`: timestamp UTC dinâmico da execução
- `runner_environment`: metadados do runner (`hardware_profile`, `hil_verified`, `vision_backend`, `runner_arch`, `run_id`)
- `payload`: relatório `humanoid-conformance-report/v1`
- `signature`: assinatura Ed25519 em Base64 sobre a serialização canônica com separação de domínio `ARKHE:HUMANOID:CONFORMANCE:ATTESTATION:v1\0`

## Segurança e Modo Fail-Closed

- Chaves privadas Ed25519 **nunca** são armazenadas neste repositório; permanecem exclusivamente em segredos OIDC/KMS isolados de CI (`HUMANOID_CONFORMANCE_SIGNING_KEY_PEM`), com pares independentes para `ci-arkhe-chain-ed25519-v1` (`rafael-arkhe/arkhe-chain`) e `ci-quadratic-agi-ed25519-v1` (`rafael-arkhe/quadratic-agi`).
- Apenas chaves públicas confiáveis com `status: "active"` são aceitas em `trusted_keys.json`.
- `scripts/consolidate_humanoid_conformance.py` falha fechado (`BLOCKED`, código de saída `1`) se qualquer relatório estiver sem assinatura, adulterado, expirado (TTL excedido), fora do `HEAD` do manifesto de release dos 2 repositórios (`rafael-arkhe/arkhe-chain` e `rafael-arkhe/quadratic-agi`) ou sem comprovação de execução na bancada Jetson Orin HIL quando `--require-hil-runner` estiver ativo.
