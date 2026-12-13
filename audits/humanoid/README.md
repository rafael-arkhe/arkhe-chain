# Ledger Assinado de Conformidade Humanóide (`audits/humanoid/`)

Este diretório **não aceita relatórios JSON estáticos não assinados** nem chaves estáticas Ed25519 versionadas no Git.

## Contrato de Atestação Keyless OIDC Sigstore (DSSE)

Toda evidência de conformidade humanóide é gerada dinamicamente em CI no commit `HEAD` de `rafael-arkhe/arkhe-chain`, assinada via **GitHub Actions OIDC + Sigstore (Fulcio/Rekor)** (`actions/attest`) com `predicateType = https://arkhe.io/attestations/humanoid-conformance/v1` e publicada na API GitHub Attestations:

1. `rafael-arkhe/arkhe-chain` → `aae_conformance_report.sigstore.json` (`AuthorizedActionExecutor`, `AAE-1..AAE-6`)
2. `rafael-arkhe/arkhe-chain` → `mgate_conformance_report.sigstore.json` (`MetacognitiveGate`, `MG-1..MG-7`)
3. `rafael-arkhe/arkhe-chain` (bancada **Jetson Orin HIL**, `self-hosted`) → `perception_conformance_report.sigstore.json` (`PerceptionCore`, `PC-1..PC-6`)
4. `rafael-arkhe/arkhe-chain` → `containment_conformance_report.sigstore.json` (`ContainmentGate`, `CG-1..CG-7`)
5. *(Opcional / advisory cross-repo)* `rafael-arkhe/arkhe` → `proof_release_conformance_report.sigstore.json` (`ProofReleaseVerifier`, `PRV-1..PRV-3`, não bloqueante para `READY_FOR_HARDWARE`)
6. *(Opcional / advisory cross-repo)* `rafael-arkhe/quadratic-agi` → `containment_secondary_conformance_report.sigstore.json` (`ContainmentGateSecondary`, `CG-3`, `CG-7`, não bloqueante para `READY_FOR_HARDWARE`)

Cada bundle Sigstore DSSE verificado comprova criptograficamente:
- Certificado efêmero X.509 emitido pelo Fulcio com extensões OIDC do GitHub Actions (`issuer`, `SAN URI` do workflow, `source_repository_uri`, `source_repository_digest`, `source_repository_ref`, `runner_environment`).
- Assinatura DSSE PAE válida sobre o Statement in-toto v1 contendo o predicado `humanoid-conformance-report/v1`.
- Registro no log de transparência Rekor (`tlogEntries`) com `integratedTime` dentro da janela de validade do certificado efêmero e dentro do TTL configurado.

## Segurança e Modo Fail-Closed

- **Zero chaves privadas estáticas**: nenhuma chave privada Ed25519 existe em segredos de CI ou em `trusted_keys.json` (aposentado).
- As identidades OIDC permitidas (repositório, URI de workflow, branch/tag e perfil de runner) são fixadas em `audits/humanoid/oidc_policy.json`.
- `scripts/consolidate_humanoid_conformance.py` falha fechado (`BLOCKED`, código de saída `1`) se qualquer atestação primária de `rafael-arkhe/arkhe-chain` estiver ausente, sem assinatura Sigstore, em formato legado Ed25519, adulterada, fora da política OIDC (branch/fork/workflow não autorizado), sem entrada Rekor válida, expirada (TTL excedido), divergente do `HEAD` / `release_manifest.json` ou sem comprovação de execução na bancada Jetson Orin HIL quando `--require-hil-runner` estiver ativo. Atestações secundárias cross-repo (`rafael-arkhe/arkhe` e `rafael-arkhe/quadratic-agi`) são avaliadas em modo advisory (não bloqueante).
