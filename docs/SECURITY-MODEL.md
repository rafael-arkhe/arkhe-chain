# Modelo de Segurança

## Segurança (Safety)
- nenhuma transição protegida sem evidência verificada;
- a cognição não possui chaves de assinatura;
- a cognição não possui gravador direto no WormGraph;
- a orquestração agenda, mas não pode autorizar;
- a parada de emergência é fail-closed.

## Vivacidade (Liveness)
Fail-closed não é vivacidade.
A recuperação exige caminhos de operador, redundância de backend e rotação de chaves documentada.

## Matriz Canônica de Fronteiras Zero-Trust, PKI/mTLS, KMS/HSM e PQC
O mapeamento normativo das 7 fronteiras críticas entre `rafael-arkhe/arkhe-chain` e `rafael-arkhe/quadratic-agi` — cobrindo identidade de workload (OIDC, IRSA, Azure Workload Identity, SPIFFE/mTLS, Ed25519 PeerId), custódia e ciclo de vida de chaves (`ExternalSecret`, requisitos KMS/HSM FIPS 140-3, rotação sem ruptura histórica), os 15 contextos normativos FIPS 204 sob `ContextPolicy::Strict` e a distinção explícita entre estado comprovado e lacunas abertas — está consolidado em:

- [`docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`](security/ZERO-TRUST-PKI-PQC-MATRIX.md)
- Checklist obrigatório de revisão arquitetural de segurança em PRs: [`.github/PULL_REQUEST_TEMPLATE.md`](../.github/PULL_REQUEST_TEMPLATE.md)

## Não-alegação importante
Este ambiente de referência não prova que a Camada de Cognição seja AGI,
nem que Dream-RSI, modelagem causal de mundo ou calibração metacognitiva funcionem.
