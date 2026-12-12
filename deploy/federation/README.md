# Federação gRPC das Cinco Camadas (`arkhe.federation.v1`)

Este diretório contém o manifesto Docker Compose e os artefatos de implantação para executar a malha federada das cinco camadas entre `rafael-arkhe/arkhe` (`safe-core-monorepo`) e `rafael-arkhe/arkhe-chain`.

## Arquitetura dos Serviços

1. **Camada 1 — Intenção (`WorkIntent`)**: recebida pelo gateway HTTP `POST /v1/federated/work` do `arkhe-runtime` com digest BLAKE3 canônico e assinatura Ed25519 verificados em modo fail-closed.
2. **Camada 2 — Cognição (`arkhe-cognition`)**: servidor gRPC mTLS sobre `arkhe-agi` (`safe-core-monorepo/crates/arkhe-federation-services`) emitindo `CognitiveProposal` assinada.
3. **Camada 3 — Verificação Formal (`arkhe-lean-verifier`)**: servidor gRPC mTLS isolado sobre `arkhe-agi-lean-bridge` emitindo `FormalVerdict` com `AgiVerdictCode` assinado.
4. **Camada 4 — Contenção e Proveniência (`arkhe-runtime` + `postgres` + `arkhe-evidence-anchor`)**: valida contenção via `ContainmentGate`, grava `EvidenceEnvelope` no `PgWormGraph` e ancora opcionalmente em paralelo via `arkhe-evidence-client` (`arkhe-evidence-anchor`).
5. **Camada 5 — Execução e Recibo (`ExecutionReceipt`)**: dispara o executor somente após aprovação formal e contenção, retornando um recibo validado offline por `arkhe-verify-core::federation`.

## Execução com Docker Compose

```bash
export ARKHE_REPO_PATH=/caminho/para/arkhe
docker compose -f deploy/federation/docker-compose.yml up --build
```

## Validação de Contrato Entre Repositórios

```bash
python3 scripts/verify_federation_contract.py /caminho/para/arkhe /caminho/para/arkhe-chain
```
