# Matriz Unificada de Fronteiras Zero-Trust, PKI/mTLS, KMS/HSM e PQC (FIPS 204)

Este documento é a **fonte canônica única** das fronteiras de confiança **Zero-Trust, PKI/mTLS, KMS/HSM e PQC (FIPS 204 ML-DSA-65/87)** entre `rafael-arkhe/arkhe-chain` e `rafael-arkhe/quadratic-agi`.

> **Disciplina Epistêmica:** Todas as células distinguem explicitamente o **Estado Atual Comprovado** (implementado e verificável no código/infraestrutura versionada) da **Lacuna Aberta** (requisito de produção ainda não ativado ou pendente de validação em ambiente real). Não se declara HSM FIPS 140-3, malha SPIFFE/mTLS ou custódia distribuída ativa onde ela ainda não existe.

---

## 1. Matriz Canônica das 7 Fronteiras Críticas

| Fronteira | Identidade de Workload | Custódia e Ciclo de Vida de Chaves | Domínios Criptográficos PQC | Estado Atual Comprovado | Lacuna Aberta |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ingress Edge** | TLS público (Cloudflare LB + Caddy/Envoy); sem identidade mTLS de cliente no edge público. | Certificados TLS gerenciados na borda (`ops/enterprise/Caddyfile`, `ingress.tlsSecret` em `arkhe-service`); rotação via ACME/gestor de certificados sem segredos literais em Git. | Não aplicável ao handshake TLS 1.3 de borda atual (negociação híbrida X25519MLKEM768 depende do provedor/proxy de borda). | `ops/enterprise/Caddyfile` (HSTS, `no-store` em `/api/*`, bloqueio `404` em `/api/metrics`, `max_size 10MB`), `ops/otel/envoy.yaml` e `ops/multicloud/infra/modules/global-lb` (Cloudflare LB) validados em `ops/multicloud/tests/test_infra_manifests.py`. | Ativação e validação contínua de KEM híbrido PQC no TLS de borda e mTLS opcional para parceiros B2B/govtech em ambiente real. |
| **Data Plane HTTP/API** | Emissor OIDC comum; **IRSA** habilitado no AWS EKS (`enable_irsa = true`); **Azure Workload Identity** e OIDC habilitados no AKS (`workload_identity_enabled = true`, `oidc_issuer_enabled = true`); admissão de imagens via Sigstore Policy Controller (identidade keyless OIDC exata, sem wildcards). | Sincronização declarativa via **External Secrets Operator** (`external-secrets.io/v1beta1` `ExternalSecret`, `creationPolicy: Owner`, `deletionPolicy: Retain`, `refreshInterval` configurável) com backends **HashiCorp Vault**, **AWS Secrets Manager** (IRSA) e **Azure Key Vault** (Workload Identity). Sem credenciais hardcoded em `values*.yaml`. | Verificação de recibos e políticas assinadas sob `ContextPolicy::Strict` usando os contextos de `quadratic-agi/spec/fips-204-contexts-v1.md` (`evidential-v2`, `evidential-v3`, `afir-v2`, `c2pa-claim-v1`, `receipt-envelope-v1`). | `NetworkPolicy` default-deny (`Ingress` + `Egress`, DNS explícito porta 53), `ClusterImagePolicy` fail-closed, `ExternalSecret` fail-closed e clusters EKS/AKS privados auditados por `ops/multicloud/scripts/check_cloud_security_soc.py` e `.github/workflows/multicloud-validate.yml`. | Malha **SPIFFE/SPIRE + mTLS** leste-oeste entre pods ainda **não implantada** no chart `arkhe-service`; `externalSecrets.enabled` permanece `false` por padrão para retrocompatibilidade local e exige habilitação explícita por ambiente. |
| **IPC/Unix Socket & MCP** | Sockets Unix locais (`UnixListener` em `p2p/services/governance-sidecar/src/ipc.rs`, volume compartilhado `/run/arkhe` em `arkhe-service`) e autenticação delegada **HMAC-SHA256** com janela de tempo (`X-Arkhe-Signature`, skew máximo `60s` em `cognition/arkhe-runtime/arkhe_runtime/broker_service.py`); servidores MCP (`arkhe-provenance-mcp`) operam em modo **não custodial**. | Segredos HMAC-SHA256 injetados via Secret externo / `ExternalSecret` sem gravação em disco efêmero; MCP não detém chaves privadas de assinatura. | Servidores MCP verificam assinaturas FIPS 204 sob `ContextPolicy::Strict` (`wormgraph-v1`, `afir-v2`, `rfc0002-v1`, `c2pa-claim-v1`, `receipt-envelope-v1`), rejeitando contexto vazio (`b""`). | Autenticação HMAC-SHA256 com validação temporal no `broker_service.py`, codec tipado autenticado em `DeepInfer` (`mq_codec.py`), modo não custodial do `arkhe-provenance-mcp` e alertas SLO para RPC TCP/mTLS/Unix-socket em `ops/prometheus/slo-rules.yml`. | Autenticação por identidade de processo/socket (`SO_PEERCRED` estrito + **SPIFFE/mTLS** para RPCs entre nós) e rotação automatizada sem downtime de chaves HMAC entre múltiplos pods ainda pendentes. |
| **RAG & Cognition Boundary** | Identidade de workload isolada sem permissão de assinatura ou escrita direta no ledger; separação estrita entre planos de cognição (`cognition/arkhe-runtime`, `cognition/arkhe-rag`, `quadratic-agi/packages/agi-core`, `agi-n1-stages`) e autoridade de execução. | **Zero custódia de chaves de assinatura na cognição** (invariante de `docs/SECURITY-MODEL.md`): a cognição não possui chaves privadas nem gravador direto no WormGraph; credenciais de bancos/vetores (`pgvector`) geridas exclusivamente por `ExternalSecret`/KMS do provedor. | Consumidores cognitivos submetem apenas propostas/provas; qualquer verificação de atestados ou pacotes de evidência usa `ContextPolicy::Strict` (`evidential-v2`, `evidential-v3`, `afir-v2`). | Invariantes de não-custódia e separação de responsabilidades documentados em `docs/SECURITY-MODEL.md` e testados em `cognition/arkhe-runtime/tests/test_gate_invariants.py`, `test_lifelong_attestation.py` e suíte `quadratic-agi/tests/` (`TCB_ISOLATION_VIOLATION`). | Isolamento criptográfico por enclave (TEE/Confidential Computing) para inferência sensível e enforcement automatizado de mTLS entre `arkhe-rag` e serviços de modelo (vLLM/Ollama) ainda não ativos em produção. |
| **Evidence Plane & WormGraph** | Autoridade de escrita única garantida por fencing transacional PostgreSQL com logins distintos por escritor (`aws_writer`, `azure_writer`) e triggers de `epoch`; replicador autentica manifestos Ed25519 e bundles Sigstore/Cosign com `TrustedRoot` pinado. | Armazenamento append-only com **S3 Object Lock** + **Azure Blob immutability**, uploads condicionais e políticas IAM de negação para deleção/sobrescrita; requisitos **KMS/HSM FIPS 140-3** para chaves de checkpoint e replicação, com preservação de chaves públicas históricas para verificação de `AKGCHNS5`/`AKGCHNS6`/`AKGCHNS7` e provas MMR. | Domínios FIPS 204 ML-DSA-65 ativos sob `ContextPolicy::Strict`: `wormgraph-v1`, `evidential-v2`, `evidential-v3`, `afir-v2`, `rfc0002-v1`, `c2pa-claim-v1`, `rbb-evidence-v3`, `rbb-attest-v1`, `receipt-envelope-v1`. | `PgWormGraph::export_replica_snapshot`, fencing PostgreSQL (`fencing_postgres`), gates Rust MMR + Cosign/Rekor, e módulos Terraform `ops/multicloud/infra/modules/evidence-storage` validados em CI (`multicloud-validate.yml`). | Custódia real das chaves de assinatura de `ReplicaBundle` e `SignedCheckpoint` em **KMS/HSM FIPS 140-3 Nível 3+** ainda **não ativa** no repositório; rotação automatizada com dupla ancoragem em Rekor e revogação com CRL/OCSP distribuída pendentes. |
| **P2P/Consensus & Signers** | Identidade de rede libp2p derivada de **Ed25519 PeerId**; validadores autenticam propostas e precommits nos domínios `AKG:CHAIN:PROPOSER:v1`, `AKG:CHAIN:PRECOMMIT:v4` e remetentes em `AKG:CHAIN:SENDER:v1` (`p2p/` em `arkhe-chain`). | Requisitos normativos de `docs/seguranca_chaves.md`: hardware certificado **FIPS 140-3 Nível 3/4**, material não exportável, permissão mínima `kms:Sign`, quarentena de 30 dias (*Key Deletion Protection*) e rotação sem ruptura de consenso/histórico. | Domínios FIPS 204 ativos sob `ContextPolicy::Strict`: `chain-mldsa65-v1` (`AKG:CHAIN:MLDSA65:v1`), `pqc-mldsa87-v1` (ML-DSA-87), `hybrid-pqc-v1`, `arkhe-pqc-v1`, `identity-v1`, `aid-v1`. | Assinatura dupla Ed25519 + ML-DSA-65 validada nos testes determinísticos (`arkhe-chain-gate.yml`: `c1_reorg`, `c2_canonical_vote`, `audit_bundle`), parada de emergência fail-closed (`emergency.halt`) e separação estrita de domínio `Fips204Context::ALL`. | Conforme `docs/seguranca_chaves.md`, o processo do nó ainda mantém a chave Ed25519 do proponente **em memória**; **não há HSM FIPS 140-3**, enclave Nitro/SEV-SNP/SGX, nem roster distribuído k-de-n validado em produção. |
| **On-Chain EVM/CosmWasm & Relayers** | Contratos imutáveis sem proxy (`contracts/agievm/`, `contracts/agi-n1/`, `contracts/bridges/ArkheValidityBridge.sol` com `governance` imutável; `contracts/cosmwasm/*` em `arkhe-chain`) consumidos por relayers e clientes independentes (`quadratic-agi/packages/agievm-client`, `arkhe-juno-relayer`, `tools/agievm_verifier`). | Chaves de governança EVM/multisig (Gnosis Safe + timelock recomendado) restritas a operações explícitas (`setVerifier` auditável via `VerifierUpdated`); chaves de relayer devem residir em **KMS/HSM** com limite de orçamento/gás e rotação sem invalidar recibos já ancorados. | Verificação on-chain via `ISignatureVerifier` (ECDSA low-s), `SignatureVerifierRouter` e `PqStarkVerifierAdapter` (FN-DSA adiado); ancoragem de provas BN254 Groth16 (`bn254-groth16-verifier`, `receipt-anchor`) vinculadas a envelopes assinados com contextos FIPS 204 (`receipt-envelope-v1`, `rbb-attest-v1`). | Paridade de ABIs e contratos verificada em CI (`check_agievm_abi_drift.py`, `agievm-contracts.yml`, `agi-n1-stage0.yml`, `cosmwasm-contracts.yml`, `test_verify_receipt.py` isolado de `agi_core`). | Custódia KMS/HSM para chaves quentes do `arkhe-juno-relayer` e `agievm-client` em produção, multisig real com timelock em mainnet e verificação nativa FN-DSA on-chain ainda pendentes. |

---

## 2. Custódia de Chaves, KMS/HSM e Política de Rotação/Revogação sem Ruptura Histórica

1. **Segredos Operacionais de Runtime (`ExternalSecret`):**
   - Nenhum segredo literal pode ser versionado em Git ou `values*.yaml`.
   - Em clusters EKS/AKS, a sincronização declarativa utiliza `external-secrets.io/v1beta1` (`ExternalSecret` em `ops/multicloud/charts/arkhe-service/templates/external-secret.yaml`) com `creationPolicy: Owner`, `deletionPolicy: Retain`, `refreshInterval` explícito e validação fail-closed entre `externalSecrets.targetSecretName` e `configSecret`.
   - Backends suportados: **HashiCorp Vault** (auth Kubernetes/JWT), **AWS Secrets Manager** (via IRSA) e **Azure Key Vault** (via Azure Workload Identity).
2. **Requisitos de KMS/HSM (FIPS 140-3):**
   - Chaves privadas de validadores, checkpoints do Evidence Plane, relayers e governança exigem módulos certificados **FIPS 140-3 Nível 3+** (ou Computação Confidencial com atestação remota verificável para primitivas ML-DSA-65/87 enquanto o silício HSM nativo não estiver disponível no provedor), com material não exportável, permissão IAM restrita a `kms:Sign` e proteção contra exclusão imediata (quarentena mínima de 30 dias).
   - **Estado atual (honestidade epistêmica):** esses controles KMS/HSM estão especificados como requisitos obrigatórios em `docs/seguranca_chaves.md` e nesta matriz, mas ainda **não estão provisionados/validados** no runtime atual do repositório.
3. **Rotação e Revogação sem Ruptura Histórica:**
   - **Separação entre emissão e verificação histórica:** revogar ou rotacionar uma chave impede imediatamente novas assinaturas/propostas (`NotProposer`, `BadProposerSignature` ou recusa de admissão), mas preserva o registro imutável das chaves públicas anteriores vinculadas a altura de bloco, `epoch` ou timestamp de âncora.
   - **Continuidade de auditoria:** arquivos históricos (`AKGCHNS5`, `AKGCHNS6`, `AKGCHNS7`), árvores MMR do WormGraph e recibos AFiR/C2PA continuam verificáveis contra o conjunto de chaves vigente no momento da emissão, sem reescrever histórico nem exigir re-assinatura retroativa.
   - **Resposta a comprometimento:** revogação imediata da permissão `kms:Sign` / `ExternalSecret`, ativação de `emergency.halt=true` (fail-closed) quando houver suspeita de comprometimento de consenso, e registro de incidente seguindo `ops/runbooks/ir-playbooks.md` e alertas `ops/prometheus/soc-security-rules.yml`.

---

## 3. Domínios Criptográficos PQC — Os 15 Contextos Normativos FIPS 204

Toda assinatura e verificação **FIPS 204 (ML-DSA-65 e ML-DSA-87)** na pilha Arkhe opera sob **`ContextPolicy::Strict`** por padrão, exigindo contexto `ctx` não vazio (`1..=255` bytes) e rejeitando em modo fail-closed o contexto legado vazio (`b""`) ou qualquer divergência de domínio.

A especificação normativa completa reside em [`quadratic-agi/spec/fips-204-contexts-v1.md`](https://github.com/rafael-arkhe/quadratic-agi/blob/create-quadratic-agi-repo-10910192364603196741/spec/fips-204-contexts-v1.md) (espelhando `rafael-arkhe/arkhe/docs/FIPS-204-CONTEXTOS.md`). Abaixo está o mapeamento canônico dos **15 contextos ativos (`Fips204Context::ALL`)** por fronteira:

| # | Identificador (`fips-204-contexts-v1.md`) | Representação ASCII (`ctx`) | Algoritmo | Fronteira Primária |
| ---: | :--- | :--- | :--- | :--- |
| 1 | `wormgraph-v1` | `"arkhe-wormgraph-v1"` | ML-DSA-65 | Evidence Plane & WormGraph |
| 2 | `evidential-v2` | `"arkhe-evidential-v2"` | ML-DSA-65 | Evidence Plane & WormGraph / Data Plane HTTP/API |
| 3 | `evidential-v3` | `"arkhe-evidential-v3"` | ML-DSA-65 | Evidence Plane & WormGraph / Data Plane HTTP/API |
| 4 | `afir-v2` | `"arkhe-afir-v2"` | ML-DSA-65 | Evidence Plane & WormGraph / IPC/Unix Socket & MCP |
| 5 | `rfc0002-v1` | `"arkhe-rfc0002-v1"` | ML-DSA-65 | Evidence Plane & WormGraph / IPC/Unix Socket & MCP |
| 6 | `c2pa-claim-v1` | `"arkhe-c2pa-claim-v1"` | ML-DSA-65 | Evidence Plane & WormGraph / Data Plane HTTP/API |
| 7 | `rbb-evidence-v3` | `"ARKHE_RBB_EVIDENCE_V3"` | ML-DSA-65 | Evidence Plane & WormGraph |
| 8 | `rbb-attest-v1` | `"ARKHE_RBB_ATTEST_V1"` | ML-DSA-65 | Evidence Plane & WormGraph / On-Chain EVM/CosmWasm & Relayers |
| 9 | `chain-mldsa65-v1` | `"AKG:CHAIN:MLDSA65:v1"` | ML-DSA-65 | P2P/Consensus & Signers |
| 10 | `receipt-envelope-v1` | `"arkhe-receipt-envelope-v1"` | ML-DSA-65 | Evidence Plane & WormGraph / On-Chain EVM/CosmWasm & Relayers |
| 11 | `hybrid-pqc-v1` | `"arkhe-hybrid-pqc-v1"` | ML-DSA-65 | P2P/Consensus & Signers |
| 12 | `pqc-mldsa87-v1` | `"arkhe-pqc-mldsa87-v1"` | ML-DSA-87 | P2P/Consensus & Signers |
| 13 | `arkhe-pqc-v1` | `"arkhe-pqc-v1"` | ML-DSA-65 | P2P/Consensus & Signers |
| 14 | `identity-v1` | `"arkhe-identity-v1"` | ML-DSA-65 | P2P/Consensus & Signers |
| 15 | `aid-v1` | `"arkhe-aid-v1"` | ML-DSA-65 | P2P/Consensus & Signers |

### Política de Auditoria Legada (`ContextPolicy::LegacyAudit`)

- **Produção:** sempre `ContextPolicy::Strict`; nenhum manifesto de produção ou bundle WASM pode habilitar `legacy-fips204-context-audit` por padrão.
- **Auditoria opt-in:** apenas para verificação histórica de artefatos pré-migração, emitindo alertas estruturados obrigatórios (`OVB_LEGACY_CONTEXT_USED`, `RFC0002_LEGACY_EMPTY_CONTEXT_USED`, `PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED`).
- **Encerramento programado (`sunset_date`):** `2027-06-30` (`ARKHE-FIPS204-LEGACY-SUNSET`).

---

## 4. Verificação Mecânica em CI e Governança de PRs

- **Auditoria automatizada:** `ops/multicloud/scripts/check_cloud_security_soc.py` valida em modo fail-closed a existência desta matriz, todas as 6 colunas obrigatórias, as 7 fronteiras críticas, as referências a `ExternalSecret`, `FIPS 204`, `KMS/HSM`, `mTLS`, `ContextPolicy::Strict` e `fips-204-contexts-v1.md`, o vínculo em `docs/SECURITY-MODEL.md` e a presença da seção **Revisão Arquitetural de Segurança** em `.github/PULL_REQUEST_TEMPLATE.md`.
- **Teste negativo obrigatório:** `ops/multicloud/tests/test_security_architecture.py::test_missing_zero_trust_matrix_or_pr_template_fails_audit` comprova que a remoção desta matriz ou da seção de segurança do template de PR faz a auditoria falhar imediatamente.
- **Referências cruzadas:**
  - `docs/SECURITY-MODEL.md`
  - `docs/seguranca_chaves.md`
  - `ops/multicloud/docs/ARCHITECTURE.md`
  - `quadratic-agi/spec/fips-204-contexts-v1.md`
  - `.github/PULL_REQUEST_TEMPLATE.md`
