# Arkhe Custody — Serviço de Custódia Criptográfica Multi-Trilho (`arkhe-custody`)

Serviço HTTP dedicado em Rust (membro do workspace Cargo raiz em [`Cargo.toml`](Cargo.toml)) que sela compromissos *digest-only* em múltiplos trilhos criptográficos, produzindo pacotes de custódia verificáveis offline sem expor chaves privadas brutas em variáveis de ambiente.

## O que este serviço faz (em termos simples)

Quando uma aplicação (como `arkhe-ask`) precisa provar **o que existia**, **quando existia** e **quem selou** um registro sem trafegar o conteúdo bruto do documento, ela envia apenas os *digests* criptográficos para o `arkhe-custody`. O serviço coordena e persiste em PostgreSQL (com isolamento por *tenant* via RLS) um pacote autocontido (`MultiRailCustodyBundle`) que combina:

1. **Verificação de checkpoint de snapshot assinado** (`arkhe-verify-core`).
2. **Assinatura remota de checkpoint via KMS/HSM (`Ed25519`)** — o daemon recusa inicialização se detectar variáveis de ambiente com chave privada bruta de Bitcoin.
3. **Carimbo do tempo RFC 3161 (TSA)** com colateral fresco de revogação **CRL/OCSP** embutido em `CMS SignedData.crls`.
4. **Ancoragem pública opcional em Sigstore Rekor** (provas de inclusão `hashedrekord`).
5. **Ancoragem pública opcional em Bitcoin (`OP_RETURN`)** via assinatura **PSBT/HSM** com provas SPV verificáveis offline.
6. **Compensação semântica idempotente** (*tombstones* assinados via KMS vinculados a `saga_id`).

> **Postura fail-closed:** o serviço conecta-se ao PostgreSQL com papel de privilégio mínimo sem executar DDL/migrações em tempo de execução, valida URLs de saída com controle de egress seguro (`arkhe-core`), rejeita credenciais inválidas ou conflitos de `Idempotency-Key` (`409 Conflict`) e falha fechado caso a verificação offline do pacote selado falhe (`422`).

## Estrutura da pasta

| Caminho | Papel |
| --- | --- |
| [`Cargo.toml`](Cargo.toml) | Manifesto do crate `arkhe-custody` (Axum, SQLx, `arkhe-chain`, `arkhe-core`, `arkhe-sql`, `arkhe-verify-core`, `arkhe-health`, `arkhe-telemetry`). |
| [`openapi.json`](openapi.json) | Contrato OpenAPI 3.1.0 da API HTTP (`Arkhe Custody Multi-Rail Proof Service HTTP API`). |
| [`src/main.rs`](src/main.rs) | Binário standalone do daemon (`127.0.0.1:8090` por padrão), carregamento de variáveis de ambiente e inicialização fail-closed. |
| [`src/lib.rs`](src/lib.rs) | Biblioteca principal e enum `CustodyError`. |
| [`src/service.rs`](src/service.rs) | Rotas HTTP, autenticação `BearerAuth`, idempotência, validação de egress e orquestração dos trilhos KMS/TSA/Rekor/Bitcoin. |
| [`src/bundle.rs`](src/bundle.rs) | Montagem e verificação offline do `MultiRailCustodyBundle`. |
| [`src/revocation.rs`](src/revocation.rs) | Coleta e validação de colateral CRL/OCSP para o carimbo RFC 3161. |
| [`src/store.rs`](src/store.rs) | Persistência PostgreSQL (`PgCustodyStore`) com isolamento por `x-tenant-id`. |
| [`src/worker.rs`](src/worker.rs) | Worker assíncrono (`AnchorWorker`) para varredura e conclusão de ancoragens externas pendentes. |
| [`migrations/`](migrations/) | Migrações SQL de `custody_records`, políticas RLS e índice parcial de registros pendentes de ancoragem. |
| [`tests/`](tests/) | Testes de integração: contrato OpenAPI, ciclo de vida, multi-trilho E2E, selagem paralela/worker, saúde/shutdown e isolamento RLS. |

## Endpoints HTTP ([`openapi.json`](openapi.json))

Todas as rotas da API exigem autenticação `BearerAuth` (exceto sondas de saúde configuradas no roteador):

| Método | Rota | Finalidade |
| --- | --- | --- |
| `POST` | `/v1/custody/commit` | Sela um compromisso *digest-only* em KMS Ed25519, RFC 3161 TSA e trilhos públicos configurados (suporta `x-tenant-id` e `Idempotency-Key`). |
| `GET` | `/v1/custody/proofs/{receipt_id}` | Recupera o `MultiRailCustodyBundle` verificável offline para o *tenant* (`x-tenant-id` obrigatório; suporta `ETag` / `If-None-Match` com `304 Not Modified`). |
| `POST` | `/v1/custody/proofs/{receipt_id}/anchor` | Dispara ou retoma a ancoragem pública (Rekor/Bitcoin) de uma prova já selada. |
| `POST` | `/v1/custody/proofs/{receipt_id}/compensate` | Registra um *tombstone* de compensação semântica idempotente assinado via KMS e vinculado a `saga_id`. |

## Variáveis de ambiente principais ([`src/main.rs`](src/main.rs))

- **Obrigatórias:** `DATABASE_URL`, `ARKHE_CUSTODY_TOKEN`, `ARKHE_KMS_ENDPOINT`, `ARKHE_KMS_TOKEN`, `ARKHE_TSA_URL`, `ARKHE_SNAPSHOT_PUBKEY_HEX` (64 hex chars, chave pública Ed25519), `ARKHE_TSA_ROOT_DER_B64`.
- **Rede e operação:** `ARKHE_CUSTODY_BIND` (padrão `127.0.0.1:8090`), `ARKHE_KMS_KEY_ID` (padrão `arkhe-custody-v1`), `ARKHE_TSA_TOKEN`, `ARKHE_REQUIRE_REVOCATION_COLLATERAL`, `ARKHE_ALLOWED_REVOCATION_HOSTS`, `ARKHE_ANCHOR_SWEEP_TENANTS`, `ARKHE_EAGER_EXTERNAL_ANCHORING`.
- **Trilhos públicos opcionais:** `ARKHE_REKOR_URL`, `ARKHE_REKOR_PUBKEY_PEM_B64`, `ARKHE_REKOR_ORIGIN`, `ARKHE_REKOR_TRUSTED_ROOT_JSON`, `ARKHE_BTC_RPC_URL`, `ARKHE_BTC_RPC_TOKEN`, `ARKHE_BTC_HSM_URL`, `ARKHE_BTC_HSM_TOKEN`.

## Execução de testes e verificação

A partir da raiz do monorepo (workspace Cargo unificado):

```bash
# Compilar e executar a suíte de testes do crate
cargo test -p arkhe-custody

# Validar contrato OpenAPI e ciclo de vida com lockfile travado
cargo test --locked -p arkhe-custody --test openapi_contract
cargo test --locked -p arkhe-custody --test multi_rail_e2e

# Verificação de formatação e lint estrito
cargo fmt -p arkhe-custody -- --check
cargo clippy -p arkhe-custody --all-targets --locked -- -D warnings
```
