# `ReceiptAnchor` — CosmWasm na Juno com `x/feepay` e Ponte Axelar GMP (v1.5)

Contrato CosmWasm responsável por ancorar recibos imutáveis de execução do `ActionGate` na rede **Juno**, utilizando o módulo nativo `x/feepay` para patrocínio de taxas de gás (`--fees 0ujuno` com `wallet_limit = 100`), verificação estrita `is_low_s` (`REJECTED_HIGH_S_SIGNATURE`) antes de `secp256k1_verify`, rate limiting por emissor (`REJECTED_RATE_LIMIT_EXCEEDED`), allowlist de relayers (`REJECTED_UNAUTHORIZED_RELAYER`), encadeamento monotônico (`sequence`, `parent_hash`, `mmr_root` Keccak-256 compatível com `WormGraphReceiptAnchor.sol`) e um hook inativo para futura ativação do Axelar GMP via governança sem migração de estado.

- Patrocínio de taxas via módulo nativo `x/feepay` com `wallet_limit = 100` (aplicado via `junod tx feepay update-wallet-limit`).
- Verificação explícita `is_low_s` (`s <= SECP256K1_HALF_N`) estritamente antes de `deps.api.secp256k1_verify`, rejeitando assinaturas maleáveis com `REJECTED_HIGH_S_SIGNATURE`.
- Allowlist de relayers gerenciada por governança (`allowed_relayers`), rejeitando remetentes não listados com `REJECTED_UNAUTHORIZED_RELAYER`.
- Limite de taxa por emissor em janelas de época fixas (`rate_limit`, padrão `100` recibos por época de `3600s`), rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED`.
- Sequência monotônica, encadeamento por `parent_hash`, imutabilidade WORM contra duplicatas e raiz MMR determinística (`keccak256`) compatível com `contracts/agievm/src/WormGraphReceiptAnchor.sol`.
- Handler Axelar GMP (`ExecuteMsg::ExecuteAxelarGmp`) com allowlist de cadeia/endereço de origem e declaração explícita de confiança (`axelar-trust-declaration.v1.json`) especificando **50 validadores Axelar** (**48 ativos**), **votação quadrática (`quadratic_voting`)** e **quórum de 2/3**.

## Arquitetura e Interface do Contrato

### `InstantiateMsg`

```json
{
  "admin": "juno1admin...",
  "allowed_relayers": ["juno1relayer...", "juno1axelaribc..."],
  "emitter_addresses": [
    "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  ],
  "rate_limit": {
    "max_receipts_per_epoch": 100,
    "epoch_duration_secs": 3600
  },
  "axelar_gmp": {
    "ibc_receiver": "juno1axelaribc...",
    "allowed_source_chains": ["arbitrum"],
    "allowed_source_addresses": ["0x1234567890abcdef1234567890abcdef12345678"],
    "trust_declaration": {
      "validator_set_size": 50,
      "voting_model": "quadratic_voting",
      "quorum_numerator": 2,
      "quorum_denominator": 3,
      "axelar_chain_id": "axelar-dojo-1"
    }
  }
}
```

- `admin`: endereço administrativo do contrato, validado via `deps.api.addr_validate`.
- `allowed_relayers`: allowlist de endereços de relayers autorizados via `x/feepay` e receptor Axelar GMP (validados e deduplicados; falha fechado com `REJECTED_EMPTY_ALLOWLIST` se vazia).
- `emitter_addresses`: allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de 33 bytes ou não comprimida de 65 bytes em hex, prefixo `0x` opcional).
- `rate_limit` (opcional, padrão `100` recibos por época de `3600s`): cota por emissor em janelas de época fixas.
- `axelar_gmp` (opcional): configuração do receptor IBC Axelar GMP, allowlists de cadeia/contrato de origem e declaração de confiança.

### `ExecuteMsg`

- `AnchorReceipt { source_chain, receipt_hash, timestamp, emitter_address, signature, model_id?, chat_seed? }`
- `ExecuteAxelarGmp { source_chain, source_address, payload }`
- Governança (restrito ao `admin`):
  - `UpdateAllowedRelayers { allowed_relayers }`
  - `UpdateEmitterAddresses { emitter_addresses }`
  - `UpdateRateLimit { rate_limit }`
  - `UpdateAxelarConfig { axelar_gmp }`

#### Ordem Exata de Verificação em `execute_anchor` (Fail-Closed)
1. **Allowlist de relayers (`allowed_relayers`)**: rejeita remetentes não listados com `REJECTED_UNAUTHORIZED_RELAYER`.
2. **Allowlist de emissores (`emitter_addresses`)**: rejeita emissores desconhecidos com `REJECTED_UNKNOWN_EMITTER`.
3. **Validação de fundos e campos obrigatórios**: rejeita fundos anexados (`REJECTED_UNEXPECTED_FUNDS`) ou campos vazios (`REJECTED_INVALID_INPUT`).
4. **Limite de taxa por emissor**: verifica cota por época (`ISSUER_EPOCH_COUNTS`), rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED`.
5. **Verificação explícita low-`s` (`is_low_s`) estritamente antes de `secp256k1_verify`**: exige assinatura compacta de 64 bytes (`REJECTED_INVALID_SIGNATURE`) e rejeita `s > SECP256K1_HALF_N` com `REJECTED_HIGH_S_SIGNATURE`.
6. **Verificação criptográfica `ECDSA_SECP256K1` (`secp256k1_verify`)**: valida `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` contra a chave pública do emissor (`REJECTED_INVALID_SIGNATURE`).
7. **Imutabilidade WORM, sequência monotônica e MMR**: rejeita duplicatas (`REJECTED_DUPLICATE_RECEIPT`), atualiza `sequence`, `parent_hash` e `mmr_root`, persiste o recibo e incrementa o contador da época.

### `QueryMsg`

- `GetReceipt { receipt_hash }`
- `GetReceiptBySequence { sequence }`
- `GetAnchorState {}`
- `GetConfig {}`
- `GetIssuerRateLimit { emitter_address, epoch? }`
- `GetTrustDeclaration {}`

## Compilação e Testes

```bash
cd contracts/cosmwasm/receipt-anchor

# Testes unitários e cw-multi-test
cargo test

# Formatação e lints
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Compilação determinística WASM
cargo build --release --target wasm32-unknown-unknown --lib
```

---

## Implantação na Juno e Registro no `x/feepay` (`wallet_limit = 100`)

Utilize o script [`scripts/deploy_juno_feepay.sh`](./scripts/deploy_juno_feepay.sh) para publicar o contrato na testnet Juno (`uni-7`) ou mainnet (`juno-1`), registrá-lo no módulo `x/feepay` e impor explicitamente `wallet_limit = 100` via `junod tx feepay update-wallet-limit`:

```bash
# Simulação local (dry-run)
./scripts/deploy_juno_feepay.sh --dry-run

# Implantação na testnet Juno (uni-7)
JUNO_CHAIN_ID=uni-7 \
JUNO_NODE="https://rpc.uni.junonetwork.io:443" \
ADMIN_KEY="arkhe-admin" \
RELAYER_ADDR="juno1..." \
EMITTER_PUBKEY_HEX="0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" \
./scripts/deploy_juno_feepay.sh
```

Comandos individuais de instanciação, atualização do limite por carteira e execução patrocinada:

```bash
# Instanciar definindo admin, allowlist de relayers, allowlist de emissores ActionGate e rate_limit
export CODE_ID="<CODE_ID_RETORNADO>"
junod tx wasm instantiate "$CODE_ID" \
  "{\"admin\":\"$ADMIN_ADDR\",\"allowed_relayers\":[\"$RELAYER_ADDR\"],\"emitter_addresses\":[\"$EMITTER_PUBKEY_HEX\"],\"rate_limit\":{\"max_receipts_per_epoch\":100,\"epoch_duration_secs\":3600}}" \
  --from "$ADMIN_KEY" \
  --admin "$ADMIN_ADDR" \
  --label "arkhe-receipt-anchor" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

export CONTRACT_ADDR="<ENDERECO_DO_CONTRATO>"
```

Para atualização direta do limite por carteira e execução patrocinada (equivalente aos passos automatizados em `scripts/deploy_juno_feepay.sh`):

```bash
# Imposição explícita de wallet_limit = 100 em testnet (uni-7) e mainnet (juno-1)
junod tx feepay update-wallet-limit "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id uni-7 \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Execução patrocinada (gasless) pelo relayer off-chain (anchor_relayer.py)
junod tx wasm execute "$CONTRACT_ADDR" \
  '{"anchor_receipt":{"source_chain":"arkhe-mainnet","receipt_hash":"0x...","timestamp":1765000000,"emitter_address":"0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","signature":"<BASE64>"}}' \
  --from "$RELAYER_KEY" \
  --chain-id uni-7 \
  --node "$JUNO_NODE" \
  --gas 250000 \
  --fees 0ujuno -y
```

---

## Mitigações de Segurança

### 1. Allowlist Estrita de Relayers (`allowed_relayers`) — Defesa Primária
- O ante-handler do `x/feepay` patrocina taxas para chamadas direcionadas ao contrato registrado; sem restrição de remetente dentro do contrato, qualquer conta externa poderia submeter transações inválidas ou spam para drenar o saldo patrocinador.
- `ReceiptAnchor` valida `info.sender` contra `allowed_relayers` como primeira verificação de `execute_anchor`, rejeitando remetentes não autorizados com `REJECTED_UNAUTHORIZED_RELAYER` antes de qualquer outra etapa ou escrita em estado.
- O próprio `admin` não recebe privilégio implícito de ancoragem a menos que seja explicitamente incluído em `allowed_relayers`.

### 2. Allowlist de Emissores (`emitter_addresses`), Proteção Explícita Low-`s` e `secp256k1_verify` (Fail-Closed)
- O relayer atua exclusivamente como transportador patrocinado e **não** é confiável como notário de hashes.
- Após aprovar o relayer, `execute_anchor` exige que `emitter_address` pertença à allowlist `emitter_addresses` (`REJECTED_UNKNOWN_EMITTER`), aplica explicitamente `is_low_s` antes de `secp256k1_verify` para bloquear assinaturas maleáveis `(r, N - s)` com `REJECTED_HIGH_S_SIGNATURE`, e verifica a assinatura compacta de 64 bytes sobre `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` via `deps.api.secp256k1_verify` (`REJECTED_INVALID_SIGNATURE`).

### 3. Limite de Taxa por Emissor (Configurável pelo `admin`) e `wallet_limit` no `x/feepay`
- **Rate limit on-chain por emissor**: `ReceiptAnchor` limita ancoragens por emissor por época (`rate_limit`, padrão `100` por `3600s`), rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED` e permitindo ajuste exclusivo pelo `admin` via `ExecuteMsg::UpdateRateLimit`.
- **Comando e semântica de `wallet_limit` no `x/feepay`**: utilize `junod tx feepay update-wallet-limit [contract_address] [wallet_limit]` (ou o valor inicial no `junod tx feepay register`) com o valor operacional recomendado **`wallet_limit = 100`**.
- **`0` desabilita o `fee-pay` para o contrato**: configurar `wallet_limit = 0` desabilita explicitamente o patrocínio de taxas (`fee-pay`) para o contrato no módulo `x/feepay`, interrompendo o fluxo gasless.
- **Sem limite superior rígido de `1.000.000` no módulo**: não existe limite superior rígido de `1.000.000` (`1,000,000`) imposto pelo próprio módulo `x/feepay`. Escolher um valor finito baixo como **`100`** é uma **escolha operacional de defesa em profundidade** ao lado da allowlist de relayers (`allowed_relayers`, defesa primária) e do rate limit por emissor.
- **Imutabilidade WORM e financiamento fatiado**: `REJECTED_DUPLICATE_RECEIPT` impede reancoragens repetidas do mesmo `receipt_hash`, `REJECTED_UNEXPECTED_FUNDS` evita retenção acidental de tokens no contrato, e o saldo em `x/feepay fund` deve ser abastecido em parcelas operacionais monitoradas.

### 4. Tratamento Fail-Closed (`REJECTED_SPONSOR_EXHAUSTED`)
- Quando o saldo patrocinador do contrato em `x/feepay` é insuficiente para cobrir o gás da transação (ou quando o `wallet_limit` do relayer é atingido), o ante-handler da Juno recusa a transação com `--fees 0ujuno`.
- O serviço relayer/gateway da Arkhe deve tratar essa condição em modo **fail-closed**, retornando/registrando explicitamente o código **`REJECTED_SPONSOR_EXHAUSTED`** sem fallback silencioso, preservando o recibo na fila de ancoragem para reprocessamento determinístico após reposição via `junod tx feepay fund` ou ajuste via `junod tx feepay update-wallet-limit`.

### 5. Premissa de Confiança da Ponte Cross-Chain Axelar
- Para fluxos *cross-chain* que utilizam a ponte **Axelar**, a segurança do transporte entre cadeias depende explicitamente do conjunto de validadores da rede Axelar: até **50 validadores** (**48 ativos**), operando sob **votação quadrática** (*quadratic voting*, na qual o peso de voto de cada validador é igual à **raiz quadrada do *stake***) com limiar de consenso de **2/3** (*2/3 threshold*).
- O **valor em risco no piloto é limitado em conformidade** com essa premissa de confiança (*value at risk* mantido estritamente acotado ao perfil de segurança desse conjunto de validadores e aos tetos operacionais do piloto).

### 6. Fronteira Criptográfica Pós-Quântica (PQC) e Governança
- **Verificação on-chain na Juno (`secp256k1_verify` + `PqHashStark`)**: o contrato `ReceiptAnchor` executa verificação criptográfica clássica on-chain via `deps.api.secp256k1_verify` (ECDSA compacta low-`s` após `is_low_s`), complementada pela camada de provas pós-quânticas baseadas em hash `PqHashStark` e raízes MMR determinísticas (`keccak256`) no ecossistema Arkhe. Este contrato **não** promete verificação nativa de assinaturas PQC on-chain dentro do runtime CosmWasm atual.
- **Trilha PQC canônica de chaves de governança (`ML-DSA-65` e contingência `SLH-DSA`)**: a governança e a proveniência off-chain dos artefatos e recibos Arkhe seguem a trilha pós-quântica canônica baseada em **`ML-DSA-65`** (FIPS 204), com **`SLH-DSA`** (FIPS 205, baseado em hash sem estado) como trilha de contingência para rotação e recuperação de governança.

## Fluxo E2E Juno

```mermaid
flowchart LR
    AG[ActionGate / Emissor] -->|Recibo assinado secp256k1 low-s| REL[Relayer autorizado x/feepay]
    REL -->|AnchorReceipt --fees 0ujuno| RA[ReceiptAnchor CosmWasm]
    RA -->|Allowlist + rate limit + is_low_s + secp256k1_verify| MMR[WORM + MMR Keccak-256]
    RA -->|Falha fechada| REJ[REJECTED_UNAUTHORIZED_RELAYER / REJECTED_HIGH_S_SIGNATURE / REJECTED_RATE_LIMIT_EXCEEDED / REJECTED_DUPLICATE_RECEIPT]
    CLK[x/clock v2 EndBlocker] -->|Heartbeat monotônico| SP[SafetyPlane.sol TTL]
    SP -->|Heartbeat expirado ou jail| IND[REJECTED_INDETERMINATE]
```

