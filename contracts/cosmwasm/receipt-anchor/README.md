# `ReceiptAnchor` — Contrato CosmWasm com `x/feepay` e Caminho Gradual para Axelar GMP (Esquema v1.3 / Documentação v1.5)

Contrato CosmWasm responsável por ancorar recibos imutáveis de execução do `ActionGate` na rede **Juno**, utilizando o módulo nativo `x/feepay` para patrocínio de taxas de gás (`--fees 0ujuno` com `wallet_limit = 100`), verificação estrita `is_low_s` (`REJECTED_HIGH_S_SIGNATURE`) antes de `secp256k1_verify`, rate limiting por emissor (`REJECTED_RATE_LIMIT_EXCEEDED`), allowlist de relayers (`REJECTED_UNAUTHORIZED_RELAYER`), encadeamento monotônico (`sequence`, `parent_hash`, `mmr_root` Keccak-256 compatível com `WormGraphReceiptAnchor.sol`) e um hook inativo para futura ativação do Axelar GMP via governança sem migração de estado.

## Arquitetura e Interface do Contrato (v1.3)

### `InstantiateMsg`
```json
{
  "admin": "juno1admin...",
  "allowed_relayers": [
    "juno1relayer1...",
    "juno1relayer2..."
  ],
  "emitter_addresses": [
    "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  ],
  "rate_limit_max_receipts": 100,
  "rate_limit_window_secs": 3600,
  "max_anchors_per_block": 10,
  "max_anchors_per_day": 1000
}
```
- `admin`: endereço administrativo de governança do contrato, validado via `deps.api.addr_validate`.
- `allowed_relayers`: allowlist de endereços de relayers autorizados via `x/feepay` (validados e deduplicados; falha fechado com `REJECTED_EMPTY_ALLOWLIST` se vazia).
- `emitter_addresses`: allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de 33 bytes com prefixo `02`/`03` ou não comprimida de 65 bytes com prefixo `04`, prefixo `0x` opcional, normalizada em hex minúsculo sem `0x`; falha fechado com `REJECTED_EMPTY_EMITTER_ALLOWLIST` ou `REJECTED_INVALID_EMITTER_PUBKEY`).
- `rate_limit_max_receipts` / `rate_limit_window_secs`: cota opcional por emissor por janela fixa (padrão: `100` recibos a cada `3600` segundos; rejeita `0`).
- `max_anchors_per_block` (opcional, padrão `10`): limite máximo de ancoragens por emissor em um mesmo bloco.
- `max_anchors_per_day` (opcional, padrão `1000`): limite máximo de ancoragens por emissor em um mesmo dia UTC (`env.block.time.seconds() / 86_400`).
- `gmp_receiver` (opcional): endereço pré-declarado do receptor Axelar GMP, inicializado sempre com `gmp_enabled = false`.

### `ExecuteMsg::AnchorReceipt`
```json
{
  "anchor_receipt": {
    "source_chain": "arkhe-mainnet",
    "receipt_hash": "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "timestamp": 1765000000,
    "emitter_address": "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "signature": "<ASSINATURA_COMPACTA_ECDSA_SECP256K1_64_BYTES_LOW_S_EM_BASE64>"
  }
}
```

#### Ordem Exata de Verificação em `execute_anchor` (Fail-Closed, v1.3)
1. **Allowlist de relayers (`allowed_relayers`)**: verifica `allowed_relayers.contains(&info.sender)`. Caso contrário, rejeita imediatamente com `REJECTED_UNAUTHORIZED_RELAYER`.
2. **Allowlist de emissores (`emitter_addresses`)**: normaliza `emitter_address` e verifica `emitter_addresses.contains(&normalized_emitter)`. Caso contrário, rejeita com `REJECTED_UNKNOWN_EMITTER`.
3. **Validação de fundos e campos obrigatórios**: rejeita fundos anexados (`REJECTED_UNEXPECTED_FUNDS`) ou campos vazios (`REJECTED_INVALID_INPUT`).
4. **Verificação explícita `is_low_s` antes de `secp256k1_verify`**:
   - Como `cosmwasm_std::crypto::secp256k1_verify` aceita assinaturas high-`s` por padrão, `execute_anchor` exige assinatura compacta de 64 bytes (`r || s`, `1 <= r < n`, `s != 0`, `REJECTED_INVALID_SIGNATURE` caso contrário) e executa `is_low_s` (`s <= SECP256K1_HALF_N`) **antes** de qualquer chamada a `deps.api.secp256k1_verify`, rejeitando assinaturas maleáveis high-`s` com **`REJECTED_HIGH_S_SIGNATURE`**.
   - Somente após `is_low_s` passar, calcula `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` e executa `deps.api.secp256k1_verify`, rejeitando falhas com `REJECTED_INVALID_SIGNATURE`.
5. **Rate limiting por emissor (`REJECTED_RATE_LIMIT_EXCEEDED`)**:
   - Aplica simultaneamente a cota por janela fixa (`rate_limit_max_receipts` / `rate_limit_window_secs`) e os limites por bloco (`max_anchors_per_block`) e por dia UTC (`max_anchors_per_day`).
6. **Imutabilidade WORM e MMR alinhado ao `WormGraphReceiptAnchor.sol`**:
   - Rejeita duplicatas com `REJECTED_DUPLICATE_RECEIPT`.
   - Atribui `sequence` monotônica (1-indexed), encadeia `parent_hash = latest_receipt_hash`, atualiza a raiz MMR determinística em Keccak-256 (`mmr_root`) em paridade com `contracts/agievm/src/WormGraphReceiptAnchor.sol` e incrementa os contadores de rate limit do emissor.

### `ExecuteMsg::UpdateRateLimit` e `ExecuteMsg::UpdateRateLimits` (Somente `admin`)
- `UpdateRateLimit { max_receipts, window_secs }`: ajusta a janela fixa por emissor.
- `UpdateRateLimits { max_anchors_per_block, max_anchors_per_day }`: ajusta os limites por bloco e por dia UTC por emissor.
- Chamadas de qualquer remetente diferente de `config.admin` são rejeitadas com `REJECTED_UNAUTHORIZED_ADMIN`.

### Governança e Hook Inativo Axelar GMP (`ReceiveGmpReceipt`)
- `ExecuteMsg::AddAllowedRelayer` / `RemoveAllowedRelayer`: permite à governança (`admin`) gerenciar relayers autorizados sem migrar estado.
- `ExecuteMsg::ConfigureGmpReceiver`: ativa ou desativa o receptor Axelar GMP e o inclui em `allowed_relayers` sem migrar estado.
- `ExecuteMsg::ReceiveGmpReceipt`: permanece inativo por padrão (`REJECTED_GMP_INACTIVE`) até ativação pela governança. A declaração de confiança do perfil de **50 validadores Axelar com votação quadrática e limiar 2/3** está publicada em [`axelar-trust-declaration.v1.json`](./axelar-trust-declaration.v1.json) e validada por [`axelar-trust-declaration.schema.json`](./axelar-trust-declaration.schema.json).

### Consultas (`QueryMsg`)
- `GetReceipt { receipt_hash }`: retorna o recibo ancorado (incluindo `sequence`, `parent_hash`, `mmr_root`) ou `null`.
- `GetReceiptBySequence { sequence }`: retorna o recibo pelo número de sequência monotônico.
- `GetAnchorState {}`: retorna `sequence`, `latest_receipt_hash`, `mmr_root` e `max_peak_height`.
- `GetIssuerRateLimit { emitter_address }`: retorna a janela e o contador corrente de rate limit do emissor.
- `GetConfig {}`: retorna `admin`, `allowed_relayers`, `emitter_addresses`, `rate_limit_max_receipts`, `rate_limit_window_secs`, `max_anchors_per_block`, `max_anchors_per_day`, `gmp_enabled` e `gmp_receiver`.

---

## Compilação e Testes

```bash
cd contracts/cosmwasm/receipt-anchor

# Executar testes unitários e de integração (cw-multi-test)
cargo test

# Verificar formatação e lints
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Compilar artefato WASM otimizado (requer target wasm32-unknown-unknown)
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

Comandos individuais de atualização do limite por carteira e execução patrocinada:

```bash
# Imposição explícita de wallet_limit = 100 em testnet (uni-7) e mainnet (juno-1)
junod tx feepay update-wallet-limit "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id uni-7 \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Registre o contrato no x/feepay com o valor operacional recomendado wallet_limit = 100.
# ATENÇÃO: wallet_limit = 0 desabilita o patrocínio (fee-pay) para o contrato.
# Não há limite superior rígido de 1.000.000 imposto pelo próprio módulo x/feepay;
# escolher um valor finito baixo como 100 é uma escolha operacional de defesa em
# profundidade ao lado da allowlist de relayers (allowed_relayers).
junod tx feepay register "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id uni-7 \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Deposita fundos na carteira patrocinadora vinculada ao contrato no módulo x/feepay
junod tx feepay fund "$CONTRACT_ADDR" 10000000ujunox \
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

## Fronteira de Confiança e Mitigações de Segurança

### 1. Fronteira de Confiança do Modo de Relayer Direto e Allowlist (`allowed_relayers`)
- Enquanto o Axelar GMP não for ativado via governança, o modo de relayer direto depende de chaves de relayer gerenciadas pelo operador e listadas em `allowed_relayers` para **vivacidade de transporte** (*transport liveness*). O relayer atua exclusivamente como transportador patrocinado e **não** é confiável para integridade.
- `ReceiptAnchor` valida `info.sender` contra `allowed_relayers` como primeira verificação de `execute_anchor`, rejeitando remetentes não autorizados com `REJECTED_UNAUTHORIZED_RELAYER` antes de qualquer outra etapa ou escrita em estado. O próprio `admin` não recebe privilégio implícito de ancoragem a menos que seja incluído em `allowed_relayers`.

### 2. Allowlist de Emissores (`emitter_addresses`), Proteção Explícita Low-`s` e `secp256k1_verify` (Fail-Closed)
- `execute_anchor` exige que `emitter_address` pertença à allowlist `emitter_addresses` (`REJECTED_UNKNOWN_EMITTER`), aplica explicitamente `is_low_s` (`s <= SECP256K1_HALF_N`) estritamente antes de `deps.api.secp256k1_verify` para bloquear assinaturas maleáveis `(r, N - s)` com `REJECTED_HIGH_S_SIGNATURE`, e verifica a assinatura compacta de 64 bytes sobre `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` (`REJECTED_INVALID_SIGNATURE`).

### 3. Limites de Taxa por Emissor e `wallet_limit = 100` no `x/feepay`
- **Rate limit on-chain por emissor**: `ReceiptAnchor` combina cota por janela fixa (`rate_limit_max_receipts` / `rate_limit_window_secs`) com limites por bloco (`max_anchors_per_block`, padrão `10`) e por dia UTC (`max_anchors_per_day`, padrão `1000`), rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED`.
- **Semântica de `wallet_limit` no `x/feepay`**: utilize `junod tx feepay update-wallet-limit [contract_address] [wallet_limit]` com o valor operacional recomendado **`wallet_limit = 100`** (`0` desabilita o `fee-pay` para o contrato). Não existe limite superior rígido de `1.000.000` no módulo `x/feepay`; escolher **`100`** é uma defesa em profundidade para conter drenagem de saldo em testnet (`uni-7`) e mainnet (`juno-1`).

### 4. Tratamento Fail-Closed no Esgotamento de Patrocínio (`REJECTED_SPONSOR_EXHAUSTED`)
- Quando o saldo patrocinador do contrato em `x/feepay` ou o `wallet_limit = 100` é atingido, o ante-handler da Juno recusa a transação com `--fees 0ujuno`.
- O relayer off-chain (`anchor_relayer.py` em `rafael-arkhe/quadratic-agi`) trata essa condição em modo **fail-closed**, registrando `REJECTED_SPONSOR_EXHAUSTED`, preservando o recibo pendente na fila auditável sem fallback silencioso e aguardando reposição controlada via `junod tx feepay fund`.

### 5. Premissa de Confiança da Ponte Cross-Chain Axelar
- Para fluxos *cross-chain* que utilizam a ponte **Axelar** (ativada via governança em `ReceiveGmpReceipt` sem migração de estado), a segurança do transporte depende explicitamente do conjunto de validadores Axelar: até **50 validadores** (**48 ativos**), operando sob **votação quadrática** (*quadratic voting*, peso igual à raiz quadrada do *stake*) com limiar de consenso de **2/3**, conforme publicado em [`axelar-trust-declaration.v1.json`](./axelar-trust-declaration.v1.json).
- O **valor em risco no piloto é limitado em conformidade** com essa premissa de confiança.
