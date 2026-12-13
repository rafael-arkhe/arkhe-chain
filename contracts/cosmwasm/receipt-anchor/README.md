# `ReceiptAnchor` — Contrato CosmWasm com `x/feepay` e Caminho Gradual para Axelar GMP

Contrato CosmWasm responsável por ancorar recibos imutáveis de execução do `ActionGate` na rede **Juno**, utilizando o módulo nativo `x/feepay` para patrocínio de taxas de gás (`--fees 0ujuno` com `wallet_limit = 100`), verificação estrita `is_low_s` (`REJECTED_HIGH_S_SIGNATURE`) antes de `secp256k1_verify`, rate limiting por emissor (`REJECTED_RATE_LIMIT_EXCEEDED`), allowlist de relayers (`REJECTED_UNAUTHORIZED_RELAYER`), encadeamento monotônico (`sequence`, `parent_hash`, `mmr_root` Keccak-256 compatível com `WormGraphReceiptAnchor.sol`) e um hook inativo para futura ativação do Axelar GMP via governança sem migração de estado.

## Arquitetura e Interface do Contrato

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
  "rate_limit_window_secs": 3600
}
```
- `admin`: endereço administrativo de governança do contrato, validado via `deps.api.addr_validate`.
- `allowed_relayers`: allowlist de endereços de relayers autorizados via `x/feepay` (falha fechado com `REJECTED_EMPTY_ALLOWLIST` se vazia).
- `emitter_addresses`: allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de 33 bytes ou não comprimida de 65 bytes em hex; falha fechado com `REJECTED_EMPTY_EMITTER_ALLOWLIST` ou `REJECTED_INVALID_EMITTER_PUBKEY`).
- `rate_limit_max_receipts` / `rate_limit_window_secs`: cota opcional por emissor por janela fixa (padrão: `100` recibos a cada `3600` segundos; rejeita `0`).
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

#### Ordem Exata de Verificação em `execute_anchor` (Fail-Closed)
1. **Allowlist de relayers (`allowed_relayers`)**: verifica `allowed_relayers.contains(&info.sender)`. Caso contrário, rejeita imediatamente com `REJECTED_UNAUTHORIZED_RELAYER`.
2. **Allowlist de emissores (`emitter_addresses`)**: normaliza `emitter_address` e verifica `emitter_addresses.contains(&normalized_emitter)`. Caso contrário, rejeita com `REJECTED_UNKNOWN_EMITTER`.
3. **Validação de fundos e campos obrigatórios**: rejeita fundos anexados (`REJECTED_UNEXPECTED_FUNDS`) ou campos vazios (`REJECTED_INVALID_INPUT`).
4. **Rate limiting por emissor**: controla a cota na janela configurada por `emitter_address`, rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED`.
5. **Verificação explícita `is_low_s` antes de `secp256k1_verify`**:
   - Valida comprimento de 64 bytes (`r || s`), `1 <= r < n` e `s != 0`.
   - Executa `is_low_s` (`s <= SECP256K1_HALF_N`) **antes** de qualquer chamada a `deps.api.secp256k1_verify`, rejeitando qualquer assinatura maleável high-`s` com **`REJECTED_HIGH_S_SIGNATURE`**.
   - Somente após `is_low_s` passar, calcula `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` e executa `deps.api.secp256k1_verify`, rejeitando falhas com `REJECTED_INVALID_SIGNATURE`.
6. **Imutabilidade WORM e MMR alinhado ao `WormGraphReceiptAnchor.sol`**:
   - Rejeita duplicatas com `REJECTED_DUPLICATE_RECEIPT`.
   - Atribui `sequence` monotônica (1-indexed), encadeia `parent_hash = latest_receipt_hash` e atualiza a raiz MMR determinística em Keccak-256 (`mmr_root`) em paridade com `contracts/agievm/src/WormGraphReceiptAnchor.sol`.

### Governança e Hook Inativo Axelar GMP (`ReceiveGmpReceipt`)
- `ExecuteMsg::AddAllowedRelayer` / `RemoveAllowedRelayer`: permite à governança (`admin`) gerenciar relayers autorizados sem migrar estado.
- `ExecuteMsg::ConfigureGmpReceiver`: ativa ou desativa o receptor Axelar GMP e o inclui em `allowed_relayers` sem migrar estado.
- `ExecuteMsg::ReceiveGmpReceipt`: permanece inativo por padrão (`REJECTED_GMP_INACTIVE`) até ativação pela governança. A declaração de confiança do perfil de **50 validadores Axelar com votação quadrática e limiar 2/3** está publicada em [`axelar-trust-declaration.v1.json`](./axelar-trust-declaration.v1.json) e validada por [`axelar-trust-declaration.schema.json`](./axelar-trust-declaration.schema.json).

### Consultas (`QueryMsg`)
- `GetReceipt { receipt_hash }`: retorna o recibo ancorado (incluindo `sequence`, `parent_hash`, `mmr_root`) ou `null`.
- `GetReceiptBySequence { sequence }`: retorna o recibo pelo número de sequência monotônico.
- `GetAnchorState {}`: retorna `sequence`, `latest_receipt_hash`, `mmr_root` e `max_peak_height`.
- `GetIssuerRateLimit { emitter_address }`: retorna a janela e o contador corrente de rate limit do emissor.
- `GetConfig {}`: retorna `admin`, `allowed_relayers`, `emitter_addresses`, parâmetros de rate limit e status do receptor GMP.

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

1. **Fronteira de confiança do modo de relayer direto**: enquanto o Axelar GMP não for ativado via governança, o modo de relayer direto depende de chaves de relayer gerenciadas pelo operador e listadas em `allowed_relayers` para **vivacidade de transporte** (*transport liveness*). O relayer **não** é confiável para integridade: todo recibo exige assinatura secp256k1 low-`s` válida de um emissor em `emitter_addresses`.
2. **Defesa contra maleabilidade de assinatura (`REJECTED_HIGH_S_SIGNATURE`)**: `is_low_s` (`s <= SECP256K1_HALF_N`) executa estritamente antes de `deps.api.secp256k1_verify`.
3. **Rate limiting por emissor (`REJECTED_RATE_LIMIT_EXCEEDED`) e `x/feepay` `wallet_limit = 100`**: combinam proteção on-chain por emissor com teto de 100 transações patrocinadas por carteira no ante-handler da Juno, contendo drenagem de saldo em testnet (`uni-7`) e mainnet (`juno-1`).
4. **Falha fechada no esgotamento de patrocínio (`REJECTED_SPONSOR_EXHAUSTED`)**: quando o saldo patrocinador ou o `wallet_limit = 100` é atingido, o relayer off-chain (`anchor_relayer.py` em `rafael-arkhe/quadratic-agi`) registra `REJECTED_SPONSOR_EXHAUSTED` e preserva o recibo pendente sem fallback silencioso.
