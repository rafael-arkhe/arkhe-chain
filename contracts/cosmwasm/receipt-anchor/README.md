# `ReceiptAnchor` — CosmWasm na Juno com `x/feepay` e Ponte Axelar GMP

Contrato CosmWasm responsável por ancorar recibos imutáveis de proveniência/execução gerados pelo `ActionGate` na rede **Juno** (`uni-7` em testnet e `juno-1` em mainnet), combinando:

- Patrocínio de taxas via módulo nativo `x/feepay` com `wallet_limit = 100` (aplicado via `junod tx feepay update-wallet-limit`).
- Verificação explícita `is_low_s` (`s <= SECP256K1_HALF_N`) estritamente antes de `deps.api.secp256k1_verify`, rejeitando assinaturas maleáveis com `REJECTED_HIGH_S_SIGNATURE`.
- Allowlist de relayers gerenciada por governança (`allowed_relayers`), rejeitando remetentes não listados com `REJECTED_UNAUTHORIZED_RELAYER`.
- Limite de taxa por emissor em janelas de época fixas, rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED`.
- Sequência monotônica, encadeamento por `parent_hash`, imutabilidade WORM contra duplicatas e raiz MMR determinística (`keccak256`) compatível com `contracts/agievm/src/WormGraphReceiptAnchor.sol`.
- Handler Axelar GMP (`ExecuteMsg::ExecuteAxelarGmp`) com allowlist de cadeia/endereço de origem e declaração explícita de confiança (`trust-declaration.json`) especificando **50 validadores Axelar**, **votação quadrática (`quadratic_voting`)** e **quórum de 2/3**.
- Exclusão explícita de `cw-hooks` (`cw_hooks_enabled = false`), pois a Proposta 380 da Juno neutralizou seus parâmetros.

## Interface do Contrato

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
      "axelar_chain_id": "axelar-dojo-1",
      "cw_hooks_enabled": false
    }
  }
}
```

### `ExecuteMsg`

- `AnchorReceipt { source_chain, receipt_hash, timestamp, emitter_address, signature, model_id?, chat_seed? }`
- `ExecuteAxelarGmp { source_chain, source_address, payload }`
- Governança (restrito ao `admin`):
  - `UpdateAllowedRelayers { allowed_relayers }`
  - `UpdateEmitterAddresses { emitter_addresses }`
  - `UpdateRateLimit { rate_limit }`
  - `UpdateAxelarConfig { axelar_gmp }`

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

## Implantação e `x/feepay` (`wallet_limit = 100`)

Utilize o manifesto versionado `deploy/feepay-config.json` e o script `deploy/deploy_juno_feepay.sh`:

```bash
# Validação em modo dry-run
./deploy/deploy_juno_feepay.sh --dry-run

# Implantação real na testnet uni-7 (executa register + update-wallet-limit 100 + fund)
JUNO_CHAIN_ID="uni-7" \
WALLET_LIMIT=100 \
ALLOWED_RELAYERS_JSON='["juno1relayer...","juno1axelaribc..."]' \
EMITTER_ADDRESSES_JSON='["0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"]' \
AXELAR_IBC_RECEIVER="juno1axelaribc..." \
AXELAR_SOURCE_ADDRESSES_JSON='["0x1234567890abcdef1234567890abcdef12345678"]' \
./deploy/deploy_juno_feepay.sh
```

## Declaração de Confiança Axelar GMP

Consulte `trust-declaration.json` e o esquema `trust-declaration.schema.json`, que formalizam o conjunto de 50 validadores Axelar sob votação quadrática com limiar de quórum 2/3 e `cw_hooks_enabled = false`.
