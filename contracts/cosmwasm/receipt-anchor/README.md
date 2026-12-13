# `ReceiptAnchor` — Protótipo 2 (Integração 5: `x/feepay` Arkhe–Juno, Esquema v1.3 / Documentação v1.5)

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
  "max_anchors_per_block": 10,
  "max_anchors_per_day": 1000
}
```
- `admin`: endereço administrativo do contrato, validado via `deps.api.addr_validate`.
- `allowed_relayers`: allowlist de endereços de relayers autorizados via `x/feepay` (validados e deduplicados; falha fechado com `REJECTED_EMPTY_ALLOWLIST` se vazia).
- `emitter_addresses`: allowlist de emissores `ActionGate` autorizados. Cada emissor é representado pela sua chave pública secp256k1 em hexadecimal (comprimida de 33 bytes com prefixo `02`/`03` ou não comprimida de 65 bytes com prefixo `04`, prefixo `0x` opcional), normalizada de forma consistente em hex minúsculo sem `0x` para decodificação direta em `&pubkey_bytes` na chamada `secp256k1_verify` (falha fechado com `REJECTED_EMPTY_EMITTER_ALLOWLIST` ou `REJECTED_INVALID_EMITTER_PUBKEY`).
- `max_anchors_per_block` (opcional, padrão `10`): limite máximo de ancoragens por emissor em um mesmo bloco.
- `max_anchors_per_day` (opcional, padrão `1000`): limite máximo de ancoragens por emissor em um mesmo dia UTC (`env.block.time.seconds() / 86_400`).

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
1. **Allowlist de relayers (`allowed_relayers`)**: verifica `allowed_relayers.contains(&info.sender)`. Caso contrário, rejeita imediatamente com erro contendo `REJECTED_UNAUTHORIZED_RELAYER`.
2. **Allowlist de emissores (`emitter_addresses`)**: normaliza `emitter_address` e verifica `emitter_addresses.contains(&normalized_emitter)`. Caso contrário, rejeita imediatamente com erro contendo `REJECTED_UNKNOWN_EMITTER`.
3. **Verificação explícita low-`s` (`is_low_s`) antes de `secp256k1_verify`**:
   - Como `cosmwasm_std::crypto::secp256k1_verify` aceita assinaturas high-`s` por padrão, `execute_anchor` exige assinatura compacta de 64 bytes (`REJECTED_INVALID_SIGNATURE` se comprimento diferente de 64) e verifica explicitamente `&signature[32..64] <= &SECP256K1_N_DIV_2` via `is_low_s`.
   - Assinaturas de 64 bytes com componente `s` alto (`s > floor(n / 2)`) são rejeitadas imediatamente com **`REJECTED_HIGH_S_SIGNATURE`**.
4. **Verificação criptográfica `ECDSA_SECP256K1` (`secp256k1_verify`)**:
   - Calcula o payload canônico `"{source_chain}:{receipt_hash}:{timestamp}"` e seu resumo `SHA-256`.
   - Decodifica `pubkey_bytes` a partir de `emitter_address` e executa `deps.api.secp256k1_verify(&msg_hash, signature.as_slice(), &pubkey_bytes)`.
   - Qualquer falha retorna erro contendo **`REJECTED_INVALID_SIGNATURE`**.
5. **Limite de taxa por emissor (`check_rate_limit`)**:
   - Verifica as contagens persistidas por `(emitter_address, env.block.height)` e `(emitter_address, env.block.time.seconds() / 86_400)`.
   - Se o emissor atingir `max_anchors_per_block` ou `max_anchors_per_day`, rejeita imediatamente com **`REJECTED_RATE_LIMIT_EXCEEDED`**.
6. **Persistência imutável (WORM) e incremento de contadores**:
   - Rejeita duplicatas (`REJECTED_DUPLICATE_RECEIPT`), fundos anexados (`REJECTED_UNEXPECTED_FUNDS`) ou campos vazios (`REJECTED_INVALID_INPUT`), persiste o recibo indexado por `receipt_hash` (`source_chain`, `receipt_hash`, `emitter_address`, `timestamp`, `anchored_at` e `signature`) e incrementa os contadores por bloco e por dia UTC do emissor.

### `ExecuteMsg::UpdateRateLimits` (Somente `admin`)
```json
{
  "update_rate_limits": {
    "max_anchors_per_block": 10,
    "max_anchors_per_day": 1000
  }
}
```
- Permite ao endereço `admin` ajustar dinamicamente os limites por emissor; chamadas de qualquer outro remetente são rejeitadas com `REJECTED_UNAUTHORIZED_ADMIN`.

### `QueryMsg::GetReceipt`
```json
{
  "get_receipt": {
    "receipt_hash": "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  }
}
```
- Retorna `{ "receipt": { "source_chain": "...", "receipt_hash": "...", "emitter_address": "...", "timestamp": 1765000000, "anchored_at": 1765000005, "signature": "..." } }` quando o recibo existe ou `{ "receipt": null }` de forma determinística quando `receipt_hash` não foi ancorado.

### `QueryMsg::GetConfig`
```json
{
  "get_config": {}
}
```
- Retorna `admin`, `allowed_relayers`, `emitter_addresses`, `max_anchors_per_block` e `max_anchors_per_day`.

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

# Instanciar definindo admin, allowlist de relayers e allowlist de emissores ActionGate
export CODE_ID="<CODE_ID_RETORNADO>"
junod tx wasm instantiate "$CODE_ID" \
  "{\"admin\":\"$ADMIN_ADDR\",\"allowed_relayers\":[\"$RELAYER_ADDR\"],\"emitter_addresses\":[\"$EMITTER_PUBKEY_HEX\"]}" \
  --from "$ADMIN_KEY" \
  --admin "$ADMIN_ADDR" \
  --label "arkhe-receipt-anchor-v1-3" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

export CONTRACT_ADDR="<ENDERECO_DO_CONTRATO>"
```

### 2. Registrar o Contrato e Configurar `wallet_limit` no `x/feepay`
```bash
# Registre o contrato no x/feepay com o valor operacional recomendado wallet_limit = 100.
# ATENÇÃO: wallet_limit = 0 desabilita o patrocínio (fee-pay) para o contrato.
# Não há limite superior rígido de 1.000.000 imposto pelo próprio módulo x/feepay;
# escolher um valor finito baixo como 100 é uma escolha operacional de defesa em
# profundidade ao lado da allowlist de relayers (allowed_relayers).
junod tx feepay register "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Para atualizar posteriormente o wallet_limit do contrato registrado:
# Sintaxe: junod tx feepay update-wallet-limit [contract_address] [wallet_limit]
# Valor operacional recomendado: wallet_limit = 100 (0 desabilita o fee-pay do contrato).
junod tx feepay update-wallet-limit "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y
```

### 3. Financiar o Saldo Patrocinador do Contrato (`x/feepay fund`)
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
- **Rate limit on-chain por emissor**: `ReceiptAnchor` limita ancoragens por emissor por bloco (`max_anchors_per_block`, padrão `10`) e por dia UTC (`max_anchors_per_day`, padrão `1000`), rejeitando excessos com `REJECTED_RATE_LIMIT_EXCEEDED` e permitindo ajuste exclusivo pelo `admin` via `ExecuteMsg::UpdateRateLimits`.
- **Comando e semântica de `wallet_limit` no `x/feepay`**: utilize `junod tx feepay update-wallet-limit [contract_address] [wallet_limit]` (ou o valor inicial no `junod tx feepay register`) com o valor operacional recomendado **`wallet_limit = 100`**.
- **`0` desabilita o `fee-pay` para o contrato**: configurar `wallet_limit = 0` desabilita explicitamente o patrocínio de taxas (`fee-pay`) para o contrato no módulo `x/feepay`, interrompendo o fluxo gasless.
- **Sem limite superior rígido de `1.000.000` no módulo**: não existe limite superior rígido de `1.000.000` (`1,000,000`) imposto pelo próprio módulo `x/feepay`. Escolher um valor finito baixo como **`100`** é uma **escolha operacional de defesa em profundidade** ao lado da allowlist de relayers (`allowed_relayers`, defesa primária) e do rate limit por emissor: mesmo que uma chave de relayer autorizada seja comprometida, o limite por carteira contém o raio de impacto antes que o saldo patrocinador seja esgotado.
- **Imutabilidade WORM e financiamento fatiado**: `REJECTED_DUPLICATE_RECEIPT` impede reancoragens repetidas do mesmo `receipt_hash`, `REJECTED_UNEXPECTED_FUNDS` evita retenção acidental de tokens no contrato, e o saldo em `x/feepay fund` deve ser abastecido em parcelas operacionais monitoradas.

### 4. Tratamento Fail-Closed (`REJECTED_SPONSOR_EXHAUSTED`)
- Quando o saldo patrocinador do contrato em `x/feepay` é insuficiente para cobrir o gás da transação (ou quando o `wallet_limit` do relayer é atingido), o ante-handler da Juno recusa a transação com `--fees 0ujuno`.
- O serviço relayer/gateway da Arkhe deve tratar essa condição em modo **fail-closed**, retornando/registrando explicitamente o código **`REJECTED_SPONSOR_EXHAUSTED`**:
  1. **Sem fallback silencioso**: não pagar taxas automaticamente a partir de carteiras não autorizadas nem descartar o recibo pendente.
  2. **Preservação na fila de ancoragem**: manter o recibo em estado pendente/auditável para reprocessamento determinístico após reposição.
  3. **Alerta operacional e reposição controlada**: emitir alerta crítico para o operador executar `junod tx feepay fund <contract> <amount>` (ou reajustar o limite via `junod tx feepay update-wallet-limit [contract_address] [wallet_limit]`) antes de retomar o envio.

### 5. Premissa de Confiança da Ponte Cross-Chain Axelar
- Para fluxos *cross-chain* que utilizam a ponte **Axelar**, a segurança do transporte entre cadeias depende explicitamente do conjunto de validadores da rede Axelar: até **50 validadores** (**48 ativos**), operando sob **votação quadrática** (*quadratic voting*, na qual o peso de voto de cada validador é igual à **raiz quadrada do *stake***) com limiar de consenso de **2/3** (*2/3 threshold*).
- O **valor em risco no piloto é limitado em conformidade** com essa premissa de confiança (*value at risk* mantido estritamente acotado ao perfil de segurança desse conjunto de validadores e aos tetos operacionais do piloto).
