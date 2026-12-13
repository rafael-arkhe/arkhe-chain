# `ReceiptAnchor` — Protótipo 2 (Integração 5: `x/feepay` Arkhe–Juno, Esquema v1.2)

Contrato CosmWasm responsável por ancorar recibos imutáveis de proveniência/execução gerados em cadeias Arkhe na rede **Juno**, utilizando o módulo nativo `x/feepay` para patrocínio de taxas de gás (*gasless relayer execution* com `--fees 0ujuno`).

## Arquitetura e Interface do Contrato (v1.2)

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
  ]
}
```
- `admin`: endereço administrativo do contrato, validado via `deps.api.addr_validate`.
- `allowed_relayers`: allowlist de endereços de relayers autorizados via `x/feepay` (validados e deduplicados; falha fechado com `REJECTED_EMPTY_ALLOWLIST` se vazia).
- `emitter_addresses`: allowlist de emissores `ActionGate` autorizados. Cada emissor é representado pela sua chave pública secp256k1 em hexadecimal (comprimida de 33 bytes com prefixo `02`/`03` ou não comprimida de 65 bytes com prefixo `04`, prefixo `0x` opcional), normalizada de forma consistente em hex minúsculo sem `0x` para decodificação direta em `&pubkey_bytes` na chamada `secp256k1_verify` (falha fechado com `REJECTED_EMPTY_EMITTER_ALLOWLIST` ou `REJECTED_INVALID_EMITTER_PUBKEY`).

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
1. **Allowlist de relayers (`allowed_relayers`)**: verifica `allowed_relayers.contains(&info.sender)`. Caso contrário, rejeita imediatamente com erro contendo `REJECTED_UNAUTHORIZED_RELAYER`.
2. **Allowlist de emissores (`emitter_addresses`)**: normaliza `emitter_address` e verifica `emitter_addresses.contains(&normalized_emitter)`. Caso contrário, rejeita imediatamente com erro contendo `REJECTED_UNKNOWN_EMITTER`.
3. **Verificação criptográfica `ECDSA_SECP256K1` low-`s`**:
   - Rejeita explicitamente assinaturas malformadas (tamanho diferente de 64 bytes) ou com componente `s` fora do intervalo canônico low-`s` (`1 <= s <= floor(n / 2)`).
   - Calcula o payload canônico `"{source_chain}:{receipt_hash}:{timestamp}"` e seu resumo `SHA-256`.
   - Decodifica `pubkey_bytes` a partir de `emitter_address` e executa `deps.api.secp256k1_verify(&msg_hash, signature.as_slice(), &pubkey_bytes)`.
   - Qualquer falha retorna erro contendo `REJECTED_INVALID_SIGNATURE`.
4. **Persistência imutável (WORM)**: rejeita duplicatas (`REJECTED_DUPLICATE_RECEIPT`), fundos anexados (`REJECTED_UNEXPECTED_FUNDS`) ou campos vazios (`REJECTED_INVALID_INPUT`), e persiste o recibo indexado por `receipt_hash` contendo `source_chain`, `receipt_hash`, `emitter_address`, `timestamp`, `anchored_at` (timestamp do bloco em segundos) e `signature`.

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
- Retorna `admin`, `allowed_relayers` e `emitter_addresses` configurados na instanciação.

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

## Registro e Operação no Módulo `x/feepay` (Juno)

> Substitua as variáveis de ambiente abaixo pelos valores da sua rede Juno (`uni-6` em testnet ou `juno-1` em mainnet).

```bash
export JUNO_CHAIN_ID="uni-6"
export JUNO_NODE="https://rpc.uni.junonetwork.io:443"
export ADMIN_KEY="arkhe-admin"
export RELAYER_KEY="arkhe-relayer"
export ADMIN_ADDR="$(junod keys show "$ADMIN_KEY" -a)"
export RELAYER_ADDR="$(junod keys show "$RELAYER_KEY" -a)"
export EMITTER_PUBKEY_HEX="0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
```

### 1. Publicar e Instanciar o Contrato
```bash
# Enviar o bytecode WASM
junod tx wasm store artifacts/receipt_anchor.wasm \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Instanciar definindo admin, allowlist de relayers e allowlist de emissores ActionGate
export CODE_ID="<CODE_ID_RETORNADO>"
junod tx wasm instantiate "$CODE_ID" \
  "{\"admin\":\"$ADMIN_ADDR\",\"allowed_relayers\":[\"$RELAYER_ADDR\"],\"emitter_addresses\":[\"$EMITTER_PUBKEY_HEX\"]}" \
  --from "$ADMIN_KEY" \
  --admin "$ADMIN_ADDR" \
  --label "arkhe-receipt-anchor-v1-2" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

export CONTRACT_ADDR="<ENDERECO_DO_CONTRATO>"
```

### 2. Registrar o Contrato no `x/feepay` (`wallet_limit ∈ [1, 1_000_000]`)
```bash
# Use sempre um wallet_limit finito no intervalo [1, 1_000_000].
# ATENÇÃO: wallet_limit = 0 desabilita/quebra o patrocínio x/feepay para o contrato.
# Recomendação: valor finito pequeno (ex.: 100) como segunda linha de defesa ao lado de allowed_relayers.
junod tx feepay register "$CONTRACT_ADDR" 100 \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y
```

### 3. Financiar o Saldo Patrocinador do Contrato (`x/feepay fund`)
```bash
# Deposita fundos na carteira patrocinadora vinculada ao contrato no módulo x/feepay
junod tx feepay fund "$CONTRACT_ADDR" 10000000ujunox \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y
```

### 4. Executar `anchor_receipt` com Taxa Zero (`--fees 0ujuno`)
```bash
junod tx wasm execute "$CONTRACT_ADDR" \
  '{"anchor_receipt":{"source_chain":"arkhe-mainnet","receipt_hash":"0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","timestamp":1765000000,"emitter_address":"0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","signature":"<ASSINATURA_COMPACTA_ECDSA_SECP256K1_64_BYTES_LOW_S_EM_BASE64>"}}' \
  --from "$RELAYER_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas 250000 \
  --fees 0ujuno -y
```

### 5. Consultar Recibo Ancorado
```bash
junod query wasm contract-state smart "$CONTRACT_ADDR" \
  '{"get_receipt":{"receipt_hash":"0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}}' \
  --node "$JUNO_NODE"
```

---

## Mitigações de Segurança

### 1. Allowlist Estrita de Relayers (`allowed_relayers`) — Defesa Primária
- O ante-handler do `x/feepay` patrocina taxas para chamadas direcionadas ao contrato registrado; sem restrição de remetente dentro do contrato, qualquer conta externa poderia submeter transações inválidas ou spam para drenar o saldo patrocinador.
- `ReceiptAnchor` valida `info.sender` contra `allowed_relayers` como primeira verificação de `execute_anchor`, rejeitando remetentes não autorizados com `REJECTED_UNAUTHORIZED_RELAYER` antes de qualquer outra etapa ou escrita em estado.
- O próprio `admin` não recebe privilégio implícito de ancoragem a menos que seja explicitamente incluído em `allowed_relayers`.

### 2. Allowlist de Emissores (`emitter_addresses`) e Verificação `ECDSA_SECP256K1` Low-`s` (Fail-Closed)
- O relayer atua exclusivamente como transportador patrocinado e **não** é confiável como notário de hashes.
- Após aprovar o relayer, `execute_anchor` exige que `emitter_address` pertença à allowlist `emitter_addresses` (`REJECTED_UNKNOWN_EMITTER` caso contrário) e valida a assinatura compacta de 64 bytes (`r || s`, com normalização low-`s` estrita) sobre `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")` via `deps.api.secp256k1_verify`, rejeitando assinaturas inválidas, adulteradas, malformadas ou high-`s` com `REJECTED_INVALID_SIGNATURE`.

### 3. `wallet_limit ∈ [1, 1_000_000]` no `x/feepay` — Segunda Linha de Defesa contra Drenagem do Patrocinador (*Sponsor Drainage*)
- **Intervalo válido (`wallet_limit ∈ [1, 1_000_000]`)**: no módulo `x/feepay` da Juno, o parâmetro `wallet_limit` define o teto de execuções patrocinadas por carteira e deve permanecer dentro do intervalo `[1, 1_000_000]`.
- **`0` desabilita/quebra o patrocínio**: configurar `wallet_limit = 0` impede qualquer execução patrocinada do contrato no `x/feepay` e quebra o fluxo gasless.
- **Valor finito pequeno recomendado (`100`)**: registre o contrato com um valor finito pequeno (por exemplo, `junod tx feepay register <contract> 100`). Essa configuração atua como **segunda linha de defesa** ao lado da allowlist `allowed_relayers` (defesa primária): mesmo que uma chave de relayer autorizada seja comprometida, o limite por carteira contém o raio de impacto antes que o saldo patrocinador seja esgotado.
- **Imutabilidade WORM e financiamento fatiado**: `REJECTED_DUPLICATE_RECEIPT` impede reancoragens repetidas do mesmo `receipt_hash`, `REJECTED_UNEXPECTED_FUNDS` evita retenção acidental de tokens no contrato, e o saldo em `x/feepay fund` deve ser abastecido em parcelas operacionais monitoradas.

### 4. Tratamento Fail-Closed (`REJECTED_SPONSOR_EXHAUSTED`)
- Quando o saldo patrocinador do contrato em `x/feepay` é insuficiente para cobrir o gás da transação (ou quando o `wallet_limit` do relayer é atingido), o ante-handler da Juno recusa a transação com `--fees 0ujuno`.
- O serviço relayer/gateway da Arkhe deve tratar essa condição em modo **fail-closed**, retornando/registrando explicitamente o código **`REJECTED_SPONSOR_EXHAUSTED`**:
  1. **Sem fallback silencioso**: não pagar taxas automaticamente a partir de carteiras não autorizadas nem descartar o recibo pendente.
  2. **Preservação na fila de ancoragem**: manter o recibo em estado pendente/auditável para reprocessamento determinístico após reposição.
  3. **Alerta operacional e reposição controlada**: emitir alerta crítico para o operador executar `junod tx feepay fund <contract> <amount>` (ou rotacionar/reajustar o `wallet_limit`) antes de retomar o envio.
