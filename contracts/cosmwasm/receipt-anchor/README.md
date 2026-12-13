# `ReceiptAnchor` — Protótipo 2 (Integração 5: `x/feepay` Arkhe–Juno)

Contrato CosmWasm responsável por ancorar recibos imutáveis de proveniência/execução gerados em cadeias Arkhe na rede **Juno**, utilizando o módulo nativo `x/feepay` para patrocínio de taxas de gás (*gasless relayer execution* com `--fees 0ujuno`).

## Arquitetura e Interface do Contrato

### `InstantiateMsg`
```json
{
  "admin": "juno1admin...",
  "fee_pay_allowed_senders": [
    "juno1relayer1...",
    "juno1relayer2..."
  ]
}
```
- Valida `admin` e todos os endereços em `fee_pay_allowed_senders` via `deps.api.addr_validate`.
- Falha fechado (`REJECTED_EMPTY_ALLOWLIST`) se `fee_pay_allowed_senders` estiver vazio.
- Deduplica endereços preservando a ordem original.

### `ExecuteMsg::AnchorReceipt`
```json
{
  "anchor_receipt": {
    "source_chain": "arkhe-mainnet",
    "receipt_hash": "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "timestamp": 1765000000,
    "issuer_address": "arkhe1actiongate...",
    "issuer_pubkey": "<CHAVE_PUBLICA_SECP256K1_EM_BASE64>",
    "issuer_signature": "<ASSINATURA_SECP256K1_64_BYTES_EM_BASE64>"
  }
}
```
- **Autorização do relayer (`x/feepay`)**: verifica se `info.sender` consta em `fee_pay_allowed_senders`. Caso contrário, rejeita imediatamente com erro contendo `REJECTED_UNAUTHORIZED_RELAYER`.
- **Verificação criptográfica do emissor (`ActionGate`, fail-closed)**: o contrato não confia no relayer como notário do hash. Antes de persistir o recibo, calcula o resumo canônico `SHA-256(receipt_hash)` e verifica `issuer_signature` contra `issuer_pubkey` via `deps.api.secp256k1_verify`. Se a assinatura for inválida, malformada ou a verificação retornar `false`/erro, a execução é rejeitada em modo fail-closed com `REJECTED_INVALID_ISSUER_SIGNATURE`.
- Rejeita fundos anexados (`REJECTED_UNEXPECTED_FUNDS`), campos obrigatórios vazios (`REJECTED_INVALID_INPUT`) e sobrescrita de recibos já ancorados (`REJECTED_DUPLICATE_RECEIPT`).
- Persiste `AnchoredReceipt` indexado por `receipt_hash`, registrando `source_chain`, `receipt_hash`, `timestamp`, `issuer_address`, `issuer_pubkey`, `relayer`, `anchored_at_height` e `anchored_at_time`.

### `QueryMsg::GetReceipt`
```json
{
  "get_receipt": {
    "receipt_hash": "0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  }
}
```
- Retorna `{ "receipt": { ... } }` quando o recibo existe ou `{ "receipt": null }` de forma limpa e determinística quando `receipt_hash` não foi ancorado.

### `QueryMsg::GetConfig`
```json
{
  "get_config": {}
}
```
- Retorna `admin` e `fee_pay_allowed_senders` configurados na instanciação.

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
```

### 1. Publicar e Instanciar o Contrato
```bash
# Enviar o bytecode WASM
junod tx wasm store artifacts/receipt_anchor.wasm \
  --from "$ADMIN_KEY" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

# Instanciar definindo admin e allowlist de relayers
export CODE_ID="<CODE_ID_RETORNADO>"
junod tx wasm instantiate "$CODE_ID" \
  "{\"admin\":\"$ADMIN_ADDR\",\"fee_pay_allowed_senders\":[\"$RELAYER_ADDR\"]}" \
  --from "$ADMIN_KEY" \
  --admin "$ADMIN_ADDR" \
  --label "arkhe-receipt-anchor-v1" \
  --chain-id "$JUNO_CHAIN_ID" \
  --node "$JUNO_NODE" \
  --gas auto --gas-adjustment 1.3 --gas-prices 0.025ujunox -y

export CONTRACT_ADDR="<ENDERECO_DO_CONTRATO>"
```

### 2. Registrar o Contrato no `x/feepay` com `wallet_limit` Finito
```bash
# Configure sempre um wallet_limit finito (nunca 0 e nunca ilimitado).
# Exemplo: wallet_limit = 5000 execuções patrocinadas por carteira
junod tx feepay register "$CONTRACT_ADDR" 5000 \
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
  '{"anchor_receipt":{"source_chain":"arkhe-mainnet","receipt_hash":"0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","timestamp":1765000000,"issuer_address":"arkhe1actiongate...","issuer_pubkey":"<CHAVE_PUBLICA_SECP256K1_EM_BASE64>","issuer_signature":"<ASSINATURA_SECP256K1_64_BYTES_EM_BASE64>"}}' \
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

### 1. Verificação Criptográfica do Emissor (`ActionGate`) em Modo Fail-Closed
- O relayer atua exclusivamente como transportador patrocinado e **não** é confiável como notário de hashes.
- Toda chamada `AnchorReceipt` exige `issuer_address`, `issuer_pubkey` (secp256k1) e `issuer_signature` (assinatura secp256k1 de 64 bytes sobre `SHA-256(receipt_hash)`), validados on-chain via `deps.api.secp256k1_verify`.
- Assinaturas inválidas, adulteradas ou malformadas são rejeitadas em modo fail-closed com `REJECTED_INVALID_ISSUER_SIGNATURE` antes de qualquer gravação em estado, e apenas `issuer_address` e `issuer_pubkey` verificados são persistidos no `AnchoredReceipt`.

### 2. Allowlist Estrita de Relayers (`fee_pay_allowed_senders`)
- O ante-handler do `x/feepay` paga taxas para chamadas direcionadas ao contrato registrado; sem restrição de remetente dentro do contrato, qualquer conta externa poderia submeter transações inválidas ou spam para drenar o saldo patrocinador.
- `ReceiptAnchor` valida `info.sender` contra `fee_pay_allowed_senders` logo no início de `execute_anchor_receipt`, rejeitando remetentes não autorizados com `REJECTED_UNAUTHORIZED_RELAYER` antes de qualquer escrita em armazenamento.
- O próprio `admin` não recebe privilégio implícito de ancoragem a menos que seja explicitamente incluído em `fee_pay_allowed_senders`.

### 3. `wallet_limit` Finito no `x/feepay` como Segunda Linha de Defesa contra Drenagem do Patrocinador (*Sponsor Drainage*)
- **`wallet_limit` finito no registro `x/feepay`**: o mecanismo real de proteção por carteira do `x/feepay` é o parâmetro `wallet_limit` configurado no momento do registro via `junod tx feepay register <contract> <wallet_limit>` (**nunca `0` e nunca ilimitado**).
- **Segunda linha de defesa**: caso um relayer presente na allowlist `fee_pay_allowed_senders` seja comprometido e tente drenar o saldo patrocinador por repetição de execuções, o `wallet_limit` finito bloqueia automaticamente novas execuções patrocinadas daquela carteira ao atingir o limite configurado.
- **Imutabilidade WORM e validação de entrada**: `REJECTED_DUPLICATE_RECEIPT` impede reancoragens repetidas do mesmo `receipt_hash`, e `REJECTED_UNEXPECTED_FUNDS` evita retenção acidental de tokens no contrato.
- **Financiamento fatiado**: deposite saldos operacionais limitados via `junod tx feepay fund` (ex.: orçamento diário/semanal) com monitoramento de saldo mínimo em vez de manter grandes reservas em um único contrato.

### 4. Tratamento Fail-Closed (`REJECTED_SPONSOR_EXHAUSTED`)
- Quando o saldo patrocinador do contrato em `x/feepay` é insuficiente para cobrir o gás da transação (ou quando o `wallet_limit` do relayer é atingido), o ante-handler da Juno recusa a transação com `--fees 0ujuno`.
- O serviço relayer/gateway da Arkhe deve tratar essa condição em modo **fail-closed**, retornando/registrando explicitamente o código **`REJECTED_SPONSOR_EXHAUSTED`**:
  1. **Sem fallback silencioso**: não pagar taxas automaticamente a partir de carteiras não autorizadas nem descartar o recibo pendente.
  2. **Preservação na fila de ancoragem**: manter o recibo em estado pendente/auditável para reprocessamento determinístico após reposição.
  3. **Alerta operacional e reposição controlada**: emitir alerta crítico para o operador executar `junod tx feepay fund <contract> <amount>` (ou rotacionar/reajustar o `wallet_limit`) antes de retomar o envio.
