# Prova e âncora

Idioma: Português (canônico) | [English](../../../docs/en/protocol/liquidacao.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/liquidacao.md`](../../../docs/liquidacao.md).

`submit_proof_and_bridge_assets` lê o journal, valida a vinculação ao cabeçalho selado e delega a liquidação a `relay_settlement` usando `EvmStaticCallGroth16Verifier` (chamada `eth_call` somente leitura ao contrato `Groth16Verifier.sol`) e `GatewaySettlementRpc` (envio JSON autenticado via token Bearer para o `arkhe-anchor-gateway`). As chaves privadas EVM, gestão de gás e montagem da co-atestação TEE permanecem isoladas no `arkhe-anchor-gateway`, que assina e transmite `settleBlockWithProof` em `contracts/ArkheValidityBridge.sol`. Quando o pipeline de liquidação não está configurado no nó, o método falha fechado com `VerifierAbsent` e `open_settlement_contingency` registra uma retenção local (`SettlementContingency.settled = false`). Credenciais ausentes ou rejeitadas pelo gateway (HTTP 401/403) falham fechado com `GatewayAuth`, respostas revertidas mapeiam para `ProofRejected` e `tx_hash` zerado falha fechado com `RpcUnavailable`; apenas provas verificadas por `EvmStaticCallGroth16Verifier` com recibo minerado não nulo gravam `SettlementContingency.settled = true` com o `tx_hash` retornado pelo gateway.

Na CLI do operador (`arkhe-chain`), o pipeline de liquidação é configurado pelas flags `--bridge-address`, `--verifier-address`, `--verifier-rpc-url` e `--settlement-gateway-url`, com o token Bearer lido da variável de ambiente `ARKHE_SETTLEMENT_GATEWAY_TOKEN` (com fallback para `ARKHE_ANCHOR_GATEWAY_TOKEN`). Os stubs de teste (`UndeployedVerifier` e `AbsentRpc`) permanecem restritos a `#[cfg(any(test, feature = "test-stubs"))]`.

O journal de fase 0 é `u64be || bytes32 || bytes32`: número do bloco, `claimed_root` e `parent_hash`. O arquivo `circuits/validity_slash.json` fixa o perfil `arkhe-validity-slash-v1`, fase 0, sistema `risc0-groth16`, seletor `73c457ba`, selo de 260 bytes e gás máximo 276000. `image_id` é null. Um valor definido, incluindo 32 bytes em hex, faz `load_circuit` retornar `CircuitConfig`. Não há guest image id, chave de verificação nem ELF.

O layout verificado no formato da prova é um seletor de 4 bytes, journal e selo de 260 bytes. Bloco 0, raiz zerada ou selo todo zerado resulta em `ProofRejected`.

`contracts/Groth16Verifier.sol` não embarca chave de verificação. `verifyProof` retorna false. `contracts/ArkheValidityBridge.sol` reverte com `VerifierAbsent` quando `zkVerifier` é o endereço zero. Não há emparelhamento (pairing) nem envio para a Base Sepolia.

## Âncora

`btc_op_return` consiste nos 5 bytes `ARKHE` seguidos pelos 32 bytes de `state_root`. `check_btc_op_return` aceita apenas esses 37 bytes. Prefixo incorreto, raiz incorreta ou outro tamanho, incluindo um buffer de 77 bytes, resulta em `InvalidAnchorPrefix`.

`AnchorPlan.broadcast` é false. Este crate não transmite nenhuma transação Bitcoin.

## Citando um bloco de execução

`cite_ethereum_execution` vincula um bloco Arkhe já selado a um número e hash de bloco de execução fornecidos pelo chamador. O compromisso é o BLAKE3 de `AKG:ETH:LINK:v1\0`, altura, hash do bloco Arkhe, `state_root`, número de execução e hash de execução. Número zero ou hash de execução todo zerado resulta em `EthereumHeader`. Altura ausente resulta em `UnknownBlock`.

A citação vive no snapshot `AKGCHNS7`. A mesma citação pode ser repetida. Outro hash, outro número ou um número que não avança com a altura resulta em `EthereumConflict` e não substitui a citação armazenada. Uma falha de gravação não deixa a citação em memória. `settled` permanece false. `confirm_ethereum_execution` consulta o hash no cliente de execução. `https` utiliza o repositório de certificados do sistema e não carrega autenticação. Sem cliente, a resposta é `RpcAbsent`. Um hash diferente resulta em `EthereumConflict` e a citação armazenada permanece. A confirmação não entra no arquivo: ao reabrir, `confirmed` volta a ser false. `settleBlockWithProof` continua revertendo sem um verificador. As duas cadeias não se tornam uma.
