# Prova e ancoragem

`submit_proof_and_bridge_assets` lê o journal e o compara ao cabeçalho selado. Em seguida chama `UndeployedVerifier`, que retorna `VerifierAbsent`. Um `Ok` vindo de um verificador é mapeado para `ProofRejected`. O método não retorna sucesso nem retorna um hash de liquidação fabricado.

O journal de fase 0 é `u64be || bytes32 || bytes32`: número do bloco, `claimed_root` e `parent_hash`. O arquivo `circuits/validity_slash.json` fixa o perfil `arkhe-validity-slash-v1`, fase 0, sistema `risc0-groth16`, seletor `73c457ba`, selo de 260 bytes e gás máximo 276000. `image_id` é nulo (`null`). Um valor definido, inclusive 32 bytes em hexadecimal, faz `load_circuit` retornar `CircuitConfig`. Não há `image_id` de guest, chave de verificação nem ELF.

O layout verificado no formato da prova é um seletor de 4 bytes, journal e selo de 260 bytes. Bloco 0, raiz zerada ou selo todo zerado retornam `ProofRejected`.

`contracts/Groth16Verifier.sol` não embute uma chave de verificação. `verifyProof` retorna falso. `contracts/ArkheValidityBridge.sol` reverte com `VerifierAbsent` quando `zkVerifier` é o endereço zero. Não há emparelhamento (pairing) nem envio para Base Sepolia.

## Ancoragem

`btc_op_return` consiste nos 5 bytes `ARKHE` seguidos dos 32 bytes de `state_root`. `check_btc_op_return` aceita apenas esses 37 bytes. Prefixo incorreto, raiz incorreta ou outro tamanho, inclusive um buffer de 77 bytes, retornam `InvalidAnchorPrefix`.

`AnchorPlan.broadcast` é falso. Esta crate não transmite transações Bitcoin.

## Citação de um bloco de execução

`cite_ethereum_execution` vincula um bloco Arkhe já selado a um número e hash de bloco de execução fornecidos pelo chamador. O compromisso é o BLAKE3 de `AKG:ETH:LINK:v1\0`, altura, hash do bloco Arkhe, `state_root`, número de execução e hash de execução. Número zero ou hash de execução todo zerado retornam `EthereumHeader`. Altura ausente retorna `UnknownBlock`.

A citação reside no snapshot `AKGCHNS7`. A mesma citação pode ser repetida. Outro hash, outro número ou um número que não avance com a altura retorna `EthereumConflict` e não substitui a citação armazenada. Uma gravação com falha não deixa a citação em memória. `settled` permanece falso. `confirm_ethereum_execution` solicita o hash ao cliente de execução. `https` utiliza o repositório de certificados do sistema e não carrega autenticação. Sem cliente, a resposta é `RpcAbsent`. Um hash diferente retorna `EthereumConflict` e a citação armazenada permanece. A confirmação não entra no arquivo: ao reabrir, `confirmed` volta a ser falso. `settleBlockWithProof` continua revertendo sem um verificador. As duas cadeias não se tornam uma só.
