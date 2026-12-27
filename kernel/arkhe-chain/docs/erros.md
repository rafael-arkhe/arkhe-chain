# Erros

Idioma: Português (canônico) | [English](../../../docs/en/protocol/erros.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/erros.md`](../../../docs/erros.md).

Toda variante de `ChainError` é fail-closed. O texto estável começa com `FAIL_CLOSED:`.

| Variante | Quando ocorre |
| --- | --- |
| `MempoolEmpty` | Selagem sem nenhuma transação na fila |
| `MempoolFull` | Fila atingiu 1000 |
| `SenderMempoolQuotaExceeded` | Remetente atingiu a cota máxima de 64 transações pendentes na mempool |
| `EmptyValidators` | Conjunto de validadores vazio |
| `NotProposer` | Identidade fora do conjunto |
| `BadProposerKey` | Chave do proponente ilegível |
| `BadProposerSignature` | Assinatura Ed25519 no bloco ou precommit não verifica |
| `BadAccount` | Identificador de conta rejeitado |
| `BadTimestamp` | Timestamp zero ou não crescente |
| `BadSignatureLength` | Comprimento de `signature_mldsa` diferente de 3309 e não vazio |
| `UnverifiedSignature` | Campo ML-DSA vazio, assinatura inválida ou chave ausente |
| `Admission` | Veredito, payload ou subject rejeitado |
| `Attest` | Atestado ou execução rejeitado pelo registro de atestados; os motivos estão em [atestados.md](atestados.md) |
| `BadNonce` | Nonce não é o próximo esperado |
| `SelfTransfer` | Envio para a mesma conta |
| `ZeroTransfer` | Transferência com valor zero |
| `InsufficientBalance` | Débito maior que o saldo |
| `Overflow` | Soma não cabe em `u64` |
| `Mmr` | A fronteira não aceita a folha |
| `Malformed` | Bytes não correspondem ao bloco canônico |
| `ParentMismatch` | Pai ou altura não estende o tip |
| `Fork` | Bloco irmão válido que não substitui o tip |
| `QuorumAbsent` | `bft_commit` sem mais de dois terços dos validadores na rodada mais alta do hash canônico |
| `RoundRegression` | Precommit de uma rodada menor do que a já armazenada para o mesmo hash |
| `BadPartSet` | Precommit cuja contagem de partes não é 1, ou cujo hash de parte não é o hash do bloco |
| `ChainId` | Precommit cujo identificador não é `arkhe-chain` |
| `Equivocation` | Dois blocos do mesmo proponente na mesma altura |
| `StateMismatch` | Raiz ou contagem MMR difere do cabeçalho |
| `UnknownBlock` | Altura ou hash inexistente nesta cadeia |
| `LockPoisoned` | Lock envenenado |
| `AnchorAddress` | Endereço EVM sem `0x` e 40 dígitos hexadecimais |
| `EthereumHeader` | Número do bloco de execução zero ou hash de execução todo zerado |
| `EthereumConflict` | Segunda citação diferente na mesma altura, ou número de execução não crescente |
| `CircuitConfig` | Pin de circuito difere do arquivo embarcado, ou `image_id` definido |
| `ProofRejected` | Journal, seletor ou selo não vincula o bloco |
| `InvalidSelector` | Seletor diferente de `73c457ba` |
| `InvalidSealLength` | Selo com tamanho diferente de 260 bytes |
| `InvalidAnchorPrefix` | Buffer diferente de `ARKHE` seguido de `state_root` |
| `VerifierAbsent` | Verificador Groth16 não implantado |
| `RpcAbsent` | Cliente de liquidação ausente |
| `RpcTimeout` | Liquidação não respondeu a tempo |
| `RpcUnavailable` | Liquidação indisponível |
| `EmergencyHalt` | Parada de emergência ativada |
| `HaltConfig` | Arquivo de parada ilegível |
| `P2p` | Par fora do conjunto, própria chave (`self`), fork de sincronização, hash, limite ou timeout |
| `Snapshot` | Arquivo não reproduz o estado |
