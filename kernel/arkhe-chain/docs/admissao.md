# Admissão

Idioma: Português (canônico) | [English](../../../docs/en/protocol/admissao.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/admissao.md`](../../../docs/admissao.md).

`ArkheNode::ingest` recebe uma `Transaction`. Não existe uma segunda função que receba a transação e o veredito separadamente.

O payload é o CBOR canônico de `arkhe_core::decision::DecisionVerdict`, domínio `AKG:VERDICT:v1`. O mapa possui as chaves `version`, `subject`, `event_type`, `policy_id`, `policy_digest`, `rule_id`, `decision` (`ALLOW` ou `REJECT`) e `reason` (`RULE_ALLOWED`, `RULE_REJECTED`, `NO_RULE_MATCHED`, `POLICY_UNAVAILABLE` ou `EMERGENCY_STOP`). Somente `RULE_ALLOWED` produz `Allow`. O campo `subject` do veredito deve ser igual a `Transaction::subject`.

`subject` inclui `signature_mldsa` e exclui o payload e `sender_signature`.

## Assinaturas

Todo envio carrega ambos os campos:

| Campo | Tamanho | Domínio | Mensagem |
| --- | --- | --- | --- |
| `signature_mldsa` | 3309 bytes, ML-DSA-65 (`fips204`, feature `ml-dsa-65`) | `AKG:CHAIN:MLDSA65:v1` | nonce, remetente, destinatário e valor |
| `sender_signature` | 64 bytes, Ed25519 | `AKG:CHAIN:SENDER:v1` | subject da transação |

A chave pública ML-DSA-65 tem 1952 bytes. Um campo `signature_mldsa` vazio retorna `UnverifiedSignature`. Qualquer tamanho diferente de 3309 retorna `BadSignatureLength`. Assinatura inválida ou chave ausente retorna `UnverifiedSignature` antes de movimentar saldo.

A ordem em `apply_tx` é formato (shape), chave Ed25519, verificação Ed25519, chave ML-DSA, verificação ML-DSA, veredito, nonce, transferência e MMR.

## Nonce, valor e fila

O nonce deve ser o próximo da conta. Qualquer outro valor é `BadNonce`. Um veredito diferente de allow não consome nonce, mas a transação ainda precisa de assinaturas válidas para alcançar `Admission("not-allow")`.

Valor zero é rejeitado com `ZeroTransfer` e não entra no mempool. Transferência para a mesma conta é `SelfTransfer`. Saldo insuficiente é `InsufficientBalance` e a transação não entra no mempool.

O mempool comporta 1000 transações, com cota máxima de 64 transações pendentes por remetente (`MAX_MEMPOOL_PER_SENDER`; excesso retorna `SenderMempoolQuotaExceeded`). O payload comporta até 4096 bytes. Um bloco sela no máximo 250 transações. `propose_and_seal_block` estende o tip deste nó em apenas uma unidade. O timestamp deve ser maior que zero e maior que o do pai.

`emergency.halt=true` em `arkhe-chain.properties` bloqueia ingestão, selagem e importação. Qualquer texto que não seja exatamente `true` ou `false` é `HaltConfig` e o nó permanece parado.
