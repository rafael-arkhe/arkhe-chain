# Atestados

Idioma: Português (canônico) | [English](../../../docs/en/protocol/atestados.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/atestados.md`](../../../docs/atestados.md).

`AttestRegistry` (`src/attest.rs`) registra declarações assinadas e consome aprovações de uso único. O nó mantém o registro no estado e as operações trafegam nos blocos. O fluxo coberto inclui solicitação, proposta de artefato, avaliação, aprovação do hash exato, execução única e recibo.

## O que ainda não existe

- A inclusão em um bloco não é finalidade. Uma prova de inclusão é válida contra a raiz do registro no tip do nó. A finalidade continua sendo a de `finality` e `committed_height`, com os limites descritos em [consenso.md](consenso.md).
- A raiz do registro não entra na ancoragem nem no journal de prova.
- Operações pendentes vivem apenas em memória no nó que as recebeu. Elas não são gravadas em arquivo nem enviadas a outros nós. Os pares só as enxergam dentro de um bloco.
- `Execute` não possui assinatura própria. A assinatura do proponente do bloco o cobre, de modo que qualquer validador que sela pode consumir uma aprovação válida. O recibo não nomeia um executor.
- O operador lê concessões (grants) do gênese e abre a cadeia com elas, mas não possui opção de linha de comando para enviar atestados ou execuções. `submit_attestation` e `submit_execution` existem apenas na biblioteca.
- `--show-genesis` não imprime a contagem de grants. O hash que ele imprime cobre todos eles.
- O registro aceita 4096 folhas ao longo da vida útil da cadeia, contando atestados e recibos. Depois disso retorna `Attest("full")`.
- Não há API nem página de explorador.
- O único esquema aceito é Ed25519 (`ATTEST_SCHEME_ED25519`). EIP-712 e ERC-1271 não estão implementados. Ed25519 não é pós-quântico.
- O campo `budget` da solicitação é assinado e não é cobrado em nenhum lugar.

## No nó

O registro faz parte de `ChainState`. O domínio é `CHAIN_ID`, o hash gênese do nó e a audiência `arkhe-chain/attest`. As chaves de política são as chaves Ed25519 das contas. Grants entram via `ArkheNode::new_with_grants` e `open_with_grants` e fazem parte do hash gênese, uma linha `grant <account> <role> <grantor> <height>` por grant. Sem grants, o hash gênese não muda. Um nó aberto sem grants admite atestados e não executa nenhuma aprovação.

No arquivo gênese do operador, a linha é a mesma: `grant <account> <role> <grantor> <height>`. O papel é `requester`, `author`, `evaluator` ou `approver`, em minúsculas. A altura é a última altura em que o grant é válido, apenas dígitos como um `u64` imprime; `0500` e `+5` resultam em `Malformed`. `parse_genesis` verifica essas linhas e `parse_genesis_grants` as retorna. O hash cobre validadores, depois contas e depois grants, cada grupo na ordem do arquivo. Um grant que nomeia uma conta ausente do gênese retorna `BadAccount` na abertura e não cria o arquivo. Um arquivo criado com determinados grants só abre com os mesmos; outros retornam `Genesis`.

Um bloco carrega, após as transações, uma lista de até 64 operações: `Admit` com o atestado ou `Execute` com `approval`, `action` e `artifact`. Um bloco sem operações tem os mesmos bytes de antes. Um bloco pode ter operações e nenhuma transação; sem ambos, é `Malformed`. A assinatura do proponente cobre as operações.

As operações são aplicadas após as transações na altura do bloco. Na importação, qualquer operação rejeitada rejeita o bloco. `state_root` cobre a raiz e a contagem do registro a partir da primeira folha, sob `AKG:CHAIN:STATE:v2`. Enquanto a MMR de transações estiver vazia, a v2 grava 32 bytes zerados no lugar de sua raiz.

`submit_attestation` e `submit_execution` testam a operação contra o estado na próxima altura, após as que já aguardam, e a colocam em uma fila de 256. `propose_and_seal_block` consome até 64 da fila. Uma operação que falha ao construir o bloco fica de fora e aparece em `rejected`. Após cada bloco, a fila mantém apenas o que ainda se aplica.

O arquivo do nó não armazena o registro separadamente. `open_with_grants` reproduz os blocos e cada cabeçalho verifica a raiz. Abrir com outros grants retorna `Genesis`.

`attest_status`, `attest_receipt`, `attest_root`, `attest_count`, `attest_policy_digest` e `attest_inclusion_proof` leem o registro no tip.

## Atestado

Campos: `version` (1), `scheme` (1), `chain_id`, `genesis`, `audience`, `signer`, `nonce` de 32 bytes, `not_before`, `expires` (alturas, inclusivas), `claim` e `signature`.

`Attestation::id` é o BLAKE3 no domínio `AKG:CHAIN:ATTEST:v1` sobre todos os campos exceto a assinatura. A assinatura é Ed25519 sobre `AKG:CHAIN:ATTEST:SIG:v1` seguido pelo id.

| `Claim` | Campos | Papel do signatário |
| --- | --- | --- |
| `Request` | `task`, `budget` | `Requester` |
| `Artifact` | `request` (id da solicitação), `artifact` | `Author` |
| `Evaluation` | `artifact`, `suite`, `environment`, `evidence`, `passed` | `Evaluator` |
| `Approval` | `action`, `artifact`, `evaluation` (id da avaliação), `policy` | `Approver` |
| `Revocation` | `delegate`, `role` | concedente (grantor) |

## Política

`AttestPolicy` possui chaves Ed25519 por conta e grants (`delegate`, `role`, `grantor`, `expires`). Cada par conta–papel aparece no máximo uma vez. `AttestPolicy::digest` cobre chaves e grants. Revogações são estado do registro e ficam fora do digest.

## Admissão

`admit(att, height)` verifica, nesta ordem: versão e esquema (`Attest("version")`), `chain_id`, `genesis` e `audience` iguais aos do registro (`Attest("domain")`), formato da conta, janela de altura (`Attest("window")`), chave conhecida e assinatura (`UnverifiedSignature`), signatário e nonce ainda não utilizados (`Attest("replay")`), 4096 folhas no registro (`Attest("full")`) e 64 atestados por signatário (`Attest("quota")`).

Uma revogação só é admitida quando o signatário é o `grantor` do grant (`Attest("authority")`). Ela passa a valer a partir da altura em que foi admitida.

A admissão não exige papel e não verifica vínculos ou conteúdo. Uma avaliação falsa assinada por uma conta com chave é admitida.

## Execução

`execute(approval, action, artifact, height, effect)` executa `effect` após todas as verificações. Se `effect` falhar, a aprovação permanece não utilizada e o registro não muda. Se passar, a aprovação é consumida e o recibo entra na MMR na mesma chamada. A exclusão entre chamadas concorrentes é `&mut self`.

| Verificação | Erro |
| --- | --- |
| id desconhecido | `Attest("unknown")` |
| atestado não é `Approval` | `Attest("kind")` |
| aprovação já consumida | `Attest("consumed")` |
| altura fora da janela da aprovação ou da avaliação | `Attest("window")` |
| aprovador ou avaliador sem papel vigente | `Attest("authority")` |
| `policy` difere do digest do registro | `Attest("policy")` |
| `action` difere do solicitado | `Attest("action")` |
| `artifact` difere da solicitação | `Attest("artifact")` |
| avaliação ausente, tipo errado ou artefato errado | `Attest("link")` |
| avaliação com `passed = false` | `Attest("evaluation")` |
| avaliador igual ao aprovador, ou autor igual a um deles | `Attest("separation")` |
| nenhuma proposta de artefato do autor vigente para a solicitação do solicitante vigente | `Attest("link")` |

## Status

`status(id, height)` retorna campos separados. Nenhum deles afirma que a declaração é verdadeira.

| Campo | Significado |
| --- | --- |
| `signature_valid` | assinatura verificada na admissão |
| `authority_confirmed` | signatário possui o papel do tipo de claim na altura solicitada |
| `included` | índice da folha na MMR do registro |
| `execution_recorded` | índice da folha do recibo quando a aprovação foi executada |
| `evidence_referenced` | declaração cita um hash de evidência; o registro não armazena a evidência nem verifica sua disponibilidade |

`inclusion_proof(leaf)` retorna prova, folha e raiz. A verificação é `arkhe_verify_core::rbb::mmr::verify`.

## Testes

`cargo test -p arkhe-chain --test attest` executa 14 testes. Cada invariante possui ao menos uma rejeição: campo alterado após assinatura, assinatura de outro domínio, segunda execução, 16 execuções concorrentes com um único efeito, chave sem papel, grant expirado, grant revogado, aprovação para A usada em B e declaração falsa que recebe apenas status prováveis.

`cargo test -p arkhe-chain --test attest_chain` executa 5 testes com dois nós: o segundo reproduz operações e chega à mesma raiz e recibo; um bloco reassinado com uma operação a menos, ordem errada, outro artefato ou execução repetida é rejeitado; transferência e operação compartilham um bloco; arquivo reaberto reconstrói o registro e recusa outros grants.

`cargo test -p arkhe-chain --test operator a_genesis_grant` cobre a linha `grant`: parsing, sete formatos recusados, hash igual a `new_with_grants`, e o binário não cria arquivo para conta ausente nem abre arquivo com grants diferentes.

Não há teste de fork, teste de sincronização P2P nem teste de precommit com blocos carregando operações.

O caso em que o autor do artefato também é aprovador ou avaliador está no código e não possui teste.
