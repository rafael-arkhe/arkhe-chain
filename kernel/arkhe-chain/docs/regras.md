# Regras de acordo, vivacidade e recuperação

Idioma: Português (canônico) | [English](../../../docs/en/protocol/regras.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/regras.md`](../../../docs/regras.md).

Este documento declara as regras que o código impõe hoje e, para cada uma, onde ela reside e qual teste a exercita. Onde uma regra é fraca, o texto afirma explicitamente que é fraca. Nada aqui constitui prova formal: a verificação é feita por testes, nos cenários listados.

O cenário é a testnet local: quatro validadores, peso 1 cada, e um único processo selador. O crate não é homologado. O tip público de referência é `1182b4ff` (`rafael-arkhe/arkhe-chain`); este monorepo porta as regras A/P/R sem o papel `executor` do tip.

## Modelo

- **Validador honesto:** executa este código sem modificações. Assina no máximo um precommit por altura para o bloco canônico em seu próprio nó.
- **Validador faltoso:** pode assinar blocos diferentes na mesma altura, selar fora de hora ou permanecer silencioso.
- **Rede:** os pares são endereços nomeados. Uma mensagem pode atrasar ou se perder. Não há descoberta automática.

## Acordo (Agreement)

**A1. A confirmação exige mais de dois terços.** Um nó registra a altura `h` como confirmada quando os votos na rodada mais alta, sobre seu hash canônico em `h`, satisfazem `votes × 3 > validators × 2`. Com quatro validadores, são três votos. A confirmação é sequencial: `h` só confirma após `h − 1`. Confirmar não move o tip.
Onde: `ArkheNode::bft_commit`. Teste: `a1_a_height_commits_only_with_more_than_two_thirds_of_the_validators`.

**A2. Um nó conta votos apenas para o seu próprio bloco canônico.** Voto para um irmão é `Fork`. Voto para bloco desconhecido é `UnknownBlock`. Voto de não-validador é `NotProposer`. Assinatura que não pertence à chave do validador é `BadProposerSignature`. Voto para outro chain id é `ChainId`. O mesmo voto é contado apenas uma vez.
Onde: `ArkheNode::note_precommit`. Teste: `a2_a_node_counts_votes_only_for_its_own_canonical_block`.

**A3. Dois blocos na mesma altura não podem ambos confirmar com no máximo um validador faltoso.** A confirmação exige três de quatro votos. Dois conjuntos de três compartilham ao menos dois validadores, e um validador honesto assina apenas um bloco por altura. Com zero faltosos e a rede particionada dois-a-dois, nenhum lado confirma. Com um faltoso assinando ambos os blocos, no máximo um lado confirma.
Onde: A1 e A2 em conjunto. Teste: `a3_two_blocks_at_one_height_cannot_both_commit_with_one_double_signer`.

**A4. Com dois faltosos em quatro, o acordo falha.** Se dois validadores assinarem ambos os blocos, os dois lados atingem três votos e confirmam blocos diferentes. Esse é o limite da regra, e o teste demonstra isso intencionalmente.
Teste: `a4_two_double_signers_of_four_break_agreement`.

**A5. Um bloco canônico não é substituído.** Um irmão de outro proponente é registrado como `Fork` e não altera o tip. Uma cadeia mais longa não altera o tip. Dois blocos do mesmo proponente na mesma altura são `Equivocation` e o segundo não é armazenado. Não há reorg, antes nem depois da confirmação.
Onde: `ArkheNode::import_block`. Teste: `a5_a_committed_block_is_not_replaced_by_a_sibling_or_a_longer_chain`.

O que o acordo não cobre:

- Não há evidência de falta nem punição. Assinatura dupla não é detectada por um nó que enxerga apenas um lado.
- Um fork não se resolve sozinho. Se dois processos selarem e a rede se dividir, cada nó mantém o bloco que viu primeiro, para sempre. Sair disso exige apagar o arquivo nos nós do lado descartado, o que é uma decisão de operador fora do protocolo.
- O conjunto de validadores é o do gênese. Ele não muda.

## Vivacidade (Liveness)

**P1. O selador só sela após ouvir todos os pares nomeados na passagem.** Um par que não respondeu, ou cujo tip anunciado está atrasado, retém a selagem. Transações e atestados permanecem na fila até uma passagem em que todos respondam no mesmo tip. Com um validador parado, a altura não avança; quando ele retorna, o que aguardava é selado.
Onde: `OperatorHandle::catch_up` e `heard_every_peer`. Teste: `p1_the_sealer_seals_only_after_every_named_peer_answered`.

**P2. Um bloco exige conteúdo.** Sem transação nem atestado na fila, nenhum bloco é selado. O timestamp do bloco 1 é `--time`; cada bloco seguinte usa o do pai mais um.
Onde: `ArkheNode::propose_and_seal_block` e `seal_timestamp`. Teste: `the_sealing_operator_takes_lists_from_the_inbox_and_seals_them`, em `tests/operator.rs`.

O que a vivacidade não garante:

- **Sem tolerância a falhas de parada (crash tolerance).** A1 confirmaria com três de quatro votos, mas P1 não deixa o bloco nascer com um par fora do ar. A rede para com qualquer validador parado. Essa é uma escolha: sem reorg, selar sem ouvir todos arrisca um fork permanente quando existe mais de um selador.
- **Sem failover do selador.** Se o único processo com `--seal` parar, ninguém sela. Não há rodada após a 0 nem seleção de proponente.
- **Sem prazo (deadline).** Nada garante que uma transação aceita seja selada dentro de um tempo determinado.

## Recuperação (Recovery)

**R1. Um nó que perdeu seu arquivo ressincroniza a partir do gênese.** Ele começa na altura 0, busca blocos dos pares, reproduz cada um contra a raiz do cabeçalho e vota novamente. Os votos dos demais chegam novamente e a altura confirmada é reconstruída.
Onde: `sync_pass` e `attest_configured`. Teste: `r1_a_follower_that_lost_its_file_syncs_from_genesis_and_votes_again`.

**R2. Um nó reiniciado retoma a partir do próprio arquivo.** Altura, tip, altura confirmada e fila de transações retornam como estavam. O arquivo é reproduzido desde o gênese na abertura e recusado se o resultado diferir do armazenado. A altura confirmada no arquivo é uma alegação: `open` a reconstrói com `bft_commit` e os votos armazenados.
Onde: `ArkheNode::open`. Teste: `r2_a_restarted_node_resumes_from_its_file`.

**R3. Um temporário órfão bloqueia a inicialização até ser removido.** Um processo encerrado no meio de uma gravação deixa `<file>.arkhe-tmp`. O nó não inicia enquanto ele existir e retorna `Snapshot`. O arquivo da cadeia é trocado inteiro ou não é trocado, portanto o órfão pode ser removido.
Onde: `persist::write_atomic`. Testes: `r2_a_restarted_node_resumes_from_its_file` e `a_stale_temporary_file_cannot_be_followed_or_truncated`, em `tests/audit_regressions.rs`.

**R4. Um bloco entregue por dois caminhos não quebra a sincronização.** Um voto pode carregar o bloco enquanto a busca ainda o solicita. A busca aceita um bloco que já é canônico no nó.
Onde: `import_synced` em `src/p2p.rs`. Teste: `r4_a_synced_reimport_of_an_already_canonical_block_is_not_a_failed_walk`.

O que a recuperação não cobre:

- **A fila de atestados não fica no arquivo.** Um selador reiniciado perde os atestados em espera. As transações em espera retornam.
- **Sem recuperação de fork**, conforme declarado em Acordo.
- **Sem backup.** Um nó com arquivo corrompido precisa ser apagado e ressincronizado (R1), o que só funciona enquanto os outros três estiverem no ar (P1).

## Autorização

As regras do registro de atestados estão em [atestados.md](atestados.md). Neste monorepo, o caminho de execução difere do tip público: não existe o papel `executor`.

**Z1. `Execute` não tem assinatura própria.** A operação de bloco é `AttestOp::Execute`, coberta apenas pela assinatura do proponente. Quem sela pode consumir uma aprovação válida. O recibo não nomeia um executor. O tip público exige um atestado `Execution` assinado por uma conta com papel `executor`; isso não foi portado propositalmente.
Onde: `AttestOp::Execute` e `submit_execution`. Consulte [atestados.md](atestados.md).

**Z2. Separação de papéis na admissão.** Avaliador e aprovador são contas distintas; o autor do artefato não é avaliador nem aprovador. Os papéis de gênese são `requester`, `author`, `evaluator` e `approver`.
Teste da suíte de atestados: `Attest("separation")` (gate `attest-separation`).

**Z3. O campo `budget` da solicitação é assinado e não é cobrado.** O registro armazena o valor; a execução local não soma custos contra o orçamento. O tip público recusa com `Attest("budget")`; isso não está neste monorepo.
Consulte [atestados.md](atestados.md).

**Z4. Uma aprovação é de uso único.** Uma segunda execução da mesma aprovação retorna `Attest("consumed")`.
Consulte o gate `attest-consumed`.

O que a autorização não cobre:

- **O veredito de admissão de transação não é assinado por ninguém.** `apply_tx` exige `DecisionVerdict` com `Allow`, `subject` da transação e política local (`Admission("policy")`), e não exige assinatura de uma autoridade de política. Quem possui a chave de uma conta pode emitir seu próprio veredito, como faz `examples/testnet_faucet_tx.rs`.
- **`--inbox` não autentica quem escreve.** O que protege é a assinatura de cada transação e atestado. Quem puder gravar no diretório pode preencher a fila.
- **O efeito da execução é off-chain.** O recibo registra que a execução foi autorizada e consumida, não que a ação foi aplicada corretamente.

## Como reexecutar

```bash
cargo test -p arkhe-chain --test devnet_rules -- --test-threads=1
```

```bash
cargo test -p arkhe-chain --test audit_regressions -- --test-threads=1
```

```bash
bash kernel/arkhe-chain/testnet/scripts/smoke-local.sh
```

O terceiro comando inicia processos locais e verifica transferência, atestados (4 ops), replay, parada de um seguidor, catch-up e reinicialização. Ele não homologa.
