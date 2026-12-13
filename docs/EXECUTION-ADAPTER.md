# Adaptador de execução — 2026-11-18

Um agente (uma skill Claude, um harness de computer-use, um wrapper cron) executa uma
tarefa e produz um artefato. O adaptador decide se isso conta: ele executa um invariante
determinístico sobre a execução concluída e confirma a evidência que o kernel procura, ou
exclui a execução com uma razão. Ele nunca autoriza.

Crate: `integration/arkhe-exec-adapter`. Nenhuma alteração em `arkhe-core`,
`arkhe-kernel`, `arkhe-governance` ou `arkhe-wormgraph` foi necessária.

## Por que nenhuma alteração no kernel foi necessária

`ContainmentGate::authorize_admitted` já exige, para uma intenção protegida, um formato preciso:

| Requisito (kernel) | O que o adaptador coloca ali |
|---|---|
| exatamente uma entrada de contexto `SourceReport` | digest do relatório de execução, que vincula a identidade do runner, o ID de execução e o artefato |
| exatamente uma entrada de contexto `AnalysisRecord`, admitida no armazenamento sob esse hash, `kind = "WorkerExecutionRecord"`, `subject = source` | o registro da execução do invariante |
| `worker.input_digest == source` | o invariante leu aquela execução, e nenhuma outra |
| `worker.output_digest == intent.parameters_digest` | a transição proposta *é* o veredito: `{invariant_id, invariant_version, source, output}` |
| `required_worker_evidence` permite `worker.module_id` | `InvariantProfile`: um módulo de invariante por classe de tarefa, nada por padrão |
| `required_worker_evidence` permite `worker.operation` | apenas `Analyze` |

As duas últimas linhas resumem todo o argumento. Um agente reportando o próprio trabalho
carrega `Execute`, e `Execute` nunca é permitido, de modo que uma saída de modelo não verificada
não pode autorizar nada — ela é rejeitada como `operation not allowed`. Uma classe de tarefa
à qual a governança nunca aderiu não possui nenhum requisito de evidência, e o kernel a rejeita
como `missing worker evidence policy`. O desconhecido é excluído, não liberado.

## A fronteira honesta

O adaptador torna explícita a fração verificável de um trabalho: **as tarefas para as quais
alguém consegue escrever um invariante decidível.** Para essas, a admissão é mecânica. Para o
restante, o adaptador retorna `Exclusion` e o humano decide. Ele não produz nenhum número nem
estimativa de quanto de um trabalho isso representa.

Um invariante deve ser uma função pura do relatório de execução e do artefato. Um auditor
reexecuta `Invariant::check` e recalcula cada digest; um invariante que leia o relógio, a rede
ou o sistema de arquivos quebra isso silenciosamente e, com isso, a única razão pela qual a
admissão significa algo. Esse requisito está documentado no trait e *não* é imposto pelo sistema
de tipos.

## Observado

`cargo test -p arkhe-exec-adapter`, 2026-11-18, local:

```
running 9 tests
test a_malformed_run_is_excluded_before_any_check ... ok
test an_unknown_invariant_excludes_and_commits_nothing ... ok
test a_failed_invariant_excludes_with_its_reason ... ok
test an_uncommitted_analysis_is_rejected ... ok
test an_uncovered_task_class_is_rejected ... ok
test a_substituted_artifact_is_rejected ... ok
test an_execute_record_cannot_stand_as_the_analysis ... ok
test invariant_holds_and_the_kernel_authorizes ... ok
test an_identical_retry_is_idempotent ... ok

test result: ok. 9 passed; 0 failed
```

Cada caso termina no kernel, não no adaptador: uma admissão que o kernel rejeitaria não é uma
admissão. `invariant_holds_and_the_kernel_authorizes` é o único caso que chega a
`AuthorizationDecision::Allow`.

Também observado, na mesma data:
`cargo check -p arkhe-kernel -p arkhe-wormgraph -p arkhe-governance -p arkhe-runtime --all-targets`
encerra com 0. `cargo clippy` sobre este crate não consegue concluir: ele falha antes em
`verification/crates/arkhe-verify-core/src/provenance_broker.rs:209`
(`needless_lifetimes`), um arquivo não rastreado de trabalho em andamento nesta branch.

## Não feito

- **Sem executor.** Nada aqui inicia uma skill ou sessão de computer-use. O adaptador recebe uma
  execução finalizada; capturá-la é responsabilidade do chamador, sendo Claude puro sem Arkhe.
- **O perfil está codificado no binário.** `POST /v1/tasks` existe — veja abaixo — mas `main.rs`
  escreve seu `InvariantProfile` inline, uma classe de tarefa para um invariante, tão não
  comprovado quanto a política `DevPolicyResolver` ao lado dele. Uma implantação real fornece um
  perfil assinado em vez de compilar em código qual invariante pode servir de análise para qual
  transição.
- **Um invariante, não uma biblioteca.** `invariants::NoDirectIdentifier` é real — veja abaixo.
  Os demais que importariam para trabalho real (um documento arquivado correspondendo ao seu
  registro de origem, uma migração que faça round-trip, um arquivo de pagamento reconciliando com
  um total) não estão escritos.
- **A junção é unilateral.** `arkhe-flow` agora consegue quitar `llm_output_unverified` quando
  recebe um veredito de invariante assinado, mas nada transforma uma `Admission` deste crate em
  um desses vereditos. `arkhe-exec-adapter` ainda não tem dependência em `arkhe-flow`, e as duas
  famílias de digest não estão reconciliadas: este crate usa `BLAKE3` com um domínio por tipo de
  objeto, enquanto campos de `arkhe-flow` chamam-se `*_sha256` e seu `is_hex64` verifica apenas o
  formato — 32 bytes em hex de qualquer maneira. Um digest `BLAKE3` caberia no campo e o nome seria
  uma mentira. Fechar isso exige um campo de perfil no corpo ou um `SHA-256` do artefato carregado
  ao lado dos digests do adaptador.
- **Sem ancoragem.** A evidência vai para qualquer `EvidenceCommitter` que o chamador passar. Os
  testes usam `WormGraph` em memória; durabilidade e ancoragem são responsabilidade do
  armazenamento, inalteradas por este crate.

## `arkhe-flow`: os dois verificadores ausentes

`packaging/core/crates/arkhe-flow` é um workspace Cargo separado, não rastreado no git nesta
data, com espinha dorsal própria: recibos Ed25519, um perfil Merkle e corpos de
admissão/commit/âncora. Mais cedo em 2026-11-18 ele não compilava. `verify` despachava
`"artifact"` para `check_artifact` e `"agent-action"` para `check_agent_action` e nenhuma das
funções existia, enquanto `check_admission`, `check_commit` e `check_anchor` existiam — os dois
tipos de carga útil que carregam saída de modelo eram exatamente os dois sem corpo de verificação.
Ambos foram escritos agora, sob os nomes de componente que `base_components()` já havia reservado
para eles.

**`check_artifact`** divide-se em recálculo e vinculação. A folha é reconstruída a partir dos
quatro digests declarados pelo recibo, e `fold_merkle` deve atingir a raiz declarada: isso é
`merkle`, que nenhuma entrada do chamador pode influenciar. Em seguida, `artifact`, `model`,
`data` e `pipeline` vinculam esses digests aos bytes que o chamador realmente possui. Eles
permanecem `NOT_PERFORMED` quando nada foi fornecido, de modo que um recibo verificado sem seus
arquivos resulta em `INCONCLUSIVE` e nunca `PASS`.

**`check_agent_action`** não consegue atingir `PASS`, por construção. Ele vincula `plan`,
`output` e `model` da mesma forma, e `produced` liga a ação ao que o armazenamento confirmou:
`PASS` quando o digest de artefato fornecido é a saída que esta ação assinou, `FAIL` quando é
outro. Então `llm_output` é definido como `INCONCLUSIVE` com uma nota — o recibo carrega o
axioma, este pacote não tem verificador de invariantes, logo a saída é assinada, não verificada.
Isso espelha como `anchor` permanece inconclusivo enquanto não existir cliente de âncora. O
veredito mais forte que uma ação assinada de agente pode obter é código de saída 2.

É aí que as duas metades se encontram. `arkhe-flow` agora consegue dizer *assinado, não
verificado*; `arkhe-exec-adapter` é o que quitaria esse axioma, pois é a peça que detém um
veredito de invariante. Um tipo de recibo carregando esse veredito é a junção, e ainda não
estava escrito.

### Observado

`cargo test -p arkhe-flow` em `packaging/core`, 2026-11-18: 12 aprovados, 0 falhas — os três que
existiam mais nove novos. Cinco cobrem `artifact` (uma prova que fecha com todos os arquivos
vinculados; uma raiz reassinada; um índice de folha contradito pela prova; um recibo sem
arquivos em mãos; um artefato substituído) e quatro cobrem `agent-action` (totalmente vinculado e
ainda inconclusivo; um artefato de outra execução; nenhum vínculo com armazenamento; um corpo
forjado que omite o axioma, recusado no schema antes mesmo de a assinatura ser verificada).

`cargo clippy -p arkhe-flow --all-targets` está limpo, após duas ocorrências pré-existentes de
`needless_borrow` dentro de `tampered_root_and_fabricated_anchor_fail` serem corrigidas; elas
bloqueavam o clippy para todo o crate. `cargo check --workspace --all-targets` em
`packaging/core` encerra com 0.

`cargo fmt -p arkhe-flow -- --check` ainda reporta um diff, começando em `prove_merkle`
(`src/lib.rs:148`), anterior a esta alteração. O crate não está limpo para `rustfmt`, e executar
`cargo fmt` sobre ele reescreveria linhas não relacionadas, então foi deixado intacto.

Não conectado: a CLI de `arkhe-flow` não tem subcomando `verify` nem forma de assinar um recibo
`artifact` ou `agent-action`. Ambos os tipos são acessíveis apenas pela biblioteca.

## A junção: um recibo de veredito que quita o axioma

Uma ação de agente não conseguia atingir `PASS`. Isso era correto, porém terminal: o axioma não
tinha nada que pudesse quitá-lo. A junção é um quarto tipo de recibo, `invariant`, assinado por
um quarto papel de mesmo nome, declarando que um invariante executou sobre uma ação de agente e
se manteve verdadeiro.

O axioma na ação de agente **nunca é reescrito**. Quitá-lo é uma declaração separada por uma
chave separada, de modo que um agente não pode liberar a si mesmo. Três mecanismos impõem isso
de forma independente:

- `check_role` aceita o novo papel, e `sign_body` recusa quando o papel do segredo não corresponde
  ao emissor do corpo, portanto a chave `flow` não pode assinar um veredito.
- `check_signer` busca o emissor na lista de confiança (trust roster), logo um veredito forjado
  com a chave `flow` além de `sign_body` falha na chave.
- `emit_gate0` ainda grava uma fixture de três papéis. Uma lista que não inclua deliberadamente o
  papel `invariant` não pode ser quitada de forma alguma.

`action_id` é o ID do recibo `agent-action`, que é o hash de seu corpo assinado, de modo que
nomeá-lo vincula plano, saída, modelo e ID do agente de uma só vez. `output_sha256` repete a
saída que o invariante leu, e `verify` verifica a repetição em vez de confiar nela — o teste
`a_verdict_that_checked_another_output_is_refused` existe porque redundância não verificada é
uma brecha.

`held: false` é um recibo legítimo. Vale assinar uma execução recusada, e um veredito que não se
manteve não quita nada: `llm_output` vai para `FAIL`, não `INCONCLUSIVE`, porque um veredito foi
apresentado e disse não.

### O que isto deliberadamente não decide

Nada aqui julga se um invariante é um teste adequado para uma tarefa. `arkhe-flow` não tem perfil
de governança; isso vive em `InvariantProfile` no lado do kernel. Assim, a quitação exige que o
chamador nomeie o invariante exigido por meio de `expect_invariant`, exatamente como
`expect_purpose` já funciona para a lista de confiança. Um chamador que não nomeie nenhum recebe
`INCONCLUSIVE` mesmo possuindo um veredito perfeitamente válido —
`a_verdict_nobody_asked_for_stays_inconclusive`. A questão de política é devolvida ao chamador
em vez de ser resolvida por uma assinatura.

`check_invariant`, que verifica um recibo de veredito isoladamente, também não consulta
`expect_invariant`: se este é o invariante correto é uma pergunta sobre a ação que ele quita, e
ela é feita lá.

### Observado

`cargo test --workspace` em `packaging/core`, 2026-11-18: 31 aprovados, 0 falhas em cinco crates,
com o próprio `arkhe-flow` em 22 — os 12 acima mais dez para a junção. Oito cobrem a quitação
(um veredito correspondente, que é a primeira e única maneira de uma ação de agente atingir código
de saída 0; um veredito que não se manteve; um sobre outra ação; um que verificou outra saída; um
de um invariante que o chamador não pediu; um veredito válido que ninguém pediu; um assinado pela
chave do agente; um fora da lista de confiança) e dois cobrem um recibo de veredito verificado
isoladamente.

`cargo clippy -p arkhe-flow --all-targets` está limpo.
`cargo clippy --workspace --all-targets` não está, e nenhuma das ocorrências está em linha
alterada aqui: `crates/arkhe-storage/src/lib.rs:140` (`needless_borrow`) e
`crates/arkhe-provenance-mcp/src/lib.rs:76` (`question_mark`). As edições nesses dois arquivos
foram três campos `None` em cada um, onde `VerifyInput` ganhou `action_id`, `invariant` e
`expect_invariant`.

Conectado desde então: `arkhe_provenance_mcp` carrega os campos para cada tipo, seu comando
`verify` aceita `--artifact --model --data --pipeline --plan --output --action --invariant
--expect-invariant` e a ferramenta MCP os anuncia. A fixture do Gate 0 agora entrega recibos
`artifact`, `agent-action` e `invariant`, para que terceiros possam reproduzir a quitação apenas
a partir dos arquivos — `packaging/core/HOW_TO_AUDIT.md`. A própria CLI de `arkhe-flow` ainda
não tem `verify`; ela apenas emite.

## O endpoint: `POST /v1/tasks`

`arkhe_runtime::task_admission`, mesclado no roteador do runtime ao lado de `/v1/runs` e
compartilhando seu bearer token.

A diferença entre os dois é o ponto central. `/v1/runs` admite um `WER` dizendo que uma execução
*aconteceu* — `output_digest: ZERO`, sem referências de evidência — o que prova que um portador
do token afirmou isso. `/v1/tasks` executa o invariante que a tarefa nomeia sobre o que a execução
realmente produziu, e responde com uma autorização ou uma exclusão acompanhada de sua razão.

`requested_by` é o ator autenticado e não é um campo do corpo. Um portador do token não pode
propor trabalho como outra pessoa e, como a requisição tem `deny_unknown_fields`, tentar enviar
esse campo resulta em 422 em vez de sobrescrita silenciosa —
`a_caller_cannot_name_the_requester`.

Os códigos de status carregam a distinção, de modo que um cliente que leia apenas o status não
possa confundir uma exclusão com sucesso:

| | |
|---|---|
| `200` | ADMITTED. O invariante se manteve e o kernel autorizou. O corpo carrega `authorization_ref` e os digests `analysis`, `source`, `output` e `operation_id` a partir dos quais um auditor faz replay. |
| `403` | EXCLUDED. Bem-formado, compreendido, recusado: um invariante que falhou, um invariante que este processo não possui ou uma rejeição do kernel. O corpo é a razão. |
| `400` | A requisição nomeia algo inutilizável — um alvo que não é digest, uma saída que não é hex, um identificador fora do intervalo. |
| `401` / `422` | Sem token ou token errado / campos malformados ou desconhecidos. |
| `503` | A evidência não pôde ser confirmada. Infraestrutura, não um veredito sobre a execução, e o motivo interno do armazenamento fica fora da resposta. |

### Observado

`cargo test -p arkhe-runtime`, 2026-11-18: 37 aprovados, 0 falhas, 2 ignorados (os casos
PostgreSQL), dos quais 8 são deste endpoint — um registro suprimido admitido; um registro
carregando identificador excluído com 403; um invariante que o processo não possui; uma classe de
tarefa fora do perfil recusada pelo kernel com `missing worker evidence policy`; três casos de
autenticação; um chamador tentando nomear o solicitante; três campos inutilizáveis; e uma nova
tentativa atingindo o mesmo `operation_id` e o mesmo `authorization_ref`.

## O primeiro invariante real

Até `invariants::NoDirectIdentifier`, toda `impl Invariant` no repositório estava nos próprios
testes deste crate. A frase acima — de que a fração automatizável de um trabalho é a parte para
a qual alguém consegue escrever um invariante decidível — não tinha instância.

Não é código novo. `arkhe_anonymize::release` já era uma função pura de um valor JSON retornando
um veredito binário com razão fechada. Conectá-la foi encontrá-la.

`release` suprime e *depois* verifica, de modo que a propriedade decidível sobre a saída de um
agente é se algo **precisou** ser suprimido: uma saída que não precisa de redação nunca carregou
um identificador. Um status `Refused` é pior — um padrão sobreviveu à supressão — e é reportado
separadamente. Os contadores são categorias, não nomes de campo: `labeled` quando a chave de um
campo é um rótulo conhecido de identificador, e `cpf`, `email`, `phone` para um padrão de valor
encontrado em qualquer lugar, inclusive dentro de texto livre sob uma chave inócua.
`a_cpf_buried_in_free_text_is_excluded` cobre este último caso, que é a falha realista: nada no
nome do campo avisa ninguém.

**A versão é uma obrigação.** Um auditor reexecuta `check` e deve chegar ao mesmo veredito, e
este delega para `arkhe-anonymize`, cujo conjunto de rótulos decide o resultado. Alterar esse
conjunto altera o veredito para os mesmos bytes, logo `NO_DIRECT_IDENTIFIER_VERSION` precisa mudar
junto, ou duas verificações diferentes alegarão ser a mesma. Nada impõe isso; é uma obrigação
declarada.

### Como está vinculado e por que isso é uma exceção

`arkhe-anonymize` vive em `packaging/core`, que a próxima seção afirma não poder ser uma
dependência de caminho deste workspace. Este único crate pode, porque tudo o que ele herda com
`workspace = true` — `anyhow`, `clap`, `serde`, `serde_json` — também está no
`[workspace.dependencies]` raiz. `arkhe-flow` não pode, por causa de `rand`. Portanto, o bloqueio
é por crate, não absoluto: ele ocorre exatamente quando o manifesto interno herda algo que o
workspace externo não declara.

Vale notar a direção: o monorepo agora depende de um crate no pacote de empacotamento, o que é
invertido se o pacote se destina a ser downstream. Realocar o motor de supressão ou declarar as
dependências ausentes na raiz resolveria isso, e ambas são decisões sobre como o pacote se
relaciona com o monorepo.

## Emitindo o veredito: o que o adaptador detém e o que não detém

`receipt::VerdictClaim` produz o corpo de um recibo `invariant` a partir de uma `Admission`. Ele
**não assina e não detém nenhuma chave.** Assinar pertence ao papel `invariant`, cujo segredo é
responsabilidade de quem opera o log, e o sentido de um papel separado é que este processo não
consiga liberar o próprio trabalho. Um emissor que aceitasse uma chave desfaria as três camadas
acima em uma única linha.

`held` não é parâmetro em lugar algum. Ele vem de qual construtor executou: `from_admission`
sempre `true`, `from_failure` sempre `false`. Um chamador não pode declará-lo.

`Admission` carrega um campo privado. Uma struct com campo privado não pode ser construída fora
de seu módulo, logo `admit` é a única maneira de obter uma, e `from_admission` está, portanto,
segurando algo que um invariante realmente produziu em vez de um valor que um chamador montou
para parecer um. Isso custou à suíte de testes uma refatoração: os casos adversariais costumavam
reconstruir uma `Admission` com um campo trocado, e agora passam um `WorkIntent` mutado
diretamente ao portão, que é sobre o que o portão decide de qualquer modo.

`from_admission` também recalcula o digest da execução e o compara com `admission.source`, de modo
que um veredito não pode ser emitido para uma execução usando os bytes de outra —
`a_claim_built_from_another_run_is_refused`. Apenas `Exclusion::InvariantFailed` produz uma
alegação de falha; as outras exclusões nunca chegaram a um verificador, logo o papel `invariant`
não tem nada a dizer sobre elas.

### As famílias de digest, transportadas em vez de unificadas

A alegação transporta o `SHA-256` do artefato ao lado do `BLAKE3` que o kernel viu, e
`a_claim_carries_both_digests_of_the_same_bytes` afirma que os dois diferem, de modo que nenhum
pode ser confundido com o outro. Essa é a reconciliação barata, não a honesta. A honesta é um
campo de perfil no corpo do recibo (`digest_algorithm`), para que um verificador saiba qual
algoritmo está checando em vez de inferir pelo nome do campo. Isso altera o schema de `arkhe-flow`
e não foi feito.

### O que ainda está pela metade

Os dois crates não podem ser vinculados pelo Cargo. `arkhe-flow` está em `packaging/core`,
`arkhe-exec-adapter` no workspace raiz, e ambos os manifestos herdam dependências com
`workspace = true`, que o Cargo resolve contra o workspace **mais externo**: uma dependência de
caminho da raiz para `packaging/core` falha com
`dependency.rand was not found in workspace.dependencies`, e a direção oposta falha da mesma
forma em `blake3`, `async-trait` e `thiserror`. Observado em 2026-11-18, ao adicionar a
`dev-dependency` e revertê-la.

Portanto, nenhum teste único atravessa admissão, emissão e consumo. O formato do corpo é afirmado
literalmente em `tests/flow_receipt.rs` e imposto do outro lado por `require_keys` no ramo
`invariant` de `arkhe_flow::validate_body` — uma divergência entre os dois não seria capturada por
nenhum deles. Um vetor lido por ambas as suítes capturaria isso, e não existe. Fechar isso
corretamente significa tornar `packaging/core` membro do workspace raiz ou fixar versões
explícitas em um dos dois manifestos; ambas são decisões sobre como o pacote se relaciona com o
monorepo.

### Observado

`cargo test -p arkhe-exec-adapter`, 2026-11-18: 14 aprovados, 0 falhas — os 9 casos de admissão
mais 5 para o emissor (ambos os digests sobre os mesmos bytes e o corpo exato; uma alegação de
outra execução; um ID de ação malformado; uma alegação `held: false` de um invariante que falhou;
uma exclusão que nunca chegou a um verificador).

`cargo clippy -p arkhe-exec-adapter` não consegue executar: ele falha antes em
`verification/crates/arkhe-verify-core/src/provenance_broker.rs:209`
(`needless_lifetimes`), um arquivo não rastreado de outro trabalho em andamento nesta branch.
