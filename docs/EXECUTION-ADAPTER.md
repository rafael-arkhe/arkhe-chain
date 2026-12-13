# Adaptador de execução — 2026-11-18

Um agente (uma skill do Claude, um harness de computer-use, um wrapper de cron) executa uma tarefa
e produz um artefato. O adaptador decide se isso conta: executa um
invariante determinístico sobre a execução concluída e ou faz commit da evidência
que o kernel exige, ou exclui a execução com um motivo. Ele nunca autoriza.

Crate: `integration/arkhe-exec-adapter`. Nenhuma alteração em `arkhe-core`,
`arkhe-kernel`, `arkhe-governance` ou `arkhe-wormgraph` foi necessária.

## Por que nenhuma alteração no kernel foi necessária

`ContainmentGate::authorize_admitted` já exige, para uma intenção
protegida, um formato preciso:

| Requisito (kernel) | O que o adaptador coloca ali |
|---|---|
| exatamente uma entrada de contexto `SourceReport` | digest do relatório da execução, que vincula a identidade do executor, o id da execução e o artefato |
| exatamente uma entrada de contexto `AnalysisRecord`, admitida na store sob esse hash, `kind = "WorkerExecutionRecord"`, `subject = source` | o registro da execução do invariante |
| `worker.input_digest == source` | o invariante leu aquela execução, e nenhuma outra |
| `worker.output_digest == intent.parameters_digest` | a transição proposta *é* o veredito: `{invariant_id, invariant_version, source, output}` |
| `required_worker_evidence` permite `worker.module_id` | `InvariantProfile`: um módulo de invariante por classe de tarefa, nada por padrão |
| `required_worker_evidence` permite `worker.operation` | apenas `Analyze` |

As duas últimas linhas são todo o argumento. Um agente reportando seu próprio trabalho
carrega `Execute`, e `Execute` nunca é permitido, de modo que uma saída de modelo não verificada
não pode autorizar nada — é rejeitada como `operation not allowed`. Uma classe de tarefa
na qual a governança nunca optou por entrar não possui requisito de evidência algum, e o
kernel a rejeita como `missing worker evidence policy`. O desconhecido é excluído,
não aprovado por omissão.

## A fronteira honesta

O adaptador torna explícita a fração verificável de um trabalho: **as tarefas para
as quais alguém consegue escrever um invariante decidível.** Para essas, a admissão é
mecânica. Para o restante, o adaptador retorna `Exclusion` e o humano decide.
Ele não produz nenhum número nem estimativa de quanto de um trabalho isso representa.

Um invariante deve ser uma função pura do relatório da execução e do artefato. Um
auditor reexecuta `Invariant::check` e recalcula cada digest; um invariante
que lê o relógio, a rede ou o sistema de arquivos quebra isso silenciosamente, e
com isso a única razão pela qual a admissão tem significado. Esse requisito está
documentado na trait e *não* é imposto pelo sistema de tipos.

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

Cada caso termina no kernel, não no adaptador: uma admissão que o kernel
rejeitaria não é uma admissão. `invariant_holds_and_the_kernel_authorizes` é o
único caso que alcança `AuthorizationDecision::Allow`.

Também observado, mesma data:
`cargo check -p arkhe-kernel -p arkhe-wormgraph -p arkhe-governance -p arkhe-runtime --all-targets`
termina com código 0. `cargo clippy` sobre esta crate não consegue concluir: falha antes em
`verification/crates/arkhe-verify-core/src/provenance_broker.rs:209`
(`needless_lifetimes`), um arquivo não rastreado de trabalho em andamento neste branch.

## Não concluído

- **Sem executor.** Nada aqui inicia uma skill ou uma sessão de computer-use. O
  adaptador recebe uma execução finalizada; capturá-la fica do lado do chamador, e é
  Claude simples sem Arkhe algum.
- **O perfil está fixado no binário.** `POST /v1/tasks` existe — veja
  abaixo — mas `main.rs` escreve seu `InvariantProfile` inline, uma classe de tarefa para
  um invariante, exatamente tão não provado quanto a política `DevPolicyResolver` ao lado
  dele. Uma implantação real fornece um perfil assinado em vez de compilar qual
  invariante pode atuar como análise para qual transição.
- **Um invariante, não uma biblioteca.** `invariants::NoDirectIdentifier` é real —
  veja abaixo. Os demais que importariam para trabalho real (um documento protocolado
  correspondendo ao registro de origem, uma migração com round-trip, um arquivo de pagamento
  reconciliando com um total) não estão escritos.
- **A junção é unilateral.** `arkhe-flow` agora consegue quitar
  `llm_output_unverified` quando recebe um veredito de invariante assinado, mas nada
  transforma uma `Admission` desta crate em um desses. `arkhe-exec-adapter` ainda não tem
  dependência de `arkhe-flow`, e as duas famílias de digest não estão
  reconciliadas: esta crate usa blake3 com um domínio por tipo de objeto, enquanto os
  campos de `arkhe-flow` chamam-se `*_sha256` e seu `is_hex64` verifica apenas o
  formato — 32 bytes em hex de qualquer maneira. Um digest blake3 caberia no campo e
  o nome seria uma mentira. Fechar isso exige um campo de perfil no corpo, ou um
  sha256 do artefato carregado junto aos digests do adaptador.
- **Sem ancoragem.** A evidência vai para qualquer `EvidenceCommitter` que o chamador
  passar. Os testes usam o `WormGraph` em memória; durabilidade e ancoragem são
  responsabilidade da store, inalterada por esta crate.

## arkhe-flow: os dois verificadores ausentes

`packaging/core/crates/arkhe-flow` é um workspace Cargo separado, não rastreado no
git nesta data, com sua própria espinha dorsal: recibos Ed25519, um perfil Merkle,
corpos de admissão/commit/âncora. Mais cedo em 2026-11-18 ela não compilava. `verify`
despachava `"artifact"` para `check_artifact` e `"agent-action"` para
`check_agent_action` e nenhuma das duas funções existia, enquanto `check_admission`,
`check_commit` e `check_anchor` existiam — os dois tipos de payload que carregam uma saída
de modelo eram exatamente os dois sem corpo de verificação. Ambos agora estão escritos,
sob os nomes de componente que `base_components()` já havia reservado para eles.

**`check_artifact`** divide-se em recálculo e vinculação. A folha é reconstruída
a partir dos quatro digests que o recibo declara, e `fold_merkle` deve atingir a
raiz declarada: isso é `merkle`, que nenhuma entrada do chamador pode influenciar. Em seguida,
`artifact`, `model`, `data` e `pipeline` vinculam esses digests aos bytes que o chamador
efetivamente possui. Eles permanecem `NOT_PERFORMED` quando nada foi fornecido, de modo que um
recibo verificado sem seus arquivos resulta em INCONCLUSIVE e nunca em PASS.

**`check_agent_action`** não consegue atingir PASS, por construção. Ele vincula `plan`,
`output` e `model` da mesma forma, e `produced` liga a ação ao que o
armazenamento registrou: PASS quando o digest do artefato fornecido é a saída que esta
ação assinou, FAIL quando é uma saída diferente. Em seguida `llm_output` é definido como
`INCONCLUSIVE` com uma nota — o recibo carrega o axioma, este pacote não tem
verificador de invariantes, logo a saída é assinada, não verificada. Isso espelha como
`anchor` permanece inconclusivo enquanto não existe cliente de âncora. O veredito mais forte
que uma ação de agente assinada pode obter é código de saída 2.

É aí que as duas metades se encontram. `arkhe-flow` agora consegue dizer *assinado, não
verificado*; `arkhe-exec-adapter` é o que quitaria esse axioma, porque é
a peça que detém um veredito de invariante. Um tipo de recibo carregando esse
veredito é a junção, e não estava escrito.

### Observado

`cargo test -p arkhe-flow` em `packaging/core`, 2026-11-18: 12 aprovados, 0 falhas
— os três que existiam mais nove novos. Cinco cobrem `artifact` (uma prova que
fecha com todos os arquivos vinculados; uma raiz reassinada; um índice de folha que a prova
contradiz; um recibo sem arquivos em mãos; um artefato substituído) e quatro
cobrem `agent-action` (totalmente vinculado e ainda inconclusivo; um artefato de
outra execução; sem vínculo algum com o armazenamento; um corpo forjado que omite o axioma,
recusado no esquema antes mesmo da verificação de assinatura).

`cargo clippy -p arkhe-flow --all-targets` está limpo, após dois avisos pré-existentes de
`needless_borrow` dentro de `tampered_root_and_fabricated_anchor_fail` serem
corrigidos; eles bloqueavam o clippy para toda a crate. `cargo check --workspace
--all-targets` em `packaging/core` termina com código 0.

`cargo fmt -p arkhe-flow -- --check` ainda reporta um diff, começando em
`prove_merkle` (`src/lib.rs:148`), anterior a esta alteração. A crate não está
limpa no rustfmt, e executar `cargo fmt` sobre ela reescreveria linhas não relacionadas, então
foi deixada como estava.

Não conectado: a CLI `arkhe-flow` não possui subcomando `verify`, nem forma de assinar
um recibo de artefato ou de ação de agente. Ambos os tipos são acessíveis apenas pela biblioteca.

## A junção: um recibo de veredito que quita o axioma

Uma ação de agente não podia alcançar PASS. Isso era correto, mas terminal: o axioma
não tinha nada que pudesse quitá-lo. A junção é um quarto tipo de recibo,
`invariant`, assinado por uma quarta role de mesmo nome, declarando que um
invariante foi executado sobre uma ação de agente e foi satisfeito.

O axioma na ação de agente **nunca é reescrito**. Quitá-lo é uma
declaração separada por uma chave separada, de modo que um agente não pode liberar a si mesmo. Três
mecanismos impõem isso, de forma independente:

- `check_role` aceita a nova role, e `sign_body` recusa quando a role secreta
  não corresponde ao emissor do corpo, de modo que a chave `flow` não pode assinar um veredito.
- `check_signer` consulta o emissor na lista de confiança, de modo que um veredito forjado
  com a chave `flow` contornando `sign_body` falha na chave.
- `emit_gate0` continua gerando uma fixture de três roles. Uma lista de confiança que não
  liste deliberadamente a role `invariant` não pode ser quitada de forma alguma.

`action_id` é o id do recibo de ação do agente, que é o hash de seu corpo
assinado, logo nomeá-lo vincula plano, saída, modelo e id do agente de uma só vez.
`output_sha256` repete a saída que o invariante leu, e `verify` verifica a
repetição em vez de confiar nela — o teste
`a_verdict_that_checked_another_output_is_refused` existe porque redundância não verificada
é uma brecha.

`held: false` é um recibo legítimo. Uma execução recusada merece ser assinada, e um
veredito não satisfeito não quita nada: `llm_output` vai para FAIL, não
INCONCLUSIVE, porque um veredito foi apresentado e ele diz não.

### O que isto deliberadamente não decide

Nada aqui julga se um invariante é um teste adequado de uma tarefa.
`arkhe-flow` não possui perfil de governança; isso vive em `InvariantProfile` no
lado do kernel. Portanto, a quitação exige que o chamador nomeie o invariante que
demanda, via `expect_invariant`, exatamente como `expect_purpose` já
funciona para a lista de confiança. Um chamador que não nomeia nenhum obtém INCONCLUSIVE mesmo
possuindo um veredito perfeitamente válido — `a_verdict_nobody_asked_for_stays_inconclusive`.
A questão de política é devolvida ao chamador em vez de ser resolvida por uma
assinatura.

`check_invariant`, que verifica um recibo de veredito por conta própria, também não
consulta `expect_invariant`: se este é o invariante certo é uma
questão sobre a ação que ele quita, e é respondida lá.

### Observado

`cargo test --workspace` em `packaging/core`, 2026-11-18: 31 aprovados, 0 falhas
entre cinco crates, com `arkhe-flow` em 22 — os 12 acima mais dez para
a junção. Oito cobrem a quitação (um veredito correspondente, que é a primeira e
única forma de uma ação de agente atingir código de saída 0; um veredito não satisfeito; um
sobre outra ação; um que verificou outra saída; um de um invariante que o
chamador não pediu; um veredito válido que ninguém pediu; um assinado pela
chave do agente; um de fora da lista de confiança) e dois cobrem um recibo de veredito
verificado isoladamente.

`cargo clippy -p arkhe-flow --all-targets` está limpo.
`cargo clippy --workspace --all-targets` não está, e nenhum dos dois avisos está em linha
alterada aqui: `crates/arkhe-storage/src/lib.rs:140` (`needless_borrow`) e
`crates/arkhe-provenance-mcp/src/lib.rs:76` (`question_mark`). As edições nesses
dois arquivos foram três campos `None` em cada, onde `VerifyInput` ganhou
`action_id`, `invariant` e `expect_invariant`.

Conectado desde então: `arkhe_provenance_mcp` carrega os campos para cada tipo, seu
comando `verify` aceita `--artifact --model --data --pipeline --plan --output
--action --invariant --expect-invariant`, e a ferramenta MCP os anuncia. A
fixture Gate 0 agora traz um recibo `artifact`, um `agent-action` e um `invariant`,
para que um terceiro possa reproduzir a quitação apenas com arquivos —
`packaging/core/HOW_TO_AUDIT.md`. A CLI `arkhe-flow` em si ainda não possui
`verify`; ela apenas emite.

## O endpoint: POST /v1/tasks

`arkhe_runtime::task_admission`, integrado ao roteador do runtime ao lado de
`/v1/runs` e compartilhando seu token bearer.

A diferença entre os dois é o ponto central. `/v1/runs` admite um WER
dizendo que uma execução *aconteceu* — `output_digest: ZERO`, sem referências de evidência — o que prova
que um portador do token disse isso. `/v1/tasks` executa o invariante que a tarefa nomeia
sobre o que a execução realmente produziu, e responde com uma autorização ou uma
exclusão carregando seu motivo.

`requested_by` é o ator autenticado e não é um campo do corpo. Um portador do
token não pode propor trabalho como outra pessoa, e como a requisição possui
`deny_unknown_fields`, tentar enviar um resulta em 422 em vez de uma sobrescrita
silenciosa — `a_caller_cannot_name_the_requester`.

Os códigos de status carregam a distinção, para que um cliente que lê apenas o status
não confunda uma exclusão com sucesso:

| | |
|---|---|
| `200` | ADMITTED. O invariante foi satisfeito e o kernel autorizou. O corpo carrega `authorization_ref` e os digests `analysis`, `source`, `output` e `operation_id` a partir dos quais um auditor faz replay. |
| `403` | EXCLUDED. Bem-formada, compreendida, recusada: um invariante falho, um invariante que este processo não possui ou uma rejeição do kernel. O corpo é o motivo. |
| `400` | A requisição nomeia algo inutilizável — um alvo que não é um digest, uma saída que não é hex, um identificador fora do intervalo. |
| `401` / `422` | Sem token ou token incorreto / campos malformados ou desconhecidos. |
| `503` | Evidência não pôde ser persistida. Infraestrutura, não um veredito sobre a execução, e o motivo interno da store fica fora da resposta. |

### Observado

`cargo test -p arkhe-runtime`, 2026-11-18: 37 aprovados, 0 falhas, 2 ignorados (os
casos de PostgreSQL), dos quais 8 são deste endpoint — um registro suprimido admitido;
um registro carregando identificador excluído com 403; um invariante que o processo não
possui; uma classe de tarefa fora do perfil recusada pelo kernel com `missing
worker evidence policy`; três casos de autenticação; um chamador tentando nomear o
solicitante; três campos inutilizáveis; e uma nova tentativa atingindo o mesmo `operation_id`
e a mesma `authorization_ref`.

## O primeiro invariante real

Até `invariants::NoDirectIdentifier`, toda `impl Invariant` no repositório
estava nos testes da própria crate. A frase acima — de que a fração automatizável
de um trabalho é a parte para a qual alguém consegue escrever um invariante decidível — não tinha
instância real.

Não é código novo. `arkhe_anonymize::release` já era uma função pura de um
valor JSON retornando um veredito binário com motivo fechado. Conectá-la foi
encontrá-la.

`release` suprime e *depois* verifica, de modo que a propriedade decidível sobre a
saída de um agente é se algo **precisou** ser suprimido: uma saída que não precisa de
redação nunca carregou um identificador. Um status `Refused` é pior — um
padrão sobreviveu à supressão — e é reportado separadamente. Os contadores são
categorias, não nomes de campos: `labeled` quando a chave de um campo é um rótulo conhecido
de identificador, e `cpf`, `email`, `phone` para um padrão de valor encontrado em qualquer lugar, inclusive
dentro de texto livre sob uma chave inócua. `a_cpf_buried_in_free_text_is_excluded`
cobre esse último caso, que é a falha realista: nada no nome do campo
avisa ninguém.

**A versão é uma obrigação.** Um auditor reexecuta `check` e precisa chegar ao
mesmo veredito, e este delega para `arkhe-anonymize`, cujo conjunto de rótulos
o decide. Alterar esse conjunto altera o veredito para os mesmos bytes, logo
`NO_DIRECT_IDENTIFIER_VERSION` precisa mudar junto, ou duas verificações diferentes
alegarão ser a mesma. Nada impõe isso; é uma obrigação declarada.

### Como está vinculada e por que isso é uma exceção

`arkhe-anonymize` vive em `packaging/core`, que a seção seguinte diz não poder
ser uma path dependency deste workspace. Esta crate específica consegue, porque tudo o que
ela herda com `workspace = true` — `anyhow`, `clap`, `serde`, `serde_json` —
também está no `[workspace.dependencies]` da raiz. `arkhe-flow` não consegue, por causa de
`rand`. Logo o bloqueio é por crate, não absoluto: ele ocorre exatamente quando o
manifesto interno herda algo que o workspace externo não declara.

A direção merece nota: o monorepo agora depende de uma crate no
pacote de empacotamento, o que é invertido se o pacote se destina a ser downstream.
Realocar o motor de supressão, ou declarar as dependências ausentes na
raiz, resolveria ambos os casos, e ambos são decisões sobre como o pacote se relaciona
com o monorepo.

## Emitindo o veredito: o que o adaptador detém e o que não detém

`receipt::VerdictClaim` produz o corpo de um recibo `invariant` a partir de uma
`Admission`. Ele **não assina e não detém nenhuma chave.** Assinar pertence à
role `invariant`, cujo segredo é responsabilidade de quem opera o log, e o
ponto de uma role separada é que este processo não pode liberar seu próprio trabalho. Um
emissor que recebesse uma chave desfaria as três camadas acima em uma linha.

`held` não é parâmetro em lugar algum. Ele vem de qual construtor executou:
`from_admission` sempre `true`, `from_failure` sempre `false`. Um chamador não pode
informá-lo.

`Admission` carrega um campo privado. Uma struct com campo privado não pode ser construída
fora do seu módulo, logo `admit` é a única forma de obter uma, e
`from_admission` portanto detém algo que um invariante realmente produziu
em vez de um valor que um chamador montou para parecer um. Isso custou à suíte de testes
uma refatoração: os casos adversariais antes reconstruíam uma `Admission` com um
campo trocado, e agora passam um `WorkIntent` mutado direto para o gate, que
é sobre o que o gate decide de qualquer modo.

`from_admission` também recalcula o digest da execução e o compara com
`admission.source`, de modo que um veredito não pode ser emitido para uma execução usando os bytes
de outra — `a_claim_built_from_another_run_is_refused`. Apenas
`Exclusion::InvariantFailed` produz uma reivindicação de falha; as demais exclusões nunca
chegaram a um verificador, logo a role `invariant` não tem nada a declarar sobre elas.

### As famílias de digest, carregadas em vez de unificadas

A reivindicação carrega sha256 do artefato ao lado do blake3 que o kernel viu, e
`a_claim_carries_both_digests_of_the_same_bytes` assegura que ambos diferem, de modo que
nenhum pode ser confundido com o outro. Esta é a reconciliação barata, não a
honesta. A honesta é um campo de perfil no corpo do recibo
(`digest_algorithm`), para que um verificador saiba qual algoritmo está verificando em vez
de inferi-lo pelo nome do campo. Isso altera o esquema de `arkhe-flow` e não está
feito.

### O que ainda está pela metade

As duas crates não podem ser vinculadas pelo Cargo. `arkhe-flow` está em `packaging/core`,
`arkhe-exec-adapter` no workspace raiz, e ambos os manifestos herdam
dependências com `workspace = true`, que o Cargo resolve contra o
workspace **mais externo**: uma path dependency da raiz para `packaging/core`
falha com `dependency.rand was not found in workspace.dependencies`, e a
direção inversa falha da mesma forma em `blake3`, `async-trait` e `thiserror`.
Observado, 2026-11-18, adicionando a dev-dependency e revertendo-a.

Logo nenhum teste único atravessa admissão, emissão e consumo. O formato do corpo é
verificado literalmente em `tests/flow_receipt.rs` e imposto do outro lado por
`require_keys` no ramo `invariant` de `arkhe_flow::validate_body` — uma divergência
entre os dois não seria detectada por nenhum deles. Um vetor lido por ambas as suítes
detectaria, e não existe. Fechar isso corretamente significa tornar `packaging/core`
membro do workspace raiz, ou fixar versões explícitas em um dos dois
manifestos; ambos são decisões sobre como o pacote se relaciona com o monorepo.

### Observado

`cargo test -p arkhe-exec-adapter`, 2026-11-18: 14 aprovados, 0 falhas — os 9
casos de admissão mais 5 para o emissor (ambos os digests sobre os mesmos bytes e o
corpo exato; uma reivindicação de outra execução; um action id malformado; uma reivindicação
`held: false` de um invariante falho; uma exclusão que nunca chegou a um verificador).

`cargo clippy -p arkhe-exec-adapter` não consegue executar: falha antes em
`verification/crates/arkhe-verify-core/src/provenance_broker.rs:209`
(`needless_lifetimes`), um arquivo não rastreado de outro trabalho em andamento neste
branch.
