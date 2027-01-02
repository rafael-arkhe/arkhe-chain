# arkhe-bugbounty

Status: CANDIDATO A IMPLEMENTAÇÃO — NÃO CONGELADO.

## Execução sensível à revisão

`execute_triage_reviewed` adiciona o `ReviewRouter` separado e uma fila local priorizada
de revisão. Crítico/Alto sempre exigem revisão; sinais desconhecidos são conservadores.
Use `ReviewProtectedPolicy` para proibir o ponto de entrada legado sem roteamento. `AUTO_ACCEPT`
nunca contorna análise admitida ou governança, e a política padrão de revisão não
habilita execução automática. Aprovação humana exige atestação admitida de forma independente
por um worker de verificação aprovado; nenhuma chave humana de produção ou
aprovação é fornecida. Veja [roteamento de revisão, ativação e limites](../../docs/security/REVIEW-ROUTER-2026-10-18.md).

`TriageExecutor` executa leitura → verificação de escopo → análise → admissão → proposta → autorização → execução
→ registro. Relatórios e saídas do analisador permanecem não confiáveis até admissão verificada.

## Identidade e detecção de conflitos

`RequestIdentity` é fornecida uma única vez pelo chamador. `operation_id()` agora usa
`AKG-CBOR-v1` com domínio `AKG:OPERATION:v2\0`, vinculando tipo, alvo estável e nonce
do chamador. **Parâmetros são excluídos** e armazenados separadamente como `parameters_digest`.
A identidade exata é `BLAKE3("AKG:OPERATION:v2\0" || AKG-CBOR-v1({intent_type, target, request_identity}))`.
`parameters_digest` não está dentro desse mapa. Os testes de regressão existentes
`operation_id_excludes_parameters_and_timestamp_but_binds_request`,
`same_request_different_parameters_conflicts_without_second_write` e
`pending_request_different_parameters_conflicts` cobrem essa distinção; a
suíte PostgreSQL também verifica a divergência entre dois executores.
O domínio v2 evita confusão com o algoritmo anterior candidato de ID.
Mesma identidade e mesmos parâmetros repetem o resultado. Mesma identidade e parâmetros
alterados retornam `Error::ParameterMismatch` (adaptadores HTTP devem mapear para 409).
Uma nova ação pretendida precisa de um novo nonce do chamador.

Um alvo HackenProof é o digest estável do identificador do relatório. O digest de conteúdo
mutável do relatório é `ContextKind::SourceReport`. Consequentemente, uma triagem que altera
a severidade do relatório não pode criar silenciosamente outra operação durante uma retentativa.
O gate vincula a entrada da análise admitida ao snapshot de origem e a saída ao
digest de parâmetros; exige uma referência explícita de análise e uma de origem.

## Governança e evidências

Evidências de severidade agora possuem um contrato explícito sensível ao domínio: WebMobile pode combinar
uma linha revisada da tabela e um vetor CVSS 3.1 Base sob política confiável; os demais
domínios usam tabela ou fallback CVSS justificado. `validate_triage` verifica consistência
sem inferência nem escritas externas. O perfil opcional classificado Ollama vincula
digests de classificação e política antes da atestação; a análise legada é explicitamente
não verificada para esse fim. A `VerifiedTriagePolicy` opt-in agora exige vínculos tipados de classificação/política
no gate do kernel, apoiados por um quórum Ed25519 e um registro fixado de forma independente.
Candidatos locais não assinados não são ativados automaticamente. Veja [contrato de classificação e limites](../../docs/security/TRIAGE-CLASSIFICATION.md).

A governança fornece módulos e operações cognitivas permitidas; evidência ausente,
política ausente, vínculos de proposta divergentes e módulos não aprovados falham em modo fechado.
`PgKernel<V>` persiste WER canônico e envelope atomicamente no `PgWormGraph`.
`WorkerVerifier` é obrigatório. `SignedWorkerVerifier` agora implementa verificação
Ed25519 destacada com `verify_strict`, vínculo de tenant/hash/desfecho, vínculos de chave
de módulo/versão/operação aprovados e uma flag ativo/revogado. Ele verifica pais declarados
por meio de seu `EvidenceReader`; chaves de execução podem exigir entrada admitida.
Chaves privadas permanecem com o worker. A implantação deve fornecer raízes públicas de confiança
aprovadas e um assinante confiável, e recarregar seu registro em caso de revogação; nenhum padrão
aceita IDs de módulo ou hashes autodeclarados. Uma análise assinada é evidência de que um
worker confiável executou aquela análise, não prova de que o relatório subjacente seja verdadeiro.
A admissão em banco de dados é idempotente por hash de registro e verifica pais causais.
Vetores golden para objetos antigos com contexto vazio/operação não especificada são preservados.

## Journal durável e log operacional

`PgOperations` implementa `Journal` e `OperationalLog`, usando RLS por tenant e
uma role de operações separada das roles de append/leitura de evidências. Migrações são
aditivas; identidades de código-fonte de migrações existentes permanecem inalteradas.

O escopo de unicidade do journal é `(tenant, caller, request, type, target)`.
Uma transação `INSERT/ON CONFLICT` compara parâmetros em colisões. A reserva
é confirmada antes da análise; `DISPATCHED` é confirmado antes da chamada externa.
Somente o token proprietário da reserva pode despachar ou concluir. Chamadores concorrentes veem
uma resposta concluída em cache ou um desfecho pendente; não conseguem despachar duas vezes.

Uma queda antes do despacho deixa `PREPARED`; timeout/cancelamento após despacho ou
falha ao admitir/armazenar o resultado deixa `DISPATCHED`. Ambos exigem reconciliação.
**Nenhum lease expirado ou tomada automática repete uma escrita externa incerta.**
Trata-se de despacho conservador no máximo uma vez (at-most-once), não execução upstream exactly-once.
`manual_reconciliation_requests` agora retém marcadores explícitos de falha/escalonamento.
O comando somente leitura `manual_reconciliation list` reporta
`manual_reconciliation_required: true`; `manual_reconciliation metrics` exporta
`arkhe_bugbounty_manual_reconciliation_required` por tenant. Operações não resolvidas
com mais de cinco minutos também entram na fila, inclusive cancelamento antes do log.
Operações concluídas deixam a fila ativa enquanto seu histórico de escalonamento permanece.
Esses comandos não inferem sucesso upstream nem repetem uma chamada incerta.
Investigação do desfecho pelo operador permanece necessária sem uma consulta upstream confiável.

Falhas e rejeições gravam `bugbounty_operational_log`, nunca evidência de sucesso de
execução. Logs possuem `expires_at` de 30 dias; uma tarefa de manutenção da implantação usando
`arkhe_admin` deve expurgar entradas expiradas. Journals não são expurgados junto com logs.
`OperationJournal` permanece uma implementação de referência em memória para testes locais.

## Validação

```
cargo test -p arkhe-bugbounty -p arkhe-core -p arkhe-kernel --locked
cargo test -p arkhe-bugbounty --features postgres-integration --locked
```

O segundo comando exige `ARKHE_TEST_DATABASE_URL` para uma role real de runtime PostgreSQL
migrada com `arkhe_append`, `arkhe_read` e `arkhe_operations`.
Os testes cobrem conflito, retentativas, concorrência, journal/evidência persistente após
reconexão, dois executores independentes, isolamento de tenant, rejeição de recibo não confiável,
fronteiras de recuperação de operação preparada e falha parcial após escrita externa.
O exemplo em processo separado `persistence_probe` e
`scripts/bugbounty_restart_probe.py` verificam sobrevivência de resposta/evidência através de um
reinício real de um contêiner PostgreSQL local de teste explicitamente rotulado.
A fixture B0 é explicitamente sintética e admitida por um verificador de teste com pinagem de hash.
Os testes não atestam verificação de proveniência em produção nem uma escrita real no HackenProof.

## Ancoragem B0

Veja `ops/besu/README.md`: uma rede QBFT local de quatro validadores, `AnchorRegistry`,
exportação de um checkpoint persistido do WormGraph e verificação offline de MMR BLAKE3
via `arkhe-verify.wasm`. Besu é um transporte de ancoragem, nunca autoridade de admissão.
O workflow dedicado inclui imposição real de versão (mínimo 26.7.1).
Evidência local não estabelece sucesso de CI remota nem prontidão para produção.

## Dependências externas pendentes

O analisador local Ollama está disponível; seu assinante/custódia de produção e perfil de governança ainda precisam de configuração. `AuthenticatedMcp` e
`HttpHackenProofClient<W>` fornecem o transporte HTTP e uma fronteira explícita de normalização.
`HackenProofWireCodec` deve ser fornecido a partir do esquema real autenticado;
nenhum padrão adivinha os argumentos/resposta upstream ou promete deduplicação no servidor.
`HACKENPROOF_API_KEY` é lida apenas quando solicitada pelo construtor de ambiente ou
comando de catálogo. Ela não está disponível no ambiente de execução desta rodada.
Antes de escritas em produção: implante raízes de confiança/custódia de assinatura aprovadas, valide o contrato real
do servidor e configure reconciliação do operador. Nenhuma credencial de API é
armazenada aqui. A documentação pública do HackenProof confirma triagem MCP, mas não é uma
especificação de wire/esquema ou deduplicação transacional:
https://hackenproof.com/blog/ai-bug-bounty-triage-mcp-server-hackenproof

## Recibos assinados

`SignedWorkerReceipt` é destacado do WER e assina uma projeção canônica separada por domínio
de tenant, ID da chave, hash do WER, carimbo de tempo de conclusão e desfecho.
`worker_receipts` persiste material recebido separadamente da evidência normativa;
apenas a verificação de assinatura/proveniência permite admissão do WER. Recibos inválidos
nunca se tornam evidência no WormGraph. As chaves de teste são geradas pelo RNG do sistema
operacional e executam assinatura/verificação Ed25519 real, incluindo uma cadeia assinada
pai/filho no PostgreSQL após reconexão. Isso não atesta um
worker de produção, KMS, distribuição de chaves, política de atualidade ou serviço de rotação de raiz.

## Pinagem de contrato MCP

O transporte fixa deliberadamente o protocolo MCP `2025-11-25` e rejeita outra
versão negociada; não reivindica compatibilidade com revisões mais novas do protocolo.
HTTP JSON e SSE são suportados com corpos/catálogos delimitados, inicialização de sessão,
verificações de ID de resposta, TLS para endpoints não loopback, redirecionamentos desabilitados e
retentativas HTTP desabilitadas. Definições completas de ferramentas são fixadas, incluindo descrições, esquemas,
anotações e extensões. Pins usam JSON com chaves ordenadas/codificação numérica serde com
domínio BLAKE3 `AKG:MCP:TOOL:JSON:v1`, separadamente de WER `AKG-CBOR-v1`.

```
cargo run -p arkhe-bugbounty --bin mcp_catalog -- ops/local/hackenproof-catalog.json
```

Este comando exige `HACKENPROOF_API_KEY` injetada de forma segura; a sobrescrita de endpoint é
`HACKENPROOF_MCP_URL`. Executa apenas `initialize`/`tools-list` e grava um catálogo
**candidato não confiável** para revisão. Não adota pins nem executa uma
triagem. `ToolPins::new` exige digests esperados revisados pelo chamador. O cliente verifica
`tools-list` antes de cada chamada de ferramenta e bloqueia definições alteradas/não aprovadas.
A allowlist independente `HACKENPROOF_TOOL_ALLOWLIST` permite exatamente
`get_report_details`, `triage_report`, `get_program_info` e `list_reports`. Um digest revisado não pode conceder outro
nome. Chamadas fora desta allowlist são rejeitadas antes de `tools/list`/`tools/call`;
ferramentas adicionais do servidor permanecem apenas dados descobríveis. O teste de regressão
`added_server_tool_cannot_expand_integration_allowlist_even_with_a_pin` adiciona uma
ferramenta de servidor preservando os pins existentes e verifica que ela não pode executar.
A pinagem detecta mudanças de catálogo; ela não torna verdadeiro um servidor malicioso nem
vincula atomicamente `tools/list` a um `tools/call` posterior. Testes autenticados upstream
continuam pendentes. Testes HTTP usam um servidor MCP autenticado local.

Descoberta de programa agora é obrigatória antes da análise. `ProgramScope` vincula o digest exato
do relatório, ativos incluídos e exclusões explícitas. Ativos ausentes/desconhecidos,
exclusões ou descoberta não suportada falham em modo fechado; o executor registra `out_of_scope`
sem invocar o analisador nem admitir evidência de execução. Codecs wire existentes
devem implementar `program_call`/`program` e provisionar um pin revisado de `get_program_info`.
Nenhum esquema upstream ou permissão de escopo é adivinhado. Esta verificação cobre ativos, não
explorabilidade factual nem toda exclusão textual de programa.

`taxonomy::topics` expõe os 250 tópicos de engenharia fornecidos. Apenas correspondências diretas de tabela
possuem referências informativas do HackenProof; o catálogo não ativa
uma política de classificação nem atribui a cada tópico uma severidade de vulnerabilidade.

O usuário optou por manter o workflow local nesta iteração. Nenhum checkout remoto,
repositório, branch ou execução no GitHub foi modificado.

## Escopo de gate e testes legados de PostgreSQL

O gate padrão do workspace cobre alvos que não exigem banco de dados externo;
ele não estabelece conformidade PostgreSQL. Os dois testes originais `rls_isolation`
agora usam a feature explícita `arkhe-sql/postgres-integration` e alvo obrigatório de teste
em vez de `#[ignore]`. Com essa feature habilitada, credenciais ausentes de banco
constituem falha. O workflow local inclui `arkhe-sql` e executa ambos os testes contra o
banco real junto com a suíte de persistência do bugbounty. Nenhuma execução remota é inferida.

A política de ativos embutidos está documentada em `docs/development/embedded-assets.md` e
imposta pelo gate de arquitetura. Inclusões literais em Rust são rastreadas pelo compilador;
descoberta de migrações por proc-macro requer observadores explícitos de diretório.

## Provedor local Ollama

`OllamaAnalyzer` agora implementa a porta de provedor usando `arkhe-ollama`, o endpoint local
configurado e um modelo instalado fixado. Preserva a semântica apenas de candidato;
respostas do modelo não podem autorizar uma transição nem assinar seus próprios registros. Veja
`integration/arkhe-ollama/README.md` para comandos, validação e o gancho de atestação.
O Ollama fornece inferência local; custódia de produção, aprovação de política e o
contrato wire HackenProof permanecem pré-requisitos de implantação.

## Perfil assinado de governança

`governance::VerifiedTriagePolicy` verifica um perfil assinado contra um pin de registro
provisionado separadamente, pelo menos duas chaves públicas distintas, validade/escopo dos assinantes
e expiração do perfil. O executor e o analisador classificado vinculam a classificação ao
digest da proposta; o gate exige o vínculo WER tipado e o contexto tipado.
Registros legados permanecem legíveis, mas não conseguem satisfazer este perfil sem classificação.

Os candidatos em `governance/profiles/triage-report-v1` e
`governance/trust-registry` não contêm aprovações nem chaves reais. Veja o
[runbook de aprovação](../../governance/profiles/triage-report-v1/README.md). Nenhuma política
foi ativada, nenhuma assinatura de administrador foi sintetizada e nenhuma âncora de transparência
de registro foi reivindicada.
