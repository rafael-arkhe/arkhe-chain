# Pacotes duráveis de observação de memo no PgWormGraph

O checkpoint exportado agora pode ser submetido e verificado de forma independente no
[Rekor público](ARC-MEMO-REKOR.md). Esse adaptador opcional não altera o caminho de
armazenamento transacional descrito aqui.

Este caminho opt-in armazena o pacote de memo existente após a verificação local de
consistência. Ele não autoriza pagamentos, não autentica o RPC/fatura nem submete nada a um
serviço externo de transparência.

## Armazenamento reutilizado e escrita atômica

As estruturas existentes com escopo por tenant — `wormgraph_records`, `mmr_checkpoints`,
ordenação de acréscimo, lock consultivo de tenant, papéis SQL e mecanismo somente-acréscimo —
são reutilizadas. A migração aditiva `20261023000017_memo_observations.sql` adiciona apenas
`memo_observation_packages`, com `ENABLE`/`FORCE RLS`, permissões restritas, linhas imutáveis,
chaves estrangeiras para envelope/checkpoint e vinculação única de tenant/operação.
Os arquivos históricos de migração permanecem inalterados; o novo hash de origem é acrescentado
ao lock de migrações existente. A auditoria RLS inclui a nova tabela.

`PgWormGraph::commit_memo_observation` verifica o memo bruto e a reconciliação,
serializa o `MemoPackage` e calcula uma nova identidade de pacote separada por domínio.
Dentro de uma única transação (`synchronous_commit=on`), ele:

1. Serializa contra outros acréscimos para aquele tenant.
2. Verifica replay: operação/pacote idênticos retornam o recibo retido;
   bytes diferentes para uma operação já vinculada falham.
3. Acrescenta um envelope `MemoObservationPackage/v1`, explicitamente NÃO sendo uma
   autorização de trabalho nem uma admissão de origem autenticada externamente.
4. Reconstrói a MMR de prefixo limitada do tenant usando os hashes de registro de grafo
   existentes e armazena/compara o checkpoint com a semântica existente de stream/perfil.
5. Insere os bytes exatos serializados do pacote e sua contagem de checkpoint retida.
6. Confirma (commit) todos os três componentes em conjunto.

O chamador permanece responsável por autenticar quem pode submeter uma observação e por
selecionar o tenant. Nenhuma nova rota HTTP de ingestão não autenticada é adicionada.
As interfaces existentes `EvidenceReader`/`EvidenceCommitter` e as identidades
`WorkIntent`/`WER` permanecem inalteradas. A nova tabela é um repositório de carga útil,
não um schema substituto.

## Recuperação e verificação offline

`export_memo_observation` lê o pacote e o envelope retidos, verifica o digest do pacote e a
vinculação da operação, recarrega o checkpoint original e reconstrói seu prefixo. Ele deriva
um caminho de inclusão no grafo e, em seguida, verifica a exportação completa.
Checkpoints retidos mais antigos permanecem recuperáveis após o acréscimo de mais registros.
A reconstrução atual de prefixo é limitada a um milhão de folhas; trata-se de uma implementação
de referência, não de uma alegação de desempenho incremental.

Existem dois contextos MMR distintos:

- O registro/checkpoint local do pacote de reconciliação original, inalterado.
- O checkpoint durável do grafo do tenant, cujas folhas são identidades de pacote armazenadas
  (ou outros hashes de registro de grafo existentes), NÃO bytes brutos de registro de reconciliação.

A exportação transporta os bytes exatos do pacote, a pertinência ao grafo e a identidade do grafo.
`verify_export` exige um pino fornecido separadamente contendo tenant/stream/raiz/contagem/perfil
e reverifica de forma independente a identidade do pacote, a pertinência ao grafo e a reconciliação
do memo. A demonstração exporta esse pino do MESMO banco de dados local: trata-se de confiança
local retida, não de uma âncora autenticada externamente ou distribuída.
Nenhum recibo Rekor, carimbo de tempo externo, prova independente de consenso ou alegação de
atualidade de checkpoint decorre de uma verificação bem-sucedida.

## Experimento executado de queda de processo

Execute a auditoria com o contêiner PostgreSQL 16 rotulado existente acessível na conexão
local do runtime:

```powershell
python scripts/memo_postgres_audit.py
```

O script provisiona um banco de dados isolado novo e um login restrito, aplica todas as
17 migrações via SQLx, executa auditorias de checksum/RLS/somente-acréscimo, compila o exemplo
e executa explicitamente o teste de integração PostgreSQL que normalmente fica ignorado:

```powershell
cargo test --locked -p arkhe-wormgraph --test memo_postgres -- --ignored --nocapture --test-threads=1
```

O teste exige `ARKHE_MEMO_DATABASE_URL`, `ARKHE_MEMO_TEST_ADMIN_URL` e
`ARKHE_MEMO_EXAMPLE_BINARY`; a auditoria configura essas variáveis de forma privada. Credenciais
são retidas apenas em `ops/local` (ignorado) e em ambientes de subprocesso, nunca em logs públicos.
Não execute este teste contra um banco de dados de produção ou compartilhado: ele instala um
gatilho exclusivo de teste em seu banco isolado para pausar uma inserção não confirmada.

Verificações observadas:

- Um gravador filho confirma a transação, faz flush do recibo e é encerrado à força. Uma nova
  conexão carrega os bytes exatos do pacote e os verifica com sucesso.
- Replay retorna o mesmo registro/checkpoint; um pacote alterado coerente com a mesma operação
  é rejeitado.
- Três folhas de grafo produzem uma exportação verificada; o primeiro checkpoint ainda se
  reconstrói. Pinos incorretos, corrupção de pacote e índice de folha excessivo falham.
- Um segundo tenant não consegue exportar o registro do primeiro tenant. Uma leitura SQL direta
  SEM predicado de tenant na aplicação também retorna zero sob o contexto do outro tenant,
  exercitando a RLS do banco de dados em vez de apenas filtragem `WHERE`.
- O papel restrito de acréscimo não consegue executar `UPDATE` em linhas de pacotes armazenados.
- Um gatilho exclusivo de teste pausa após a inserção de envelope/checkpoint, mas antes da
  inserção do pacote. O gravador é encerrado, observa-se o fechamento do backend do servidor e
  todas as três tabelas contêm zero linhas para o tenant não confirmado.

O teste encerra processos da aplicação; ele NÃO reinicia o PostgreSQL, não simula falha de
energia nem qualifica hardware de armazenamento. Dados/volumes existentes da aplicação não são
modificados. Bancos de dados isolados de auditoria são retidos para inspeção.

## Evidências retidas

> **Nota de escopo/arquivo:** os caminhos abaixo sob `output/` referem-se a artefatos locais efêmeros gerados durante a auditoria PostgreSQL e não versionados neste repositório; mantidos como referência em texto (`code span`) para rastreabilidade histórica sem links relativos quebrados.

- Resumo final da auditoria: `output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/summary.json`.
- Saída real do teste de queda/recuperação PostgreSQL: `output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/crash-and-recovery.log`.
- Verificação offline após reconstrução do banco: `output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/offline-verify.log`.
- Prova durável exportada: `output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/export/export.json`.
- Auditoria de checksum (`output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/checksum-verify.log`),
  auditoria RLS (`output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/rls-audit.log`),
  auditoria somente-acréscimo (`output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/append-only-audit.log`).

O memo capturado é evidência real de RPC em Testnet; sua fatura permanece sintética.
Ancoragem externa, captura autenticada de origem, validação fiscal, distribuição independente
de checkpoints e demanda comercial permanecem trabalho separado. Armazenamento durável não é
evidência de que um comprador valorize o recurso ou de que concorrentes não o possuam.

## CLI

O exemplo `memo_persistence` suporta:

```text
commit BUNDLE TRUST
commit-hold BUNDLE TRUST         # crash-test helper only
export RECORD_HASH NEW_DIRECTORY
verify EXPORT GRAPH_PIN         # offline; no DB environment/connection required
```

Comandos de banco de dados exigem `ARKHE_MEMO_DATABASE_URL` e `ARKHE_MEMO_TENANT`. Mantenha
as URLs no ambiente e nunca cole credenciais em linhas de comando ou logs públicos.
