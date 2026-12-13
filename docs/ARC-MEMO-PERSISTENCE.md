# Pacotes duráveis de observação de memo no PgWormGraph

O checkpoint exportado agora pode ser submetido e verificado de forma independente contra o
[Rekor público](ARC-MEMO-REKOR.md). Esse adaptador opcional não altera o
caminho de armazenamento transacional descrito aqui.

Este caminho opt-in armazena o pacote de memo existente após verificação local de
consistência. Ele não autoriza um pagamento, não autentica o RPC/fatura nem
submete qualquer dado a um serviço externo de transparência.

## Armazenamento reutilizado e escrita atômica

As tabelas existentes com escopo por tenant `wormgraph_records`, `mmr_checkpoints`, ordenação de append,
advisory lock por tenant, roles SQL e infraestrutura append-only são reutilizadas. A migração aditiva
`20261023000017_memo_observations.sql` adiciona apenas
`memo_observation_packages`, com ENABLE/FORCE RLS, grants restritos, linhas
imutáveis, chaves estrangeiras de envelope/checkpoint e vínculo único de tenant/operação.
Arquivos de migração históricos permanecem inalterados; o novo hash de código-fonte é anexado ao
lock de migração existente. A auditoria de RLS inclui a nova tabela.

`PgWormGraph::commit_memo_observation` verifica o memo bruto e a reconciliação,
serializa o MemoPackage e calcula uma nova identidade de pacote separada por domínio.
Dentro de uma única transação (`synchronous_commit=on`), ele:

1. Serializa em relação a outros appends para esse tenant.
2. Verifica replay: operação/pacote idênticos retornam o recibo retido;
   bytes diferentes para uma operação já vinculada falham.
3. Anexa um envelope `MemoObservationPackage/v1`, explicitamente NÃO sendo uma
   autorização de trabalho nem uma admissão de origem autenticada externamente.
4. Reconstrói o prefixo delimitado da MMR do tenant usando hashes existentes de registros do grafo e
   armazena/compara o checkpoint com a semântica existente de stream/perfil.
5. Insere os bytes exatos serializados do pacote e sua contagem retida de checkpoint.
6. Efetua commit de todos os três componentes juntos.

O chamador permanece responsável por autenticar quem pode submeter uma observação
e por selecionar o tenant. Nenhuma nova rota HTTP não autenticada de ingestão é adicionada.
As interfaces existentes `EvidenceReader`/`EvidenceCommitter` e as identidades `WorkIntent`/`WER`
permanecem inalteradas. A nova tabela é um repositório de payload, não um esquema substituto.

## Recuperação e verificação offline

`export_memo_observation` lê o pacote e o envelope retidos, verifica o
digest do pacote e o vínculo de operação, recarrega o checkpoint original e reconstrói
seu prefixo. Ele deriva um caminho de inclusão no grafo e, em seguida, verifica a exportação completa.
Checkpoints retidos mais antigos permanecem recuperáveis após o acréscimo de mais registros.
A reconstrução atual do prefixo é limitada a um milhão de folhas; trata-se de uma implementação
de referência, não de uma reivindicação de desempenho incremental.

Existem dois contextos distintos de MMR:

- O registro/checkpoint local do pacote original de reconciliação, inalterado.
- O checkpoint durável do grafo do tenant, cujas folhas são identidades de pacotes armazenados
  (ou outros hashes existentes de registros do grafo), NÃO os bytes brutos do registro de reconciliação.

A exportação carrega os bytes exatos do pacote, a pertinência ao grafo e a identidade do grafo.
`verify_export` exige um pin fornecido separadamente de tenant/stream/root/count/profile
e reverifica de forma independente a identidade do pacote, a pertinência ao grafo e a reconciliação
do memo. A demonstração exporta esse pin a partir do MESMO banco de dados local: trata-se de
confiança local retida, não de uma âncora autenticada externamente ou distribuída.
Nenhum recibo Rekor, carimbo de tempo externo, prova independente de consenso ou reivindicação de
atualidade de checkpoint decorre de uma verificação bem-sucedida.

## Experimento executado de queda de processo

Execute a auditoria com o contêiner PostgreSQL 16 rotulado existente acessível na
conexão local de runtime:

```powershell
python scripts/memo_postgres_audit.py
```

O script provisiona um banco de dados isolado novo e um login restrito, aplica todas as
17 migrações via SQLx, executa auditorias de checksum/RLS/append-only, compila o exemplo
e executa explicitamente o teste de integração PostgreSQL normalmente ignorado:

```powershell
cargo test --locked -p arkhe-wormgraph --test memo_postgres -- --ignored --nocapture --test-threads=1
```

O teste exige `ARKHE_MEMO_DATABASE_URL`, `ARKHE_MEMO_TEST_ADMIN_URL` e
`ARKHE_MEMO_EXAMPLE_BINARY`; a auditoria configura essas variáveis de forma privada. Credenciais são
mantidas apenas em `ops/local` ignorado pelo git e em ambientes de subprocesso, não em logs públicos.
Não execute este teste contra um banco de produção ou compartilhado: ele instala um
trigger exclusivo de teste no banco isolado para pausar uma inserção sem commit.

Verificações observadas:

- Um processo escritor filho faz commit, descarrega seu recibo e é encerrado à força. Uma nova
  conexão carrega os bytes exatos do pacote e os verifica com sucesso.
- Replay retorna o mesmo registro/checkpoint; um pacote alterado coerente com a
  mesma operação é rejeitado.
- Três folhas do grafo produzem uma exportação verificada; o primeiro checkpoint ainda
  é reconstruído. Pins incorretos, corrupção de pacote e índice de folha excessivo falham.
- Um segundo tenant não consegue exportar o registro do primeiro tenant. Uma leitura SQL direta
  SEM predicado de tenant na aplicação também retorna zero sob o contexto do outro
  tenant, exercitando a RLS do banco em vez de apenas filtragem por WHERE.
- A role restrita de append não consegue executar UPDATE nas linhas de pacote armazenadas.
- Um trigger exclusivo de teste pausa após inserção de envelope/checkpoint, mas antes da
  inserção do pacote. O escritor é encerrado, observa-se o fechamento do backend do servidor
  e todas as três tabelas contêm zero linhas para o tenant sem commit.

O teste encerra processos de aplicação; ele NÃO reinicia o PostgreSQL, não simula uma
queda de energia nem qualifica hardware de armazenamento. Dados/volumes existentes da aplicação não são
modificados. Bancos isolados de auditoria são mantidos para inspeção.

## Evidências retidas

- [Resumo final da auditoria](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/summary.json).
- [Saída do teste real de queda/recuperação no PostgreSQL](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/crash-and-recovery.log).
- [Verificação offline após reconstrução do banco](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/offline-verify.log).
- [Prova durável exportada](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/export/export.json).
- [Auditoria de checksum](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/checksum-verify.log),
  [Auditoria de RLS](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/rls-audit.log),
  [Auditoria append-only](../output/memo-postgres-audit-8cfd83aa088742daac03a176160a3713/append-only-audit.log).

O memo capturado é evidência real de RPC de Testnet; sua fatura permanece sintética.
Ancoragem externa, captura autenticada de origem, validação fiscal, distribuição independente
de checkpoints e demanda comercial permanecem trabalho separado. Armazenamento durável
não é evidência de que um comprador valorize o recurso ou de que concorrentes não o possuam.

## CLI

O exemplo `memo_persistence` suporta:

```text
commit BUNDLE TRUST
commit-hold BUNDLE TRUST         # crash-test helper only
export RECORD_HASH NEW_DIRECTORY
verify EXPORT GRAPH_PIN         # offline; no DB environment/connection required
```

Comandos de banco de dados exigem `ARKHE_MEMO_DATABASE_URL` e `ARKHE_MEMO_TENANT`. Mantenha URLs
no ambiente e nunca cole credenciais em linhas de comando ou logs públicos.
