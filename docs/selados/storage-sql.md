# Guia Complementar em pt-BR — Pacote Selado `storage/sql/`

> **Aviso de não normatividade:** este documento é um guia complementar em português do Brasil (pt-BR) destinado à leitura e navegação. Ele **não é normativo** e **não substitui** os artefatos originais em inglês listados em [`storage/sql/MANIFEST.sha256`](../../storage/sql/MANIFEST.sha256). Os documentos sob `storage/sql/docs/` e `storage/sql/schema/` permanecem inalterados byte a byte para preservar a integridade criptográfica do selo SHA-256 verificado automaticamente pelo `ptbr_guard.py`.

## Visão geral do pacote selado

O diretório `storage/sql/` contém a camada de persistência PostgreSQL 16 da Arkhe (`arkhe-sql` e `arkhe-sql-migrate`), com controles estritos de imutabilidade *append-only* (via `REVOKE` e triggers), isolamento multi-tenant via Row-Level Security (RLS) com papel de runtime `NOSUPERUSER NOBYPASSRLS`, checkpoints MMR e projeções CQRS.

## Mapa dos documentos selados (`storage/sql/MANIFEST.sha256`)

| Arquivo selado | SHA-256 registrado | Escopo principal |
|---|---|---|
| [`storage/sql/docs/architecture.md`](../../storage/sql/docs/architecture.md) | `02804cf5d8d6fd8b88c8bbcd8c672b089428ddbdeb6cbd49de70021569a0a5e2` | Arquitetura da camada SQL, tabelas centrais, RLS, append-only e projeções |
| [`storage/sql/docs/EXECUTION.md`](../../storage/sql/docs/EXECUTION.md) | `30d8e8213c1d67be937c669cf8d0248c78d4a8d6dcf2dd475173ba7351527a21` | Procedimento de execução de migrações, auditorias e testes |
| [`storage/sql/docs/LIVE-EXECUTION-STATUS.md`](../../storage/sql/docs/LIVE-EXECUTION-STATUS.md) | `3ff7c99ee6dc7dee2508c92e76ea0bd0b2cd4771568cf03fc16987d86f60e37a` | Estado de execução ao vivo dos gates de validação |
| [`storage/sql/docs/POSTGRES16-GATE-PLAN.md`](../../storage/sql/docs/POSTGRES16-GATE-PLAN.md) | `8472c4df7c6d18d481736e59fa746ab487947af016068d67f637502fb44c574e` | Plano dos gates de segurança e conformidade em PostgreSQL 16 |
| [`storage/sql/docs/SOURCE-RECONCILIATION.md`](../../storage/sql/docs/SOURCE-RECONCILIATION.md) | `26fc64f77629f66f7b3a6484782b4cdd3ef935750cabea739e3f1601987ea9f3` | Reconciliação de fontes entre migrações, triggers e funções SQL |
| [`storage/sql/schema/mmr-profile-v1.md`](../../storage/sql/schema/mmr-profile-v1.md) | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` | Especificação selada do perfil MMR v1 utilizada nos checkpoints SQL |
| [`docs/adr/ADR-022-append-only-via-revoke-and-trigger.md`](../adr/ADR-022-append-only-via-revoke-and-trigger.md) *(legado: `storage/sql/docs/adr/ADR-0001-...`)* | `de6e3b89d222d156046bd1a38595a796709215e093744566b4cc01063622bd52` | Imposição de append-only por revogação de privilégios e triggers |
| [`docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md`](../adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md) *(legado: `storage/sql/docs/adr/ADR-0002-...`)* | `9ad3959172a7d657f33051af37656dd20bb6a8bf68cd91bc190a7df40a29acfc` | Papel de runtime restrito (`NOSUPERUSER NOBYPASSRLS`) |
| [`docs/adr/ADR-024-partitioning-deferred.md`](../adr/ADR-024-partitioning-deferred.md) *(legado: `storage/sql/docs/adr/ADR-0003-...`)* | `28310bf766722bc79b4ecabe6356326444ca950677f531b34e849625f4104ef9` | Decisão de postergar o particionamento inicial das tabelas |
| [`docs/adr/ADR-025-mmr-checkpoint.md`](../adr/ADR-025-mmr-checkpoint.md) *(legado: `storage/sql/docs/adr/ADR-0004-...`)* | `c394e78e38c6baa6e1c342cb40b791737d17e20820099689556bc024372cd432` | Modelo de checkpoints MMR na camada relacional |
| [`docs/adr/ADR-026-cqrs-materialized-views.md`](../adr/ADR-026-cqrs-materialized-views.md) *(legado: `storage/sql/docs/adr/ADR-0005-...`)* | `e051a55eee4930662b101faa3295794ad2b0bc55a4e819b90794ec5687248103` | Adoção de visões materializadas para projeções CQRS |

## Verificação de integridade

Os checksums dos documentos sob `storage/sql/docs/` e `storage/sql/schema/` podem ser conferidos contra [`storage/sql/MANIFEST.sha256`](../../storage/sql/MANIFEST.sha256), registrado em `sealedManifestPaths` no arquivo `.github/ptbr-guard.json`. Qualquer alteração em um arquivo selado gera falha `[sealed-manifest]` na CI.

## Addendum Epistêmico dos ADRs Selados

> **Finalidade:** os arquivos `docs/adr/ADR-022`..`ADR-026` são selados byte a byte em `MANIFEST.sha256` (conforme `ADR-021`) e não podem ser editados. Este addendum registra, em pt-BR, as cinco cláusulas epistêmicas obrigatórias de cada decisão para auditoria contínua pelo validador `scripts/check_adr_epistemic.py`, preservando intactos os artefatos originais.

### ADR-022 — Append-only por revogação de privilégios e trigger

#### Alternativas Rejeitadas

- **Confiar apenas em convenção da camada de aplicação (ORM/repositório sem `UPDATE`/`DELETE`):** rejeitada porque qualquer bug, migração ad-hoc ou conexão SQL direta com o papel de runtime poderia sobrescrever ou apagar registros de evidência silenciosamente.
- **Imutabilidade exclusiva em nível de sistema de arquivos (WORM em disco) sem controles SQL:** rejeitada para o P0 por introduzir acoplamento operacional a appliances proprietários de armazenamento e não proteger contra mutações lógicas no catálogo relacional do PostgreSQL.

#### Premissas & Incertezas

- **Premissas verificadas:** os papéis de runtime (`arkhe_append`, `arkhe_read`) não recebem privilégios `UPDATE`, `DELETE` ou `TRUNCATE`, e triggers `BEFORE UPDATE OR DELETE` atuam como defesa em profundidade verificada nos gates PostgreSQL 16.
- **Incertezas declaradas:** o mecanismo não oferece imunidade contra um superusuário PostgreSQL malicioso capaz de desabilitar triggers ou alterar o catálogo; a detecção de adulteração além da fronteira do banco depende de ancoragem externa (checkpoints MMR e âncoras on-chain).

#### Tensões / Paradoxos Aceitos

- **Imutabilidade operacional vs. correção de dados e LGPD:** priorizamos integridade criptográfica e trilha *append-only* sobre conveniência de mutação direta em banco; correções e direitos de eliminação exigem registros compensatórios ou cripto-trituração (*crypto-shredding*) fora da tabela de evidências.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** qualquer teste de gate PostgreSQL 16 em que `arkhe_append` ou `arkhe_read` consiga executar `UPDATE`, `DELETE` ou `TRUNCATE` em tabelas de evidência, ou em que um bypass de trigger ocorra sem detecção na reconciliação de checkpoints MMR.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou caso o modelo de ameaças exija isolamento contra DBA/superusuário local sem dependência de ancoragem externa periódica.

#### Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core & Segurança de Dados (`storage/sql`), com revisão semestral e a cada atualização de versão major do PostgreSQL.

### ADR-023 — Papel de runtime restrito (`NOSUPERUSER NOBYPASSRLS`)

#### Alternativas Rejeitadas

- **Usar o dono das tabelas (*table owner*) ou papel com `BYPASSRLS` no pool da aplicação:** rejeitada porque `BYPASSRLS` e privilégios de superusuário contornam silenciosamente todas as políticas de *Row-Level Security* (RLS), quebrando o isolamento multi-tenant.
- **Isolamento multi-tenant exclusivamente por cláusula `WHERE tenant_id = $1` na aplicação:** rejeitada por ser propensa a falhas humanas em consultas novas e por não oferecer garantia *fail-closed* no motor do banco de dados.

#### Premissas & Incertezas

- **Premissas verificadas:** `FORCE ROW LEVEL SECURITY` vincula o dono da tabela, mas não restringe superusuários nem papéis com `BYPASSRLS`; portanto, impor `NOSUPERUSER NOBYPASSRLS` em `arkhe_append` e `arkhe_read` é condição necessária para isolamento efetivo.
- **Incertezas declaradas:** políticas RLS dependem do preenchimento correto de variáveis de sessão (contexto de tenant) por transação; vazamento de estado entre conexões em poolers em modo transação exige disciplina rigorosa de `SET LOCAL` e auditoria contínua.

#### Tensões / Paradoxos Aceitos

- **Segurança *fail-closed* por tenant vs. ergonomia de manutenção e depuração:** aceitamos a fricção operacional de separar credenciais de migração das credenciais de runtime e bloquear consultas sem contexto de tenant em troca de impedir vazamento cruzado de dados.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** detecção em auditoria de catálogo (`pg_roles`) de privilégio `rolsuper = true` ou `rolbypassrls = true` em qualquer papel de runtime, ou leitura cruzada de registros entre tenants distintos em teste de integração.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou ao introduzir novos papéis de runtime, réplicas de leitura ou poolers intermediários (ex.: PgBouncer).

#### Responsável pela Revisão

- **Equipe responsável:** Engenharia de Persistência & Segurança Multi-Tenant (`storage/sql`), com revisão semestral e a cada alteração de papéis/migrações.

### ADR-024 — Postergação do particionamento temporal no P0

#### Alternativas Rejeitadas

- **Particionamento temporal imediato por `created_at` com chave única composta `(created_at, idempotency_key)`:** rejeitada no P0 porque enfraquece a garantia global de unicidade de idempotência por operação quando a mesma chave chega em janelas temporais distintas.
- **Remover a restrição `UNIQUE` no PostgreSQL e validar idempotência apenas em cache externo (Redis):** rejeitada por violar atomicidade transacional e abrir janela de duplicidade em falhas de rede ou reinício do cache.

#### Premissas & Incertezas

- **Premissas verificadas:** no PostgreSQL 16, restrições `UNIQUE` em tabelas particionadas exigem a inclusão da chave de partição; manter as tabelas de evidência não particionadas preserva unicidade global atômica de idempotência na Fase 1.
- **Incertezas declaradas:** o volume de crescimento de registros e o impacto em `VACUUM`, índices B-tree e latência de escrita sob carga sustentada de produção só podem ser dimensionados com precisão após benchmarks representativos.

#### Tensões / Paradoxos Aceitos

- **Semântica forte de idempotência global vs. escalabilidade horizontal de armazenamento a longo prazo:** aceitamos maior custo futuro de migração para tabelas particionadas para não comprometer a correção de idempotência durante o P0.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** degradação medida de latência p99 de escrita ou crescimento de índice que comprometa o SLO de ingestão de evidências, ou falha de manutenção de `autovacuum` em tabela única sob carga de benchmark.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30, quando a tabela principal de evidências ultrapassar 100 milhões de linhas, ou quando o registro imutável de idempotência compatível com particionamento for especificado e congelado.

#### Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core & Engenharia de Persistência (`storage/sql`), com revisão semestral ou mediante disparo de telemetria de volume/latência.

### ADR-025 — Checkpoints MMR vinculados ao perfil congelado `MMRProfile v1`

#### Alternativas Rejeitadas

- **Recalcular a árvore Merkle/MMR do zero a cada consulta de prova ou usar apenas hash encadeado linear:** rejeitada por inviabilizar provas de inclusão/consistência logarítmicas em escala e aumentar o custo de verificação incremental.
- **Permitir algoritmos de hash e serialização negociáveis dinamicamente por checkpoint sem digest de perfil:** rejeitada por criar risco de ambiguidade criptográfica (*algorithm confusion*) e quebrar reprodutibilidade entre implementações Rust, SQL e WASM.

#### Premissas & Incertezas

- **Premissas verificadas:** o perfil `arkhe-mmr@1` (`BLAKE3-256:bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450`) é congelado, e cada checkpoint *append-only* registra `leaf_count`, `mmr_size`, `root`, `peaks`, hash coberto e `profile_digest`.
- **Incertezas declaradas:** eventual necessidade futura de migração para um `MMRProfile v2` (por exemplo, mudança de primitiva de hash ou separação de domínios pós-quântica) exigirá coexistência de perfis versionados e verificação multi-perfil sem invalidar checkpoints históricos.

#### Tensões / Paradoxos Aceitos

- **Rigidez criptográfica do perfil congelado vs. agilidade de evolução de protocolo:** aceitamos o custo de manter `arkhe-mmr@1` imutável e exigir versionamento explícito para qualquer mudança futura em troca de determinismo absoluto na verificação independente.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** qualquer divergência entre `root`/`peaks` calculados pelo verificador independente (`arkhe-verify-core`) e os checkpoints persistidos no PostgreSQL, ou descoberta de vulnerabilidade criptográfica no perfil `BLAKE3-256` especificado em `arkhe-mmr@1`.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou ao propor um novo perfil `arkhe-mmr@2` com novos vetores dourados independentes.

#### Responsável pela Revisão

- **Equipe responsável:** Criptografia, Proveniência & Verificação (`storage/sql` e `verification`), com revisão semestral.

### ADR-026 — Visões materializadas CQRS como estado derivado

#### Alternativas Rejeitadas

- **Consultar diretamente tabelas normalizadas *append-only* com agregações complexas em tempo real:** rejeitada por degradar a latência de leitura analítica e competir por I/O com a trilha crítica de escrita de evidências.
- **Tratar projeções materializadas como fonte de verdade mutável para decisões de protocolo:** rejeitada por quebrar a auditabilidade criptográfica, já que projeções podem ficar defasadas ou ser corrompidas sem invalidar o log *append-only*.

#### Premissas & Incertezas

- **Premissas verificadas:** visões materializadas são modelos de leitura reconstruíveis a partir das tabelas *append-only* de eventos/evidências, que permanecem como única autoridade de persistência.
- **Incertezas declaradas:** a janela de consistência eventual entre o commit na tabela *append-only* e o `REFRESH MATERIALIZED VIEW` pode gerar leituras defasadas caso consumidores de API assumam consistência forte sem verificar o marcador de atualização.

#### Tensões / Paradoxos Aceitos

- **Desempenho de leitura e reconstruibilidade vs. frescor imediato (*strong consistency*):** aceitamos consistência eventual nas visões materializadas para manter a separação limpa entre autoridade *append-only* e modelos de leitura descartáveis.

#### Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** qualquer caminho de escrita ou verificação de protocolo que passe a depender de uma visão materializada como autoridade primária, ou tempo de `REFRESH` que inviabilize o SLO de observabilidade operacional.
- **Gatilho de revisão:** revisão obrigatória em 2027-06-30 ou quando o tempo de reconstrução de uma visão materializada exceder a janela operacional definida no plano de gates PostgreSQL 16.

#### Responsável pela Revisão

- **Equipe responsável:** Engenharia de Persistência & Arquitetura Core (`storage/sql`), com revisão semestral.

