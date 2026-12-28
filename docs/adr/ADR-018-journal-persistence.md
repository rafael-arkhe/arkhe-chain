# ADR-018: persistência do journal por perfil

Data: 22/10/2026. Estado: documentação da implementação existente; escolha de novo backend AGI continua proposta.

## Contexto e decisão

O backlog mistura o workspace principal e `agi-coder`. O primeiro já possui journal PostgreSQL, isolamento por tenant e owner token, reserva PREPARED, marcação DISPATCHED anterior ao efeito, resposta COMPLETED e escalonamento de reconciliação. Preservar essa autoridade e as migrações publicadas. Não substituir por SQLite silenciosamente.

O `agi-coder` tem `OperationJournal` em memória e testes de transições/replay, mas não um adapter durável ligado ao pipeline. Sua migração SQL é material de projeto, não execução comprovada. Para um futuro perfil standalone, SQLite via `rusqlite` com WAL é uma opção proposta; `redb` não está adotado.

Nesta tarefa foi implementado o adapter standalone opcional `SqliteDispatchJournal` para o novo broker, com WAL/FULL, transação IMMEDIATE, owner e consumo fechado único. Isso não muda o backend do pipeline AGI nem a persistência PostgreSQL principal.

| Critério | PostgreSQL principal | SQLite/rusqlite standalone | redb |
|---|---|---|---|
| Durabilidade | Adapter existente; revalidar com DB real | Exigir transações, synchronous, WAL, reopen/crash tests | Exigir mesmo teste de recuperação |
| Concorrência | Reserva SQL e owner token | Bloqueio/transação e exclusividade entre processos | Definir single-writer e exclusividade |
| Maturidade operacional | Operação e testes já documentados | Qualificar permissões, backup e migração local | Qualificação ainda necessária |
| Supply chain | sqlx e dependências existentes | Biblioteca SQLite/C, features e atualizações explícitas | Biblioteca Rust e atualizações explícitas |
| Cross-compile/tamanho | Já integra runtime | Medir bundled/system e artefato por plataforma | Medir artefato por plataforma |

O journal faz parte da base operacional de confiança de replay/efeitos: sua perda ou adulteração pode permitir duplicação. Chamar o journal de não-TCB sem delimitar essa garantia é incorreto.

## Alternativas Rejeitadas

- **Substituir silenciosamente o journal PostgreSQL principal por SQLite:** rejeitada por descartar isolamento por tenant, migrações publicadas e controle transacional multi-instância já validados no workspace principal.
- **Adotar `redb` como backend padrão imediato sem qualificação de crash/recuperação:** rejeitada por exigir qualificação própria de concorrência *single-writer*, backup e testes de recuperação antes de substituir alternativas mais maduras.
- **Instalar implementação volátil em memória como padrão do `DispatchJournal`:** rejeitada porque perda de estado entre reinícios permite duplicação de *side effects*, violando o contrato *fail-closed* do broker.

## Premissas & Incertezas

- **Premissas verificadas:** o workspace principal possui journal PostgreSQL com reserva `PREPARED`, marcação `DISPATCHED` anterior ao efeito e owner token; o broker standalone opcional `SqliteDispatchJournal` opera com WAL/FULL e transação `IMMEDIATE`.
- **Incertezas declaradas:** o `agi-coder` ainda utiliza `OperationJournal` em memória sem adaptador durável conectado ao pipeline; a qualificação de permissões, backup, cross-compile e recuperação de crash para `rusqlite` vs. `redb` no perfil AGI standalone permanece pendente.

## Tensões / Paradoxos Aceitos

- **Separação explícita de perfis (PostgreSQL principal vs. SQLite standalone) vs. backend único universal:** aceitamos manter dois adaptadores duráveis distintos para perfis operacionais diferentes em vez de forçar SQLite no serviço multi-tenant ou exigir PostgreSQL em execuções locais standalone.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** comprovação de redispatch duplicado após crash/reopen, violação de isolamento entre proprietários/tenants, ou regressão de portabilidade/supply chain em `libsqlite3` que torne `redb` estritamente superior nos testes de recuperação.
- **Gatilho de revisão:** integração de adaptador durável no pipeline do `agi-coder`, conclusão dos benchmarks/crash tests comparativos entre `rusqlite` e `redb`, ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Persistência, Broker & Runtime Core (`storage/` e `kernel/`), com revisão semestral.

## Invariantes de aceite

Reserva atômica anterior ao side effect; mesma identidade com parâmetros distintos gera conflito; apenas o proprietário pode completar; cancelamento ou resultado incerto nunca autoriza redispatch automático; reopen preserva estado; acesso cruzado e transição inválida falham. Um reconciler registra investigação, não fabrica sucesso upstream.

O novo `DispatchJournal` do broker exige persistência antes de dispatch e não instala implementação volátil como default. Sua implementação de teste não qualifica um serviço de produção.
