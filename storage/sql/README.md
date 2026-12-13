# arkhe-sql

`arkhe-sql` é a fronteira de persistência/consulta PostgreSQL para evidências do Arkhe.

Invariantes da Fase 1:

1. tabelas de evidência são append-only;
2. roles de runtime nunca recebem `UPDATE`/`DELETE`/`TRUNCATE`;
3. tabelas com escopo por tenant usam `ENABLE` + `FORCE RLS`;
4. roles de runtime são `NOSUPERUSER`/`NOBYPASSRLS`;
5. contexto de tenant ausente falha ruidosamente;
6. idempotência tem escopo de operação e é imutável;
7. checkpoints MMR vinculam o `ProfileRef` congelado `arkhe-mmr@1`;
8. migrações SQLx são imutáveis após publicação;
9. projeções CQRS são derivações somente leitura, não autoridade.

## Escopo P0

Este pacote intencionalmente ainda **não** introduz particionamento temporal. O PostgreSQL
exige que colunas de chave de partição participem de restrições de unicidade em uma
tabela particionada. Isso conflita com o requisito da Fase 1 de uma fronteira global de
unicidade `(tenant_id, operation_type, idempotency_key)`.

O particionamento fica portanto adiado até que um desenho compatível de idempotência seja
avaliado em benchmark e congelado. Corretude precede escala.

## Integração ao workspace

Este módulo pertence ao workspace Cargo único na raiz do repositório.
Migrações publicadas vivem apenas em `storage/sql/migrations`; seus hashes de código-fonte
são travados por `config/migrations.lock.json`. O SQL importa o perfil MMR de
`arkhe-verify-core` em vez de redefini-lo.

A partir da raiz do repositório:

```powershell
python scripts/live_runtime.py up
```

Isso provisiona o PostgreSQL com um membro `LOGIN` restrito de `arkhe_append` e
`arkhe_read`, aplica migrações com credenciais administrativas separadas e
executa os gates reais de segurança. As roles `NOLOGIN` de migração não são usuários de login.
Veja [runtime ao vivo](../../docs/LIVE-RUNTIME.md) e [arquitetura](../../docs/ARCHITECTURE.md).

Para auditorias administrativas autônomas, defina `DATABASE_URL` privadamente e execute o
binário `arkhe-sql-migrate` a partir deste diretório para que a busca de arquivos de checksum use
`migrations/`. Todos os binários e testes resolvem pelo workspace Cargo da raiz.
