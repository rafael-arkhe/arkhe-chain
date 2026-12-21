# Runtime local persistente

A aplicação expõe uma API HTTP autenticada apoiada pelo PostgreSQL 16.
`POST /work` autoriza uma proposta e, em seguida, persiste atomicamente seu `WorkIntent`
canônico, seu `WorkerExecutionRecord` canônico e a evidência de autorização.
A resposta é um recibo de autorização confirmado. Ele não executa nenhum efeito externo.
O resolvedor de desenvolvimento rejeita toda intenção protegida; implantar esta API não
instala governança de produção nem estabelece conformidade AGI.

## Iniciar e verificar

Requisitos: Rust `1.100.1` fixado (`rust-toolchain.toml`), `cargo-nextest`, Python 3 (`>=3.11,<3.14`), `uv`, `pnpm` e um motor Docker ou Podman em execução. Valide o ambiente com `make doctor` e sincronize dependências travadas com `make bootstrap`. Execute os comandos a partir da raiz do repositório. Os crates Rust compartilham o
workspace Cargo raiz e o lockfile; as fontes SQL autoritativas ficam em `storage/sql`.
O contexto de build Docker é essa mesma raiz. `.dockerignore` exclui arquivos compactados,
aplicações, saídas de build e credenciais locais do build da imagem do runtime.

```powershell
# Existing machine created for this environment:
podman machine start arkhe-runtime
python scripts/live_runtime.py up

# Docker alternative:
python scripts/live_runtime.py up --engine docker
```

`up` executa compilação travada do kernel, testes do workspace, Nextest e conformidade de
cognição com módulos reais antes do provisionamento. Ele cria um volume PostgreSQL nomeado,
usa rastreamento/checksums de migração SQLx sobre as oito migrações `arkhe-sql`, executa as
auditorias originais da CLI de migração (checksum/RLS/somente-acréscimo) e os portões SQL reais,
executa testes de integração PostgreSQL em Rust, constrói uma imagem Linux e executa conformidade
HTTP ao vivo. Credenciais são geradas uma vez sob `ops/local/live.json` (ignorado).
A aplicação recebe apenas seu login restrito e token de API; credenciais administrativas são
usadas apenas pelo processo de provisionamento/migração.

```powershell
python scripts/live_runtime.py status
python scripts/live_runtime.py verify
python scripts/live_runtime.py down
```

`verify` testa a implantação em execução, incluindo reiniciar a aplicação e parar/reiniciar
brevemente seu banco de dados dedicado. `down` para ambos os contêineres gerenciados e preserva
`arkhe-live-pgdata`. `up` reutiliza as mesmas credenciais e dados. Os contêineres são rotulados
com `io.arkhe.environment=live-v1`; os scripts recusam substituir contêineres não relacionados
com os mesmos nomes. A antiga máquina Podman quebrada e seus contêineres não são modificados.

A API fica vinculada a `127.0.0.1:8788` e o PostgreSQL a `127.0.0.1:55432`.
Para verificar a API no PowerShell sem imprimir credenciais:

```powershell
$liveConfig = Get-Content ops/local/live.json | ConvertFrom-Json
Invoke-RestMethod http://127.0.0.1:8788/health -Headers @{Authorization = "Bearer $($liveConfig.token)"}
```

## API e fronteira de admissão

Todas as rotas exigem `Authorization: Bearer <token>`.

| Rota | Comportamento |
|---|---|
| `GET /health` | Verifica a tabela real de evidências através do papel de leitura do tenant; 503 quando indisponível |
| `POST /work` | Aceita `{intent, worker_record}`; retorna digests hexadecimais de registro/intenção/worker somente após o commit |
| `GET /evidence/{hex}` | Retorna o envelope tipado no tenant desta instância; 404 para evidência ausente |
| `GET /objects/{WorkIntent or WorkerExecutionRecord}/{hex}` | Retorna os bytes CBOR canônicos persistidos |

O ator configurado (`local-operator`) deve corresponder a `intent.requested_by`.
`worker_record.input_digest` deve ser igual ao digest canônico real do `WorkIntent`.
Todos os pais de contexto e evidência já devem estar legíveis neste tenant.
Um tenant é configurado por instância (`ARKHE_TENANT_ID=local` no provisionador);
cabeçalhos de requisição ou JSON não podem selecionar outro tenant nem alterar a política.
Nenhuma rota HTTP aceita um `EvidenceEnvelope` arbitrário como evidência verificada.

`work_objects` armazena os digests específicos de domínio e os bytes exatos `AKG-CBOR-v1`.
`wormgraph_records` armazena o envelope de autorização como JSONB chaveado por
`(tenant_id, record_hash)`. Seu hash é a referência de autorização existente do kernel;
esta alteração não inventa nem reivindica um protocolo canônico congelado de `EvidenceEnvelope`.
A evidência de autorização registra uma decisão sobre uma proposta, não a verificação factual
de uma saída de modelo. A capacidade genérica Rust `append_verified` permanece restrita a
chamadores confiáveis que realizam admissão fora do armazenamento.

Todas as escritas usam transações com `SET LOCAL ROLE arkhe_append` e o utilitário compartilhado
`arkhe_sql::tenant::set_tenant`; leituras usam `arkhe_read`. As novas tabelas têm `ENABLE` e
`FORCE RLS`, concessões/revogações explícitas e o gatilho original somente-acréscimo.
O login não pode contornar RLS, criar papéis ou bancos de dados nem atuar como superusuário.
O serviço recusa credenciais elevadas de banco de dados na inicialização. A migração de schema
é um comando explícito de implantação `arkhe-runtime migrate`, nunca uma operação HTTP.

Replay exato retorna o recibo existente sem alterar linhas. Uma colisão com qualquer campo de
envelope diferente ou bytes canônicos diferentes falha. A transação atômica reverte objetos
quando verificações de pais ou persistência do envelope falham. Links de pais são ordenados e
preservados; apenas pais já confirmados podem ser referenciados. Um banco de dados ausente não
produz recibo. Esta não é uma implementação de efeito externo exatamente-uma-vez nem de
checkpoint/prova de inclusão MMR.

## Cobertura de verificação

`tests/postgres_live.rs` cobre rollback atômico, oito replays concorrentes, metadados de
envelope conflitantes, reabertura de conexão, links de pais no grafo, isolamento e escritas
cross-tenant rejeitadas pelo próprio PostgreSQL (sem filtros de tenant na aplicação), contexto
de tenant ausente, operações de mutação negadas, rejeição de credenciais elevadas, rejeição
de política protegida e vinculação de `WER`. Ele é habilitado com
`--features arkhe-runtime/postgres-integration` e exige URLs reais de runtime/admin, fornecidas
de forma privada por `live_runtime.py`.

`live_http_conformance.py` calcula CBOR e BLAKE3 de forma independente em Python, compara bytes
realmente persistidos via HTTP, testa autenticação e vinculação de ator, reproduz trabalho,
lê links de pais, reinicia a aplicação e o banco de dados e verifica o comportamento real sob
indisponibilidade de banco. A suíte SQL original verifica 13 portões e RLS forçada em todas as
nove tabelas de tenant. Fronteiras estáticas de cognição/trabalho permanecem impostas.

## Pilha Compose local completa

Após `python scripts/live_runtime.py up` compilar o kernel, aplicar as migrações reais e passar
nos testes de segurança SQL, execute `python scripts/full_stack.py`. Isso executa o provedor
`podman-compose` para `build` e `up -d` contra a conexão `arkhe-runtime`. Ele adota apenas
contêineres próprios e preserva o volume externo `arkhe-live-pgdata`. As credenciais Compose
geradas permanecem em `ops/local` (ignorado); não publique esse diretório.

Os seis serviços são PostgreSQL 16 (55432), runtime (8788), Redis 7 (6379), saúde/métricas
MCP (8787), Prometheus (9090) e Grafana (3002), vinculados a `localhost`.
`python scripts/full_stack.py --verify` verifica `PING` no Redis, saúde dos serviços, coleta do
Prometheus, proxy autenticado de datasource do Grafana e conformidade persistente HTTP de
admissão/replay/reinício/indisponibilidade. O serviço MCP HTTP expõe apenas saúde/métricas
operacionais; a verificação de artefatos usa o adaptador MCP stdio testado independentemente
em `integrations/verify-mcp`.

No Windows, o `podman-compose` 1.5 instalado confunde caminhos de build com letra de unidade
com URLs Git. `scripts/compose_local.py` corrige esse classificador em seu próprio processo sem
alterar o provedor instalado. A seleção de conexão usa `CONTAINER_CONNECTION`; ela não altera o
padrão global do Podman.

Para comandos de ciclo de vida, defina `$env:CONTAINER_CONNECTION="arkhe-runtime"` e execute
`podman-compose --env-file ops/local/compose.env -p arkhe_environment -f docker-compose.yml stop`.
`stop` preserva volumes. O comando apenas-kernel `live_runtime.py down` para a aplicação e o
banco de dados, mantendo a telemetria em execução.

## Docker e inicialização limpa do PostgreSQL

No Linux com Docker, execute `python scripts/live_runtime.py up --engine docker` e depois
`python scripts/full_stack.py --engine docker`. O primeiro comando executa os portões de kernel
e SQL; o segundo compila e verifica a pilha de seis serviços. A prontidão sonda o PostgreSQL via
TCP, pois seu servidor de inicialização aceita sockets Unix antes do início do servidor final.
O Compose usa o mesmo healthcheck TCP e aguarda `service_healthy` antes de iniciar o runtime.
A prontidão HTTP tenta novamente interrupções limitadas de transporte durante reinícios; escritas
de propostas nunca são reexecutadas por esse auxiliar. Execute regressões com
`python -m unittest discover -s scripts/tests -v`.
Evidências de execução remota estão vinculadas em [REMOTE-CI](REMOTE-CI.md).

## Matriz Dev-Prod Parity

Esta matriz resume onde cada componente executa localmente e em CI para manter paridade determinística entre desenvolvimento e produção:

| Camada / Serviço | Execução | Observações |
|---|---|---|
| `postgres` / `pgvector` (PostgreSQL 16) | Contêiner (`docker` / `podman`) | Volume persistente `arkhe-live-pgdata`, migrações SQLx de `storage/sql`, RLS forçada |
| `runtime` (`arkhe-runtime`, HTTP `:8788`) | Contêiner (`docker` / `podman`) | Construído a partir da raiz com `rust-toolchain.toml` (`1.100.1`) e `Cargo.lock` travado |
| `redis`, `mcp`, `prometheus`, `grafana` | Contêiner (`docker-compose.yml`) | Provisionados via `python3 scripts/full_stack.py --engine docker` |
| Diagnóstico e bootstrap (`make doctor`, `make bootstrap`) | Host | Validação fail-closed (`scripts/dev_doctor.py`) + `uv sync --frozen`, `pnpm install --frozen-lockfile`, `cargo fetch --locked` |
| Compilação e testes (`cargo`, `uv`/`pytest`, `pnpm`) | Host | Lockfiles imutáveis (`Cargo.lock`, `uv.lock`, `pnpm-lock.yaml`) idênticos aos workflows de CI |
| Contratos Solidity (`forge` / `anvil`) | Host (opcional) | Validado com `python3 scripts/dev_doctor.py --require-foundry` |
| Ollama local (`ARKHE_OLLAMA_EXE`) | Host (opcional) | Detectado via `PATH` quando `ARKHE_OLLAMA_EXE` permanece vazio em `.env` |

### Reproduzindo o ambiente de CI localmente

```bash
# 1. Diagnóstico fail-closed de toolchain e bootstrap travado
make doctor
make bootstrap

# 2. Portões estáticos, contratos, Rust e testes Python do workspace
make verify-static
make check-contracts
make fmt
make test
python3 -m unittest discover -s scripts/tests -v

# 3. Runtime persistente em contêiner (Linux/Docker)
make up RUNTIME_ARGS="--engine docker"
make live-verify RUNTIME_ARGS="--engine docker"
```
