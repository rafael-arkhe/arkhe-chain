# Runtime local persistente

A aplicação expõe uma API HTTP autenticada apoiada pelo PostgreSQL 16.
`POST /work` autoriza uma proposta e, em seguida, persiste atomicamente seu
`WorkIntent` canônico, seu `WorkerExecutionRecord` canônico e a evidência de autorização.
A resposta é um recibo de autorização confirmado em commit. Ela não executa nenhum efeito externo.
O resolver de desenvolvimento rejeita toda intenção protegida; implantar esta API não
instala governança de produção nem estabelece conformidade AGI.

## Iniciar e verificar

Requisitos: Rust 1.96.0 fixado, `cargo-nextest`, Python 3 e um motor Docker ou
Podman em execução. Execute os comandos a partir da raiz do repositório. As crates Rust compartilham o
workspace Cargo e o lockfile da raiz; as fontes SQL autoritativas estão em `storage/sql`.
O contexto de build Docker é essa mesma raiz. `.dockerignore` exclui arquivos compactados,
aplicações, saídas de build e credenciais locais da construção da imagem de runtime.

```powershell
# Existing machine created for this environment:
podman machine start arkhe-runtime
python scripts/live_runtime.py up

# Docker alternative:
python scripts/live_runtime.py up --engine docker
```

`up` executa compilação travada do kernel, testes do workspace, Nextest e conformidade de
cognição com módulo real antes do provisionamento. Cria um volume PostgreSQL nomeado,
usa rastreamento/checksums de migração SQLx sobre as oito migrações `arkhe-sql`, executa
as auditorias originais de checksum/RLS/append-only da CLI de migração e os gates SQL reais,
executa testes de integração Rust no PostgreSQL, constrói uma imagem Linux e executa conformidade
HTTP ao vivo. Credenciais são geradas uma única vez em `ops/local/live.json` (ignorado pelo git).
A aplicação recebe apenas seu login restrito e token de API; credenciais de administrador
são usadas apenas pelo processo provisionador/migrador.

```powershell
python scripts/live_runtime.py status
python scripts/live_runtime.py verify
python scripts/live_runtime.py down
```

`verify` testa a implantação em execução, incluindo reiniciar a aplicação e parar/reiniciar
brevemente seu banco de dados dedicado. `down` para ambos os contêineres gerenciados
e preserva `arkhe-live-pgdata`. `up` reutiliza as mesmas credenciais e dados.
Contêineres são rotulados com `io.arkhe.environment=live-v1`; scripts recusam substituir
contêineres não relacionados com os mesmos nomes. A máquina Podman antiga quebrada e seus
contêineres não são modificados.

A API fica vinculada a `127.0.0.1:8788`, o PostgreSQL a `127.0.0.1:55432`.
Para verificar a API no PowerShell sem imprimir credenciais:

```powershell
$liveConfig = Get-Content ops/local/live.json | ConvertFrom-Json
Invoke-RestMethod http://127.0.0.1:8788/health -Headers @{Authorization = "Bearer $($liveConfig.token)"}
```

## API e fronteira de admissão

Todas as rotas exigem `Authorization: Bearer <token>`.

| Rota | Comportamento |
|---|---|
| `GET /health` | Verifica a tabela real de evidências pela role de leitura do tenant; 503 quando indisponível |
| `POST /work` | Aceita `{intent, worker_record}`; retorna digests hex de record/intent/worker somente após commit |
| `GET /evidence/{hex}` | Retorna o envelope tipado no tenant desta instância; 404 para evidência ausente |
| `GET /objects/{WorkIntent or WorkerExecutionRecord}/{hex}` | Retorna os bytes CBOR canônicos persistidos |

O ator configurado (`local-operator`) deve corresponder a `intent.requested_by`.
`worker_record.input_digest` deve ser igual ao digest canônico real do `WorkIntent`.
Todos os pais de contexto e evidência já devem ser legíveis neste tenant.
Um tenant é configurado por instância (`ARKHE_TENANT_ID=local` no provisionador);
cabeçalhos de requisição ou JSON não podem selecionar outro tenant nem alterar política.
Nenhuma rota HTTP aceita um `EvidenceEnvelope` arbitrário como evidência verificada.

`work_objects` armazena os digests específicos de domínio e os bytes exatos `AKG-CBOR-v1`.
`wormgraph_records` armazena o envelope de autorização como JSONB chaveado por
`(tenant_id, record_hash)`. Seu hash é a referência de autorização existente do kernel;
esta mudança não inventa nem reivindica um protocolo canônico congelado de `EvidenceEnvelope`.
Evidência de autorização registra uma decisão sobre uma proposta, não verificação factual
de uma saída de modelo. A capacidade genérica Rust `append_verified` permanece restrita
a chamadores confiáveis que realizam admissão fora da store.

Todas as escritas usam transações com `SET LOCAL ROLE arkhe_append` e a função compartilhada
`arkhe_sql::tenant::set_tenant`; leituras usam `arkhe_read`. As novas tabelas têm ENABLE
e FORCE RLS, grants/revokes explícitos e o trigger append-only original.
O login não pode contornar RLS, criar roles ou bancos de dados, nem atuar como superusuário.
O serviço recusa credenciais elevadas de banco na inicialização. Migração de esquema é um
comando explícito de implantação `arkhe-runtime migrate`, nunca uma operação HTTP.

Replay exato retorna o recibo existente sem alterar linhas. Uma colisão com
qualquer campo diferente de envelope ou bytes canônicos falha. A transação atômica
desfaz objetos quando verificações de pais ou persistência do envelope falham. Vínculos de pais
são ordenados e preservados; apenas pais já confirmados em commit podem ser referenciados.
Um banco indisponível não produz recibo. Esta não é uma implementação de efeito externo
exactly-once nem de checkpoint/prova de inclusão MMR.

## Cobertura de verificação

`tests/postgres_live.rs` cobre rollback atômico, oito replays concorrentes,
metadados de envelope conflitantes, reabertura de conexão, vínculos de pais no grafo,
isolamento e escritas cross-tenant rejeitadas pelo próprio PostgreSQL (sem
filtros de tenant na aplicação), contexto de tenant ausente, operações de mutação negadas,
rejeição de credenciais elevadas, rejeição por política protegida e vínculo WER.
É habilitado com `--features arkhe-runtime/postgres-integration` e exige
URLs reais de runtime/admin, fornecidas privadamente por `live_runtime.py`.

`live_http_conformance.py` calcula de forma independente CBOR e BLAKE3 em Python,
compara os bytes realmente persistidos via HTTP, testa autenticação e vínculo de ator,
faz replay de trabalho, lê vínculos de pais, reinicia aplicação e banco e verifica comportamento
real de indisponibilidade do banco. A suíte SQL original verifica 13 gates e RLS forçada
em todas as nove tabelas de tenant. Fronteiras estáticas de cognição/trabalho permanecem impostas.

## Stack local completa com Compose

Após `python scripts/live_runtime.py up` ter compilado o kernel, aplicado as
migrações reais e passado nos testes de segurança SQL, execute `python scripts/full_stack.py`.
Isso executa o provedor `podman-compose` para `build` e `up -d` contra a
conexão `arkhe-runtime`. Ele adota apenas contêineres próprios e preserva o
volume externo `arkhe-live-pgdata`. Credenciais Compose geradas permanecem em
`ops/local` ignorado pelo git; não publique esse diretório.

Os seis serviços são PostgreSQL 16 (55432), runtime (8788), Redis 7 (6379), MCP
health/metrics (8787), Prometheus (9090) e Grafana (3002), vinculados a localhost.
`python scripts/full_stack.py --verify` verifica Redis PING, saúde dos serviços,
coleta do Prometheus, proxy autenticado de datasource do Grafana e conformidade HTTP
persistente de admissão/replay/reinício/indisponibilidade. O serviço HTTP MCP expõe
apenas saúde/métricas operacionais; a verificação de artefatos usa o adaptador MCP stdio
testado separadamente em `integrations/verify-mcp`.

No Windows, o `podman-compose 1.5` instalado confunde caminhos de build com letra de unidade
com URLs Git. `scripts/compose_local.py` corrige esse classificador em seu próprio
processo sem alterar o provedor instalado. A seleção de conexão usa
`CONTAINER_CONNECTION`; não altera o padrão global do Podman.

Para comandos de ciclo de vida, defina `$env:CONTAINER_CONNECTION="arkhe-runtime"` e execute
`podman-compose --env-file ops/local/compose.env -p arkhe_environment -f docker-compose.yml stop`.
`stop` preserva volumes. O comando apenas do kernel `live_runtime.py down`
para a aplicação e o banco, deixando a telemetria em execução.

## Docker e inicialização limpa do PostgreSQL

No Linux com Docker, execute `python scripts/live_runtime.py up --engine docker`
e depois `python scripts/full_stack.py --engine docker`. O primeiro comando executa
os gates de kernel e SQL; o segundo constrói e verifica a stack de seis serviços.
A prontidão sonda o PostgreSQL via TCP, porque seu servidor de inicialização aceita
sockets Unix antes do servidor final iniciar. O Compose usa o mesmo healthcheck TCP
e aguarda `service_healthy` antes de iniciar o runtime. A prontidão HTTP retenta
interrupções limitadas de transporte durante reinícios; escritas de propostas nunca são retentadas
por esse auxiliar. Execute regressões com `python -m unittest discover -s scripts/tests -v`.
Evidências de execução remota estão vinculadas em [REMOTE-CI](REMOTE-CI.md).
