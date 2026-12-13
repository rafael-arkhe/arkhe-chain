# arkhe-ask: suporte verificado a evidências e identidade Keycloak

Recuperação opcional de invariantes: [BM25 + pgvector + RRF + reordenação por sobreposição](../../docs/HYBRID-INVARIANT-RETRIEVAL.md), com evidência de inclusão de snapshot com escopo por tenant. Selecione com `ARKHE_RETRIEVER=hybrid-invariants` e `ARKHE_INVARIANT_CORPUS`; configuração de banco de dados e embedder é obrigatória.

O fluxo de requisição é autenticar -> recuperar -> gerar -> verificar reivindicações.
O verificador de citações verifica suporte contra chunks citados, não verdade factual
ou cobertura completa de texto arbitrário de resposta. O corpus de desenvolvimento contém
fatos falsos sintéticos para tornar essa limitação visível.

## Autenticação (Semana 3)

O binário adota por padrão `ARKHE_AUTH_MODE=keycloak` e exige `KEYCLOAK_URL`,
`KEYCLOAK_REALM` e `KEYCLOAK_AUDIENCE`. A descoberta deve tornar-se operacional em até
15 segundos ou a inicialização falha. Configuração de autenticação inválida ou indisponível nunca
faz fallback para autenticação por cabeçalho. A alternativa explícita somente local é
`ARKHE_AUTH_MODE=dev-header`.

A rota protegida `/v1/ask` aceita um token de acesso bearer, valida sua
assinatura usando JWKS descoberto, audiência e expiração com `axum-keycloak-auth`
0.8.1 e adicionalmente verifica emissor exato, `nbf`, sujeito não vazio, tipo de token
`Bearer` e um `tenant_id` string não vazio. A versão 0.8.1 não impõe por si só
emissor nem `nbf`, logo essas verificações são implementadas em `auth.rs`. Falha de autenticação
retorna `401` genérico com `WWW-Authenticate: Bearer` e sem resposta. `/healthz` é
público após inicialização bem-sucedida. `X-Tenant-Id` é ignorado em modo JWT.

A identidade do tenant é propagada em `ChunkStore::retrieve(tenant_id, query, k)`
e `PgVectorStore::insert(tenant_id, id, text)`. `InMemoryStore` também filtra por tenant;
o corpus padrão de desenvolvimento pertence apenas a `tenant-a`. Tenants vazios
são rejeitados. A recuperação no PostgreSQL vincula `WHERE tenant_id = $1` antes de ordenação
e `LIMIT`. Upserts conflitam em `(tenant_id, id)`, permitindo IDs iguais entre tenants.
O pipeline também recusa qualquer chunk retornado cujo tenant difira do
escopo autenticado. Chamadores Rust diretos da store devem fornecer um tenant autorizado;
não existe endpoint HTTP de ingestão.

Este é escopo de dados imposto pela aplicação, não RLS do PostgreSQL ou particionamento de
banco/usuário. Credenciais de banco podem ler todos os tenants diretamente. RBAC e
autorização por documento permanecem trabalho futuro. O auxiliar público `router()` é
identidade explícita de desenvolvimento; o binário usa `router_with_auth()` por padrão.

`CitationProof` agora inclui `tenant_id` e faz seu hash sob `AKG:ASK:PROOF:v2`.
O digest difere entre tenants mesmo para IDs de chunks e reivindicações idênticos.
Digests v1 mais antigos permanecem históricos; novas saídas não são compatíveis em bytes.

O compose importa `ops/jobplan/keycloak/arkhe-realm.json` com clientes `client_credentials`
somente locais:
- `ask-smoke`: audiência `arkhe-ask`, `tenant-a`
- `ask-no-tenant`: audiência `arkhe-ask`, sem tenant
- `ask-wrong-audience`: audiência `other-service`, `tenant-a`
- `ask-smoke-b`: audiência `arkhe-ask`, `tenant-b` (sem corpus de desenvolvimento)

O segredo fixo de cliente `local-smoke-only` é uma fixture descartável de desenvolvimento.
Reivindicações de tenant são atribuídas por mappers do Keycloak, não por cabeçalhos de requisição do cliente.
O realm e a configuração HTTP `start-dev` do Keycloak servem para verificação local.
`KC_HOSTNAME` é `http://keycloak:8080`, tornando o emissor/JWKS acessível ao Ask na
rede compose. Requisições de token a partir do host usam a porta publicada do Keycloak;
implantações autônomas precisam de um emissor estável acessível pelo serviço.

## Azure e pgvector (Semana 2)

O Azure usa `reqwest`, timeout de 30 segundos, autenticação por `api-key` e uma resposta JSON
contendo reivindicações. Defina `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`,
`AZURE_OPENAI_EMBEDDING_DEPLOYMENT`, `AZURE_OPENAI_API_KEY` e opcionalmente
`AZURE_OPENAI_API_VERSION` (padrão `2024-10-21`). Variáveis obrigatórias vazias contam
como ausentes. Chat e embeddings precisam de implantações separadas.

Requisições de embedding solicitam explicitamente 1536 dimensões. Use um modelo compatível
`text-embedding-3` ou posterior; não presuma que modelos mais antigos ignorem dimensões.
Vetores retornados devem conter 1536 valores finitos. Isso garante formato, não
identidade de modelo: nomes de implantação são apelidos escolhidos pelo usuário. Correspondência
entre espaços de modelo permanece responsabilidade da configuração de implantação; metadados não são inspecionados.
Referência: https://learn.microsoft.com/en-us/rest/api/aifoundry/azureopenai/embeddings

`PgVectorStore` usa distância do cosseno (`<=>`), correspondendo ao índice HNSW `vector_cosine_ops`.
Migrações em runtime usam rastreamento SQLx para `001_chunks.sql` e depois
`002_tenant_chunks.sql`. Dimensões existentes exigem uma migração separada. Inserções fazem upsert
de texto e vetor juntos em uma única instrução SQL.

Testes de conexão única usam tabelas temporárias que sombreiam `public.chunks`.
Testes de concorrência usam um esquema único, migração de produção, HNSW e um pool
compartilhado com duas sessões PostgreSQL. Cobrem leituras concorrentes e upserts de mesmo ID;
o escritor vencedor não é especificado, e seu texto/vetor devem coincidir.
O teste de upsert tem prazo de 10 segundos. Não são testes de carga nem de latência.

O teste de `ef_search` usa `set_config(..., true)`, equivalente a `SET LOCAL`, verifica
restauração após commit e rollback na mesma sessão readquirida e verifica
a segunda conexão intocada. O `retrieve` de produção define `hnsw.iterative_scan` localmente à transação;
nunca altera o padrão da sessão.
Referência: https://github.com/pgvector/pgvector#querying

## Verificação e reprodução

    cargo test -p arkhe-ask
    cargo test -p arkhe-ask --test providers pgvector_ -- --ignored

O último exige `DATABASE_URL` apontando para um banco pgvector ativo. Os testes
serializam a criação de extensão no processo e removem seus esquemas de teste.

Com credenciais reais do Azure:

    cargo test -p arkhe-ask --test providers azure_generate_returns_text -- --ignored
    cargo test -p arkhe-ask --test providers full_pipeline_real_llm_rejects_hallucination -- --ignored

O teste adversarial primeiro observa uma reivindicação real do Azure contendo `Sydney` e depois
faz replay dessa saída inalterada pelo roteador, recuperação pgvector e o
verificador. Exige `422/unsupported_claim/Sydney` e nenhuma resposta ou reivindicação.
Não gera uma segunda resposta ao vivo dentro da requisição HTTP. Se o Azure
não produzir `Sydney`, `PRECONDITION_NOT_EXERCISED` marca um experimento inconclusivo
(um skip lógico). O Rust reporta uma asserção falha; o teste nunca
conta rejeição não exercitada como aprovação. Temperatura zero não é determinismo.

Compose:

    podman --connection arkhe-runtime compose -f ops/jobplan/docker-compose.yml up -d --build

Portas opcionais no host: `ARKHE_JOBPLAN_POSTGRES_PORT` (55433),
`ARKHE_JOBPLAN_KEYCLOAK_PORT` (8180), `ARKHE_JOBPLAN_ASK_PORT` (3000).
A validação usou as portas 56590, 8180 e 56591. Para verificar JWTs reais:

    ./ops/jobplan/verify-auth.ps1 -AskPort 56591 -KeycloakPort 8180

O script obtém tokens Keycloak em memória e salva apenas status, nunca
tokens ou segredos. `tests/auth.rs` usa um endpoint mock efêmero OIDC/JWKS e
uma fixture RSA exclusiva de teste para verificar emissor, assinatura, audiência, expiração, `nbf`
futuro, tipo de token, tenant ausente/vazio/tipo incorreto, sujeito vazio, falsificação de
cabeçalho e saúde pública.

Resultados atuais (veja os logs para execuções exatas):
- Suíte local: 15 aprovados, 15 ignorados. Veja `verification-local.txt`.
- Execução real explícita de pgvector: 8 aprovados, no Postgres do compose.
  Veja `verification-pgvector.txt`.
- Smoke real de compose com Keycloak: sete casos passaram. Token válido retorna 200
  com prova `tenant-a`; apenas cabeçalho, malformado, adulterado, tenant ausente e
  audiência incorreta retornam 401. `tenant-b` retorna `502/no evidence` e sem resposta.
  Veja `verification-keycloak.json`. A verificação anterior de saída 101 por configuração ausente está
  preservada em `verification-keycloak-before-tenant.json`.
- Geração Azure e replay adversarial: pendentes, credenciais ausentes.
- Decomposição atômica de reivindicações, RLS do PostgreSQL e políticas de role: trabalho futuro.

Evidência histórica de compose pré-JWT está preservada em `verification-compose.json`.
Evidência JWT pré-tenant está em `verification-keycloak-before-tenant.json`. O arquivo atual
`verification-keycloak.json` usa Keycloak real e o `InMemoryStore` reconstruído com escopo por tenant
com `EchoProvider`; a geração Azure ainda não está verificada.

Neste host o auxiliar padrão de credenciais Docker referenciava um binário ausente do Docker
Desktop. A verificação usou `DOCKER_CONFIG=tmp/jobplan-docker-config` com
um `config.json` vazio, preservando configurações globais. A transferência do contexto raiz travou,
logo a imagem foi construída a partir de uma cópia reduzida das fontes do workspace, manifestos e
`Cargo.lock` em `tmp/jobplan-build-context` com o mesmo Dockerfile. O Compose então
iniciou essa imagem com `--no-build`. Ambos os estágios da imagem usam Bookworm; o runtime
inclui certificados CA e executa como UID 65534. O volume do banco compose e a
imagem construída são preservados. A stack atual de observabilidade permanece em execução para
inspeção; as stacks anteriores pré-mensageria foram paradas após suas verificações.

## Migração de tenant e validação

A migração 002 adiciona `tenant_id` sem adivinhar a propriedade de chunks existentes.
Linhas legadas retêm `tenant_id` `NULL` e são invisíveis a toda recuperação com escopo.
Uma restrição de verificação `NOT VALID` impõe tenants não nulos/não em branco em todas as linhas novas ou
atualizadas enquanto preserva essas linhas legadas. A antiga chave primária global `ID`
é substituída pelo índice B-tree único `(tenant_id, id)`. Sua coluna inicial `tenant`
também auxilia a filtragem. HNSW permanece um índice `vector_cosine_ops` separado; um HNSW
combinado de tenant mais vetor não é suportado. Recuperação aproximada filtrada pode retornar
menos que `k` correspondências; trata-se de limitação de revocação, não permissão para usar chunks
de outros tenants. Referência: https://github.com/pgvector/pgvector#filtering

Administradores devem preencher explicitamente a propriedade legada de tenant, resolvendo quaisquer
conflitos `(tenant_id, id)` e então validar `chunks_tenant_required`. Nenhum tenant padrão,
exclusão de linha ou atribuição automática de propriedade é realizada. Atualizações de linhas
legadas devem atribuir o tenant na mesma instrução. Chaves estrangeiras externas existentes
para a antiga chave primária exigem uma migração planejada separadamente; um erro de dependência
desfaz a migração em vez de excluir em cascata.

Os 7 testes reais de pgvector incluem separação de tenant para mesmo ID e preservação/backfill
de migração legada. Um teste adicional ignorado de autenticação passou com Postgres real
e JWTs assinados de uma fixture OIDC/JWKS em loopback; veja `verification-tenant-http.txt`.
Ele roteia dois tenants via HTTP e verifica evidências distintas mais o `tenant_id` da prova
apesar de um cabeçalho falsificado. Esta execução não usa um emissor Keycloak real.
A suíte local adicionalmente rejeita uma store deliberadamente com vazamento e verifica
digests distintos de prova para evidência local idêntica por tenant.

O script de smoke do Keycloak agora também verifica `proof.tenant_id` e que um token válido
de `tenant-b` não consegue acessar o corpus padrão de `tenant-a` (`502/no evidence`, sem resposta).

## Recuperação HNSW filtrada

`PgVectorStore` agora exige pgvector 0.8+ para varreduras HNSW iterativas (a extensão verificada
do compose é 0.8.7). Todo `retrieve` inicia uma transação e aplica
`SET LOCAL hnsw.iterative_scan = relaxed_order` na mesma conexão usada pelo
`SELECT`. Uma CTE materializada limita candidatos filtrados por tenant; o `ORDER BY distance + 0`
externo restaura a ordem crescente de distância entre esses candidatos.
Commit ou rollback restaura a configuração anterior da sessão.
Referência: https://github.com/pgvector/pgvector#iterative-index-scans

Isso melhora a revocação filtrada, mas não garante `k` resultados para todos os dados.
Limites de varredura, memória de varredura, busca aproximada e o número de vetores indexados
elegíveis ainda importam. `max_scan_tuples` e `scan_mem_multiplier` permanecem padrão.
Vetores zero não entram em um índice HNSW de cosseno. Nenhum fallback para outro tenant é
permitido. As estimativas numéricas de seletividade na revisão não são garantias medidas
de revocação em todo o serviço.

O teste discriminante usa 1000 vetores mais próximos para um tenant grande e 10
vetores mais distantes para um tenant pequeno. Apenas em seu esquema descartável, remove
a alternativa B-tree e desabilita varreduras sequenciais; `EXPLAIN` deve selecionar
`chunks_embedding_idx`. Sem iteração retornou 0; o `retrieve` de produção
retornou todos os 10 em ordem de distância. O teste readquire o mesmo backend e
verifica que `iterative_scan` está desligado após sucesso e após um erro de conversão de entrada dentro
da transação. Outras conexões do pool e `public.chunks` ficam intocadas.
Veja `verification-hnsw-recall.txt`. Esta é uma fixture controlada, não um benchmark de
revocação ou latência de produção.

Enquanto `chunks_tenant_required` está `NOT VALID`, não é um invariante global confiável
para linhas existentes. Após backfill explícito de propriedade, `VALIDATE CONSTRAINT` torna
esse invariante disponível para raciocínio do planejador quando aplicável. Isso não
promete um plano de consulta específico; o predicado de igualdade de tenant ainda pode usar
a B-tree independentemente da validação da restrição.

## Status do backfill de propriedade legada

O banco local `jobplan` foi inspecionado após as alterações de revocação. Ele não possui
tabela `public.chunks` nem linhas legadas reais para atribuir. A única tabela `chunks`
restante era um esquema descartável vazio de um teste interrompido. Nenhuma propriedade real
de tenant foi inferida, atribuída ou alterada.

O teste legado existente já exercitava atribuição explícita de propriedade. Agora também
prova que `VALIDATE CONSTRAINT` falha enquanto a linha preservada está sem atribuição,
mantém `convalidated=false` após essa falha e obtém sucesso com `convalidated=true`
após a atribuição explícita. Veja `verification-legacy-backfill.txt`. Trata-se de
validação de procedimento em fixture de teste, não de um backfill concluído de dados de produção.

Para um banco real, primeiro inventarie linhas com tenant `NULL`/em branco e obtenha um
mapeamento autoritativo de ID de linha para tenant junto ao proprietário dos dados. Verifique
conflitos duplicados `(tenant_id, id)` contra linhas já com escopo. Aplique atribuições aprovadas
atomicamente, atualizando apenas linhas não atribuídas, e exija que cada atribuição pretendida
corresponda exatamente a uma linha. Propriedade desconhecida deve permanecer sem atribuição. Assim que não
restarem linhas violadoras, execute:

    ALTER TABLE chunks VALIDATE CONSTRAINT chunks_tenant_required;

Verifique `pg_constraint.convalidated` para essa tabela. Isso valida a restrição de verificação;
não cria RLS, roles ou um atributo `NOT NULL` em nível de coluna.
Nenhum `UPDATE` genérico atribuindo todas as linhas legadas a um tenant padrão é apropriado.

## Semana 4: outbox de provas verificadas e Kafka

Com `KAFKA_BROKERS` configurado, sucesso HTTP exige uma escrita durável na outbox PostgreSQL
após verificação de citações. Uma falha no journal retorna `503` sem resposta.
Requisições rejeitadas/não autenticadas não criam eventos de prova. `KAFKA_TOPIC` adota por padrão
`arkhe.ask.verified.v1`. Se `KAFKA_BROKERS` estiver ausente, o journaling é explicitamente
desabilitado e registrado em log; os auxiliares existentes de roteador de teste/desenvolvimento também o omitem.

Os eventos carregam um UUID, versão do esquema e `CitationProof` vinculado ao tenant. Nenhuma consulta,
resposta ou texto de reivindicação é transportado. Cada execução HTTP aceita recebe um novo
UUID de evento: isso não é idempotência de requisição HTTP. Reenfileirar um par idêntico
de UUID/payload de evento é idempotente; alterar seu payload é erro.

A migração 003 cria `ask_verified_outbox`, `ask_proof_anchors` e
`ask_kafka_cursors`. O relay bloqueia uma linha pendente com `SKIP LOCKED`, publica
e marca `published_at` somente após ACK. Operações no broker são delimitadas por timeouts.
Se o Kafka aceitou uma mensagem mas a transação de banco não fez commit, a entrega
pode repetir. O consumidor deduplica a projeção durável por ID imutável de evento.
Trata-se de transporte ao menos uma vez (at-least-once), não transações exactly-once do Kafka.

O comportamento do produtor foi verificado no código-fonte fixado do `rskafka 0.6.0`
(`src/client/partition.rs`, `build_produce_request`): `acks=-1` (todo ISR atual),
`is_transactional=false`, `producer_id=-1`, `producer_epoch=-1` e `base_sequence=-1`.
Este produtor não habilita idempotência ou transações de produtor Kafka.
`enable.idempotence` não é uma chave de configuração exposta por este cliente Rust;
adicionar a propriedade do produtor Java ao compose não a habilitaria aqui.
A garantia é entrega at-least-once mais consumidor idempotente/projeção durável.
Deduplicação no lado do produtor não está implementada, em vez de ser um recurso
habilitado não verificado. Com um único broker/réplica, `acks=all` ainda significa
uma réplica; isso não é evidência de durabilidade replicada em failover.
Fonte: https://docs.rs/rskafka/0.6.0/src/rskafka/client/partition.rs.html

Mesmo um produtor idempotente do Kafka não deduplicaria por si só uma nova publicação
da aplicação após o ACK do broker mas antes do commit da transação de outbox, especialmente
após reinício de processo. O ID estável de evento e a deduplicação no destino
são necessários nessa fronteira banco/Kafka. Nenhuma alteração à semântica de transporte
é feita ou reivindicada por esta atualização de documentação.

O Kafka documenta processamento exactly-once em fronteiras transacionais definidas de Kafka/Streams;
é impreciso chamar toda semântica exactly-once de impossível.
Este serviço não usa transações Kafka nem transação de banco externo coordenada pelo Kafka,
logo sua garantia documentada permanece a mais restrita.
Referência: https://kafka.apache.org/41/design/design/

O consumidor verifica o payload exato do Kafka contra a outbox confiável antes de
admiti-lo. Ele efetua commit do envelope de prova e do cursor de partição em uma única transação
SQL. Uma mensagem não admitida/inválida ou lacuna de retenção bloqueia a partição
em vez de pular silenciosamente. Implantação/operadores devem reconciliar esses casos.
Linhas publicadas da outbox são retidas para viabilizar reconciliação; nenhuma política automatizada
de retenção ou dead-letter está implementada.

A implementação de referência existente do WormGraph recebe `EvidenceEnvelopes` com
o `record_digest` da citação como sujeito e um compromisso de evento vinculado ao tenant como
`record_hash`/`payload_digest`. Envelopes duráveis são armazenados em `ask_proof_anchors` e
reidratados em um novo WormGraph de referência na inicialização. Trata-se de uma projeção durável
específica do Ask, NÃO de integração com o `PgWormGraph` privilegiado existente,
stream global MMR ou âncora externa. Nem um ACK do Kafka nem essa projeção
provam verdade factual da resposta. A reidratação atualmente carrega todos os envelopes
em memória, logo capacidade/retenção de produção ainda precisa de projeto.

O worker roda no processo Ask e retenta enquanto o Kafka estiver indisponível.
Requisições verificadas ainda podem enfileirar enquanto um worker ativo não alcança o Kafka;
disponibilidade do banco de dados é obrigatória. A inicialização do compose aguarda dependências saudáveis.
O compose já define explicitamente `KAFKA_PROCESS_ROLES=broker,controller`,
`KAFKA_CONTROLLER_QUORUM_VOTERS` e um listener `CONTROLLER`. Não possui serviço ZooKeeper
nem configuração `zookeeper.connect`; nenhuma conversão de ZooKeeper para KRaft é necessária.
O serviço local Apache Kafka 3.9.1 usa KRaft, volume persistido, uma partição
e listeners `PLAINTEXT`: `kafka:9092` internamente, `localhost:59092` a partir do host.
`ARKHE_JOBPLAN_KAFKA_PORT` sobrescreve a porta publicada. O healthcheck provisiona
o tópico padrão de partição única. Este consumidor mínimo `rskafka` usa um cursor durável
em Postgres, não grupos de consumidores Kafka nem rebalanceamento automático. Apenas um
cluster/partição 0 de tópico é suportado; não reaponte o mesmo cursor para um novo
cluster sem um plano explícito de replay.

Não existe `apps/arkhe-fintech` neste workspace. Tipos existentes de `OperationJournal`
foram inspecionados, mas descrevem outras operações de domínio. Esta implementação
reutiliza seu padrão de admissão-antes-do-efeito/idempotência, não seus tipos de domínio.

Reproduza os testes reais de broker após iniciar postgres e kafka:

    ./ops/jobplan/verify-events.ps1

Defina `DATABASE_URL` privadamente primeiro. O script provisiona um tópico de teste único de uma
partição, executa os testes ignorados de eventos, salva `verification-kafka.txt` e
exclui seu tópico em caso de sucesso. O teste usa um esquema PostgreSQL isolado e
exercita HTTP -> outbox durável -> Kafka real -> âncora durável -> WormGraph.
Ele simula deliberadamente perda de ACK/rollback de banco, exige 2 entregas
mas 1 âncora, reidrata um novo grafo e rejeita um evento forjado sem avançar
o cursor. Nenhum modelo real Azure participa. RLS/RBAC e os dois testes
Azure dependentes de credenciais permanecem pendentes. A Semana 5 é documentada abaixo.

Resultados de execução da Semana 4:
- 14 testes locais passaram (13 testes externos ignorados por padrão).
- Testes reais de eventos Postgres/Kafka: 2 passaram; veja `verification-kafka.txt`.
- Execuções de regressão: 8 testes reais de pgvector e 1 teste HTTP/JWT/Postgres passaram.
- Compose com JWT real do Keycloak: uma requisição verificada confirmou uma linha na outbox,
  que foi publicada e projetada para uma âncora durável; cursor avançou para 1.
  Veja `verification-kafka-compose.json`. Geração/store permaneceram Echo/InMemory.
- Replay de ACK perdido e reconstrução do grafo no reinício são testados contra o broker
  real, mas um teste real de indisponibilidade com parada de broker NÃO foi executado: revisão
  automática de aprovação rejeitou seu comando apenas com "blocked by policy".
  A rejeição não identificou a política subjacente nem a suboperação ofensora.
  Não é evidência de que todos os comandos de parada/reinício de broker sejam categoricamente
  proibidos por uma sandbox. Resiliência real a queda/recuperação de broker está PENDENTE;
  um erro simulado de publicação ou ACK perdido não estabelece essa propriedade.
- A stack de teste foi deixada em execução após essa rejeição. Nenhum resultado de queda/recuperação
  é reivindicado. Tópicos/esquemas anteriores retidos de testes falhos são fixtures descartáveis.

A inspeção anterior de status legado é histórica: a migração normal de runtime da Semana 4
agora cria `public.chunks` junto com suas tabelas de outbox se ausente.
Nenhuma propriedade de linha legada é atribuída por essas migrações de mensageria.
O worker/projeção em processo é validado como implantação de instância única;
coerência de cache de grafo multi-réplica não está implementada. Âncoras PostgreSQL são
a projeção durável autoritativa. Após um commit o espelho local do WormGraph
é atualizado; reinício o reconstrói a partir dos envelopes duráveis.

Auditoria de documentação: o modo compose e a configuração wire do produtor foram
verificados diretamente no repositório/configuração e no código-fonte da dependência fixada.
Nenhum comportamento de runtime mudou; testes não foram reexecutados para essa edição de documentação.
A Semana 5 era trabalho futuro naquela auditoria de documentação; sua implementação segue abaixo.

## Configuração de replicação em produção

O tópico local Kafka usa `replication.factor=1`. Uma linha de base comum de produção
para tolerar falha de um broker é `replication.factor>=3`,
`min.insync.replicas>=2` e `acks=all`, com réplicas posicionadas em domínios independentes
de falha. Esta é uma recomendação de design, não uma garantia universal de durabilidade:
falhas correlacionadas, armazenamento, mudanças de ISR e procedimentos de recuperação
ainda importam. Os testes locais de nó único não validam essa topologia.

## Semana 5: métricas Prometheus e traces OpenTelemetry

Todo roteador de serviço agora expõe `GET /metrics` público com `axum-prometheus`:
contadores de requisições HTTP, status de resposta, requisições pendentes e histograma de duração.
Rótulos de URI usam templates de rota correspondidos; caminhos não correspondidos são agrupados como `unmatched`
em vez de incluir fragmentos de caminho controlados por atacante. Query strings, corpos,
tokens, IDs de tenant e IDs de chunks não são rótulos de métricas nem atributos de span.
O gravador Prometheus de escopo de processo é instalado uma única vez entre instâncias do roteador.
Este serviço autônomo detém esse gravador; embuti-lo em outro host que
já possua um gravador exige integração de gravador compartilhado.

Spans de servidor HTTP aceitam contexto de trace W3C. As fases da aplicação agora usam o
namespace `arkhe.ask.*` e são filhas diretas do span HTTP de método/rota.
O contexto de trace da outbox é persistido e propagado pelo Kafka até os spans de processamento
e ancoragem, conforme descrito na seção de rastreamento durável abaixo.
A instrumentação registra método, rota e status de resposta, excluindo corpos de requisição
e cabeçalhos de autorização.
O filtro padrão de log é `arkhe_ask=info` com saída JSON de tracing. Habilitar log de
depuração amplo de terceiros está fora dos testes de marcadores sensíveis.

Defina `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` como uma URL OTLP HTTP/protobuf incluindo
`/v1/traces` para habilitar exportação de traces. `OTEL_SERVICE_NAME` adota por padrão `arkhe-ask`.
Sem o endpoint, métricas e logging JSON permanecem disponíveis, mas a exportação OTLP
fica desabilitada. `tracing-opentelemetry` faz ponte dos spans para o SDK OpenTelemetry.
O processador em lote do SDK exporta em sua própria thread em segundo plano com o cliente
HTTP bloqueante `reqwest` recomendado; construção do exportador e encerramento do provedor
executam em tarefas bloqueantes, fora do trabalho do reator assíncrono. `Ctrl+C`/`SIGTERM` disparam encerramento
gracioso de HTTP e encerramento/flush do SDK. Filas de exportação e retentativas são delimitadas:
exportação de traces é melhor esforço e não constitui log durável de auditoria. A corretude
da requisição não depende de exportação bem-sucedida após a inicialização.

O Compose adiciona OpenTelemetry Collector 0.135.0 e Prometheus 3.5.0, ambos fixados.
O coletor aceita OTLP/HTTP internamente e envia spans ao seu exportador debug detalhado.
Isso verifica recebimento nos logs; não é um backend durável de traces nem uma
UI de traces Jaeger/Grafana. A UI do Prometheus fornece um explorador local de métricas.
Arquivos de configuração ficam em `ops/jobplan/telemetry/`.

Endpoints locais padrão:
- Ask `/metrics`: `http://127.0.0.1:3000/metrics`
- Explorador Prometheus: `http://127.0.0.1:59095/`
- Coletor OTLP HTTP: `http://127.0.0.1:54318/v1/traces`

A execução de validação usou a porta 56591 do Ask. `ARKHE_JOBPLAN_PROMETHEUS_PORT` e
`ARKHE_JOBPLAN_OTLP_PORT` sobrescrevem as portas de monitoramento. `/metrics` é público para
coleta; implantações de produção devem expô-lo apenas à rede de monitoramento.
O Prometheus coleta `ask:3000/metrics` a cada cinco segundos na rede compose.

PromQL útil:
    sum by (status) (rate(axum_http_requests_total{endpoint="/v1/ask"}[5m]))
    histogram_quantile(0.95, sum by (le) (rate(axum_http_requests_duration_seconds_bucket{endpoint="/v1/ask"}[5m])))

Reproduzir validação real de coleta/exportação:
    ./ops/jobplan/verify-telemetry.ps1 -AskPort 56591 -KeycloakPort 8180

O script obtém um token Keycloak local em memória, envia um trace ID amostrado conhecido,
verifica HTTP 200 e 401 além de `/metrics` não autenticado, aguarda Prometheus `up=1`
e encontra todos os cinco nomes de spans de requisição/pipeline e IDs exatos de pai para esse trace nos logs
do coletor. Não grava tokens e salva `verification-telemetry-compose.json`.
O teste unitário usa um exportador SDK em memória para verificar IDs pai de trace/span e
ausência de marcadores sensíveis de teste em rótulos de métricas e atributos de span.

Última validação:
- Suíte local: 15 aprovados; 14 testes de credenciais/infraestrutura ignorados por padrão.
- Eventos reais de broker: 2 aprovados; pgvector: 8 aprovados; HTTP/JWT/Postgres: 1 aprovado.
- Coletor: recebeu `http.request`, `rag.retrieve`, `rag.generate`, `rag.verify` e
  `proof.enqueue` para o trace ID fornecido; alvo Prometheus `up=1`.
- Imagem construída: `6016edda89300fc7e921b1b4c3153ad9cdd9d6ba18ee5236a86d67441a8cc11e`.
- A geração no compose permanece `EchoProvider`/`InMemoryStore`. Testes Azure, integração global
  PgWormGraph/MMR, RLS/RBAC e recuperação real de parada de broker permanecem
  pendentes. Nenhuma interrupção de broker foi tentada novamente durante este trabalho.
- A stack permanece em execução para que o explorador local do Prometheus possa ser inspecionado.

Referências:
https://opentelemetry.io/docs/collector/
https://docs.rs/opentelemetry-otlp/0.33.1/opentelemetry_otlp/
https://docs.rs/axum-prometheus/0.10.1/axum_prometheus/

## Rastreamento durável e dashboard Grafana provisionado

Os nomes de spans HTTP agora seguem a convenção de nomenclatura de baixa cardinalidade método/rota
(ex.: `POST /v1/ask`); spans customizados de aplicação usam `arkhe.ask.*`. Trata-se de alinhamento de
nomenclatura e tipo de span, não reivindicação de que todo atributo opcional de convenção semântica
seja coletado. Caminhos brutos de URL e conteúdo de query/corpo permanecem excluídos.
Referência: https://opentelemetry.io/docs/specs/semconv/http/http-spans/

O array JSON anterior de cinco nomes era ordenado pelo script de verificação; não era
ordem de execução nem evidência de ordem de chegada. Recuperação, geração,
verificação e enfileiramento executam sequencialmente, mas são spans irmãos diretamente
sob o span HTTP. Topologia pai/filho e sequência de execução são distintas.

A migração 004 persiste metadados W3C `traceparent`/`tracestate` permitidos em uma
coluna da outbox separada do evento imutável de prova. Reenfileirar o mesmo
evento não substitui seu contexto original nem altera compromissos de prova.
O relay restaura esse contexto e inicia `arkhe.ask.proof.publish`, injetando
seu contexto nos cabeçalhos do registro Kafka. Um span de processamento do consumidor extrai
esses cabeçalhos, e `arkhe.ask.proof.anchor` é seu filho. Os spans de consumidor e âncora
permanecem abertos durante o commit da projeção durável/cursor e atualização do espelho
no caminho normal bem-sucedido. O tracing registra tentativas de execução, não prova de que
uma transação foi confirmada; a projeção PostgreSQL permanece autoritativa.
Eventos legados sem trace possuem contexto vazio e iniciam um novo trace.

Topologia esperada:
- `POST /v1/ask` -> `arkhe.ask.rag.retrieve` / `generate` / `verify` / `proof.enqueue`
  (quatro irmãos diretos)
- `proof.enqueue` -> `arkhe.ask.proof.publish` -> `arkhe.ask.proof.consume`
  -> `arkhe.ask.proof.anchor`

Nenhum campo de baggage, token, tenant ou corpo é propagado como metadado de trace.
Contexto W3C é metadado de observabilidade, não autorização nem declaração autenticada
do Kafka. A admissão de eventos continua comparando o payload imutável de prova
contra a outbox confiável. Cabeçalhos de trace inválidos/ausentes não podem autorizar eventos.

O teste ignorado `durable_trace_context_survives_journal_restart_and_kafka` agora
verifica persistência, journal reconstruído, cabeçalhos reais do Kafka e IDs exatos
de span/pai com um exportador SDK. `verify-events.ps1` provisiona dois tópicos de teste
únicos para os casos de transporte e tracing. O script de smoke do coletor
registra a árvore real de spans e valida a mesma cadeia de pais, em vez de
presumir relações causais a partir de uma lista de nomes.

Grafana 11.6.0 está provisionado em:
    http://127.0.0.1:59096/d/arkhe-ask-ops

Ele usa o datasource provisionado `arkhe-prometheus` e oito painéis:
taxa de requisições, taxa HTTP 5xx, HTTP p95, decisões do gate de suporte, uso de conexões
Postgres, locks em espera, deadlocks e saúde da coleta. `arkhe_gate_decisions_total`
conta decisões aceitas/recusadas de suporte a citações; uma decisão aceita de gate
não significa verdade factual nem sucesso subsequente da persistência na outbox.
Os painéis Postgres são proxies USE medidos, não utilização de CPU nem todo erro SQL.
`postgres-exporter 0.17.1` expõe estatísticas do banco mais um medidor customizado de locks em espera.
Produção deve usar uma role dedicada de monitoramento; esta fixture local
reutiliza a conta descartável do banco `jobplan`.

O Grafana é um visualizador anônimo somente leitura em porta publicada em loopback, com
arquivos de datasource/dashboard provisionados em `ops/jobplan/telemetry/grafana/`.
Trata-se de acesso local de demonstração, não de configuração de autenticação voltada à internet.
Nenhuma UI de traces Jaeger/Tempo foi adicionada; a árvore real do coletor é verificada
diretamente pelos IDs exportados e persistida em JSON.

    ./ops/jobplan/verify-telemetry.ps1 -AskPort 56591
    ./ops/jobplan/verify-dashboard.ps1

O último verifica o provisionamento do dashboard e executa cada expressão de painel
contra o Prometheus. Quantis de histograma com tráfego zero podem legitimamente ser `NaN`;
uma consulta de dashboard não é benchmark de latência/carga.

Validação em 2026-10-26:
- 15 testes locais passaram (14 ignorados por padrão).
- Testes reais de eventos Kafka/Postgres: 3 passaram, incluindo continuidade durável de trace
  após reconstrução do journal; veja `verification-kafka.txt`.
- Regressão real de pgvector: 8 passaram; HTTP/JWT/Postgres: 1 passou.
- Smoke real de Keycloak: todos os 7 casos passaram.
- Coletor recebeu 8 spans no trace amostrado da requisição. IDs pai provam quatro
  filhos HTTP mais `enqueue -> publish -> consume -> anchor`. Evidência:
  `verification-telemetry-compose.json`.
- Grafana carregou todos os 8 painéis provisionados; cada PromQL retornou séries medidas,
  incluindo taxa HTTP/p95, contador do gate e medições do exportador de banco.
  Ambos os alvos de coleta Ask e Postgres estavam `up=1`. Evidência: `verification-grafana.json`.
- Imagem atual: `ca0dd88cc6cb78177eb5e9d71ad849af140ddb4f47154da2c8702006c33eb290`.
- Serviços atuais permanecem em execução para inspeção do dashboard. Nenhum teste de parada de broker
  foi repetido. Credenciais Azure, PgWormGraph/MMR global e RBAC/RLS de produção
  permanecem fora dessas validações.

## Evidência autocontida de portfólio e encerramento abrupto de processo

`verification-portfolio.json` embute o JSON completo do dashboard exportado do Grafana,
cada consulta de painel e suas séries observadas, a árvore de spans do coletor com IDs e
o resultado separado de encerramento de processo. Pode ser inspecionado sem acessar
localhost. Trata-se de snapshot de runtime e evidência de teste, não de atestação assinada.

    ./ops/jobplan/export-evidence.ps1
    python ops/jobplan/verify-evidence.py apps/arkhe-ask/verification-portfolio.json

O verificador offline cruza as definições embutidas do dashboard contra
medições de painéis, irmãos HTTP e IDs pai Kafka, além do `traceparent` de recuperação de queda
contra seu span ID pai persistido. Ele verifica consistência, não
autenticidade de um documento JSON arbitrariamente editado.

O novo teste de integração `crash_recovery` inicia seu próprio subprocesso auxiliar.
Esse auxiliar executa o handler HTTP real com provedores de teste e uma outbox PostgreSQL
real, aguarda um commit bem-sucedido e sai com `std::process::exit(73)` antes de
qualquer relay iniciar. Destrutores Rust, runtime Tokio e encerramento do SDK são
ignorados. O processo pai verifica que o processo encerrado deixou uma linha pendente e
que o Kafka ainda tem zero registros. Ele reconstrói o journal, publica em um
tópico real novo do Kafka, consome e persiste uma âncora e verifica:
- o produtor recuperado retém o trace ID original e o span ID `enqueue` persistido
  como pai;
- o cabeçalho Kafka identifica esse span produtor;
- `consume` é filho de `publish` e `anchor` é filho de `consume`.

Isso estende o teste anterior de reconstrução do objeto journal, que não encerrava
um processo do SO. Ainda não testa queda de banco de dados, interrupção de broker,
falha de energia ou exportação garantida dos spans gerados antes da saída do processo.
Apenas o contexto de trace é durável na outbox; exportação de traces continua melhor esforço.

`verify-events.ps1` agora provisiona três tópicos temporários e executa tanto os
três testes de eventos quanto este teste de subprocesso, gravando `verification-kafka.txt` e
`verification-process-crash.json`. Ele exclui os tópicos após sucesso. O auxiliar
encerra apenas a si mesmo; nunca para o Ask, PostgreSQL ou Kafka em execução.

Última execução: 15 testes locais passaram (15 ignorados por padrão), todos os três testes
de eventos em broker real passaram e o teste separado de encerramento abrupto de processo passou.
A exportação da API do dashboard e todas as oito consultas de painel foram revalidadas para o pacote de evidências.
O comportamento de runtime da aplicação e a imagem implantada permaneceram inalterados nesta etapa.

Esclarecimento de nomenclatura: `POST /v1/ask` é o nome recomendado de span HTTP método/rota,
e não uma exceção à convenção de nomenclatura. `http.server.request.duration`
é um nome de métrica. Fases customizadas usam `arkhe.ask.*`. Os estágios são irmãos
sequenciais, não uma cadeia pai-filho de `retrieval -> generation -> verification`.
Referência: https://opentelemetry.io/docs/specs/semconv/http/http-spans/

## Dashboard exercitado com carga local delimitada

`verify-workload.ps1` executa somente após verificar que o contêiner local Ask não possui
configuração de implantação/chave Azure. Realiza um aquecimento, estabelece uma linha de base
coletada de contadores e envia 40 requisições autenticadas e 8 requisições não autorizadas
esperadas com concorrência 4. Registra desfechos do cliente, deltas diretos de contadores HTTP/gate,
taxa positiva de requisições no Prometheus e p95 finito do histograma. Um trace ID de grupo
isola seus 40 eventos aceitos na outbox; todos os 40 precisam ser publicados e ancorados
antes de o script reportar sucesso. Tokens e corpos de resposta não são exportados.

    ./ops/jobplan/verify-workload.ps1
    ./ops/jobplan/export-evidence.ps1
    python ops/jobplan/verify-evidence.py apps/arkhe-ask/verification-portfolio.json

A execução bem-sucedida registrada retornou 40 HTTP 200 e 8 HTTP 401, com zero
status inesperados. Contadores de sucesso HTTP, não autorizado e citação aceita
aumentaram em 40, 8 e 40 respectivamente. As contagens de outbox/publicados/âncoras do grupo
foram 40/40/40. O Prometheus reportou taxa positiva e p95 positivo finito.
`verification-workload.json` e `bounded_workload_validation` embutido contêm
as medições reais e tempos por requisição do cliente.

Isso exercita HTTP local real, autenticação JWT, outbox PostgreSQL e workers Kafka
com `EchoProvider` e `InMemoryStore`. Não é tráfego de produção,
teste de capacidade, teste de saturação ou evidência de SLO. Tempos do cliente incluem o
gerador e a rede; o Prometheus usa janela de 5 minutos que pode incluir outro
tráfego e todos os desfechos HTTP. Um snapshot ocioso anterior `0/NaN` descreve sua
janela, não prova de que o serviço nunca havia recebido tráfego. O leitor de contadores do script
aceita exposição LF e CRLF; os resultados publicados vêm da execução que passou em todas as verificações.

A PromQL do p95 permanece inalterada. O Grafana mapeia valores `NaN`/nulo/ausente para `Sem tráfego`
usando configurações de apresentação de campo; ele não fabrica um valor de latência zero.
O exportador inclui uma demonstração PromQL somente leitura: tanto
`(vector(0)/vector(0)) or vector(0)` quanto `clamp_min(vector(0)/vector(0),0)` retornam `NaN`.
O primeiro une séries por identidade de rótulo, de modo que uma série `NaN` existente prevalece; o
último não substitui `NaN` por um mínimo finito. Essas expressões sintéticas
não inserem amostras nem alteram a consulta de latência do dashboard.

O pacote de evidências agora inclui a carga observada, o mapeamento provisionado de apresentação do p95
e as demonstrações de `NaN`, ao lado do dashboard completo,
árvore de spans e teste de queda de processo. O verificador offline verifica sua consistência.
Nenhum comportamento de runtime Rust mudou nesta etapa de dashboard/carga.

Referências:
https://grafana.com/docs/grafana/latest/visualizations/panels-visualizations/configure-value-mappings/
https://prometheus.io/docs/prometheus/latest/querying/operators/
