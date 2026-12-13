# Execução remota — 2026-10-17

**PASS: o workflow dedicado do ambiente AGI foi concluído com sucesso no GitHub Actions.**

- Repositório: `rafael-arkhe/arkhe-os`
- Origem: `environments/agi`, branch `ci/agi-environment-execution`
- Commit testado: `241c96e9e915572367ab83143e2aecdd905b6816`
- [Execução bem-sucedida 39054969626](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39054969626)
- [Metadados de execução do provedor](evidence/remote-ci/39054969626/run.json)
- [Verificação local de evidências](evidence/remote-ci/39054969626/verification.json)

| Job | Resultado observado | Livro-razão baixado |
|---|---|---|
| `kernel-and-contracts` | PASS: 10 portões; arquitetura, seis testes de regressão de prontidão, fronteiras estáticas, vetores nativos, formatação, Cargo check/test, Nextest e cognição de seis módulos | [Kernel](evidence/remote-ci/39054969626/execution-kernel-and-contracts-1/RESULTS.md) |
| `surfaces-and-wasm` | PASS: cinco portões; instalação congelada, WASM, adaptador TypeScript, todos os quatro pacotes Node (seis testes), ambos os builds Angular | [Superfícies](evidence/remote-ci/39054969626/execution-surfaces-and-wasm-1/RESULTS.md) |
| `persistent-runtime` | PASS: dois portões; oito migrações, 13 casos de segurança SQL, 16 testes Nextest com zero ignorados, conformidade HTTP e pilha completa Docker Compose | [Runtime](evidence/remote-ci/39054969626/execution-persistent-runtime-1/RESULTS.md) |

Todos os 17 portões registrados saíram com código zero. Os três livros-razão de job possuem uma identidade
idêntica de código-fonte ativo, inalterada durante toda a execução, coincidindo com os fontes locais ativos.
Cada SHA-256 de log baixado foi verificado. IDs de execução do GitHub e IDs de commit testados
foram conferidos contra cada livro-razão. Hashes ZIP dos artefatos são mantidos em `run.json`.
A execução base do Nextest ignora intencionalmente dois casos SQL; a execução com PostgreSQL habilitado
executa 16 testes, sem nenhum ignorado. A regeneração independente em Python e a verificação nativa em Rust
confirmam todos os 17 vetores `WorkIntent`/`WER` `AKG-CBOR-v1`.

O job Docker verifica `PING` do Redis, saúde/métricas operacionais MCP, coleta real do
Prometheus e o proxy autenticado de datasource do Grafana. Verifica persistência atômica de
objetos/envelopes, replay exato, pais causais, durabilidade após reinício da aplicação e do banco de dados,
e comportamento fail-closed durante uma queda real do banco. A superfície HTTP operacional MCP não possui
autoridade de verificação; o adaptador stdio separado é exercitado com seu verificador WASM real.

## Falhas retidas e corrigidas

| Execução | Falha real | Correção |
|---|---|---|
| [39046766768](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39046766768) | Prontidão HTTP abortou com `ConnectionResetError` após reinício da aplicação | Retentativas limitadas para erros de transporte em GET de prontidão; falha persistente e status não saudável continuam falhando; escritas da aplicação não são repetidas |
| [39048798203](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39048798203) | Conexão de migração reiniciada enquanto a inicialização do PostgreSQL trocava servidores | Sondar TCP em vez do servidor temporário de inicialização somente Unix; Compose aguarda saúde do PostgreSQL antes de iniciar o runtime |

Ambos os livros-razão com falha e metadados de artefatos são preservados em `evidence/remote-ci`.
Seis testes de regressão em stdlib Python cobrem falhas limitadas e recuperação. Um novo
contêiner PostgreSQL também foi testado localmente: a prontidão TCP foi seguida por uma consulta TCP bem-sucedida.
A pilha completa atualizada passou localmente com Podman antes desta execução bem-sucedida em Docker/GitHub.
O `Nextest 0.9.148` é instalado a partir de seu binário upstream fixado com SHA-256 constante, evitando recompilações repetidas da ferramenta.

## Escopo

O workspace `arkhe-os` existente e seus workflows foram preservados. O workspace AGI
é isolado em `environments/agi`; seu workflow raiz é `.github/workflows/agi-environment.yml`.
Em `arkhe-chain`, `.github/workflows/ci.yml` agora inclui jobs modulares de integração de banco de dados e
mensageria (`postgres-wormgraph-runtime` contra `postgres:16`, `ask-postgres-kafka` contra `pgvector/pgvector:pg16` e
`apache/kafka:3.9.1`, e `persistent-runtime` restrito a `arkhe-runtime`, `arkhe-bugbounty` e `arkhe-sql`),
e `.github/workflows/formal.yml` executa ativamente `tlapm` fixado (133 obrigações em `DetInferProof.tla`),
TLC (`DetInferMC.tla`) e validação sintática SANY em `formal/spec/{admit,decide,resume}.tla` em push,
pull request e despacho manual. O registro histórico da execução AGI de 2026-10-17 acima é preservado
como checkpoint anterior (quando o `formal.yml` herdado falhava antes de criar jobs).

`C2PA-001` foi promovido a `READY` com validação nativa em Rust padrão C2PA `COSE_Sign1`
(ES256/EdDSA) e cadeia de certificados X.509 offline (`c2pa-cose-sign1-x509-v1`)
exposta em `arkhe-verify-core`, `arkhe-verify-wasm`, `arkhe-verify-cli` e
`integrations/verify-mcp`, imposta por `verification/scripts/verify-vectors.py`.
Publicação OCI keyless via Cosign e verificação offline pós-publicação de bundle Rekor
estão conectadas em `.github/workflows/arkhe-verify-release.yml` (preservando zero checkout
em `sign-and-attest-release`), e renderização parametrizada fail-closed de `ClusterImagePolicy`
mais portões efêmeros de admissão `kind` Sigstore Policy Controller estão conectados
em `.github/workflows/multicloud-validate.yml`. Provisionamento de cluster em nuvem ativo,
sincronização Argo CD, custódia em HSM de hardware, B.0.2 e a arquitetura distribuída permanecem
fora de escopo / não congelados. Validade factual de modelos e AGI não são demonstradas por
estes testes. A [execução local anterior](EXECUTION.md) permanece um registro histórico separado.
