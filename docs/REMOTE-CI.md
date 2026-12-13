# Execução remota — 2026-10-17

**PASS: o workflow dedicado do ambiente AGI foi concluído com sucesso no GitHub Actions.**

- Repositório: `rafael-arkhe/arkhe-os`
- Origem: `environments/agi`, branch `ci/agi-environment-execution`
- Commit testado: `241c96e9e915572367ab83143e2aecdd905b6816`
- [Execução bem-sucedida 39054969626](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39054969626)
- [Metadados de execução do provedor](evidence/remote-ci/39054969626/run.json)
- [Verificação local de evidências](evidence/remote-ci/39054969626/verification.json)

| Job | Resultado observado | Registro baixado |
|---|---|---|
| `kernel-and-contracts` | PASS: 10 portões; arquitetura, seis testes de regressão de prontidão, fronteiras estáticas, vetores nativos, formatação, Cargo check/test, Nextest e cognição com seis módulos | [Kernel](evidence/remote-ci/39054969626/execution-kernel-and-contracts-1/RESULTS.md) |
| `surfaces-and-wasm` | PASS: cinco portões; instalação travada, WASM, adaptador TypeScript, todos os quatro pacotes Node (seis testes), ambos os builds Angular | [Surfaces](evidence/remote-ci/39054969626/execution-surfaces-and-wasm-1/RESULTS.md) |
| `persistent-runtime` | PASS: dois portões; oito migrações, 13 casos de segurança SQL, 16 testes Nextest com zero ignorados, conformidade HTTP e pilha Docker Compose completa | [Runtime](evidence/remote-ci/39054969626/execution-persistent-runtime-1/RESULTS.md) |

Todos os 17 portões registrados encerraram com código zero. Os registros dos três jobs possuem
uma única identidade idêntica de código-fonte ativo, inalterada durante toda a execução,
correspondendo às fontes locais ativas. Cada SHA-256 de log baixado foi verificado. Os IDs de
execução do GitHub e os IDs de commit testados foram conferidos contra cada registro. Os hashes
dos ZIPs de artefatos são preservados em `run.json`. A execução de linha de base do Nextest ignora
intencionalmente dois casos SQL; a execução com PostgreSQL habilitado executa 16 testes, sem
nenhum ignorado. A regeneração independente em Python e a verificação nativa em Rust confirmam
todos os 17 vetores `WorkIntent`/`WER` `AKG-CBOR-v1`.

O job Docker verifica `PING` no Redis, saúde/métricas operacionais MCP, coleta real do
Prometheus e o proxy autenticado de datasource do Grafana. Ele verifica persistência atômica
de objeto/envelope, replay exato, pais causais, durabilidade após reinício da aplicação e do
banco de dados, e comportamento fail-closed durante uma indisponibilidade real de banco de dados.
A superfície HTTP operacional MCP não possui autoridade de verificação; o adaptador stdio
separado é exercitado com seu verificador WASM real.

## Falhas retidas e corrigidas

| Execução | Falha real | Correção |
|---|---|---|
| [39046766768](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39046766768) | Prontidão HTTP abortada com `ConnectionResetError` após reinício da aplicação | Tentativas limitadas para erros de transporte GET de prontidão; falha persistente e status não saudável continuam falhando; escritas da aplicação não são reexecutadas |
| [39048798203](https://github.com/rafael-arkhe/arkhe-os/actions/runs/39048798203) | Conexão de migração reiniciada enquanto a inicialização do PostgreSQL trocava de servidor | Sondar TCP em vez do servidor temporário apenas-Unix de inicialização; o Compose aguarda a saúde do PostgreSQL antes de iniciar o runtime |

Ambos os registros com falha e os metadados dos artefatos são preservados em `evidence/remote-ci`.
Seis testes de regressão em Python stdlib cobrem falhas limitadas e recuperação. Um novo
contêiner PostgreSQL também foi testado localmente: a prontidão TCP foi seguida por uma
consulta TCP bem-sucedida. A pilha completa atualizada passou localmente com Podman antes
desta execução bem-sucedida em Docker/GitHub. O Nextest 0.9.148 é instalado a partir de seu
binário upstream fixado com SHA-256 fixo, evitando recompilação repetida da ferramenta.

## Escopo

O workspace existente do `arkhe-os` e seus workflows foram preservados. O workspace AGI
fica isolado em `environments/agi`; seu workflow raiz é `.github/workflows/agi-environment.yml`.
No `arkhe-chain`, `.github/workflows/ci.yml` agora inclui jobs modulares de integração de banco
de dados e mensageria (`postgres-wormgraph-runtime` contra `postgres:16`, `ask-postgres-kafka`
contra `pgvector/pgvector:pg16` e `apache/kafka:3.9.1`, e `persistent-runtime` com escopo em
`arkhe-runtime`, `arkhe-bugbounty` e `arkhe-sql`), e `.github/workflows/formal.yml` executa
ativamente `tlapm` fixado (133 obrigações em `DetInferProof.tla`), TLC (`DetInferMC.tla`)
e validação sintática SANY em `formal/spec/{admit,decide,resume}.tla` em push, pull request
e disparo manual. O registro histórico da execução AGI de 2026-10-17 acima é preservado como
checkpoint anterior (quando o `formal.yml` herdado falhou antes de criar jobs).

`C2PA-001` foi promovido para `READY` com `COSE_Sign1` C2PA padrão nativo em Rust
(`ES256`/`EdDSA`) e validação offline de cadeia de certificados X.509 (`c2pa-cose-sign1-x509-v1`)
exposta em `arkhe-verify-core`, `arkhe-verify-wasm`, `arkhe-verify-cli` e
`integrations/verify-mcp`, imposta por `verification/scripts/verify-vectors.py`.
Publicação OCI sem chave com Cosign e verificação offline pós-publicação de pacotes Rekor
estão integradas em `.github/workflows/arkhe-verify-release.yml` (preservando zero checkout
em `sign-and-attest-release`), e a renderização parametrizada fail-closed de `ClusterImagePolicy`
junto com portões de admissão efêmeros `kind` do Sigstore Policy Controller estão integrados
em `.github/workflows/multicloud-validate.yml`. Provisionamento de cluster em nuvem ativo,
sincronização Argo CD, custódia HSM em hardware, B.0.2 e a arquitetura distribuída permanecem
fora de escopo / não congelados. Validade factual de modelo e AGI não são demonstradas por
estes testes. A [execução local anterior](EXECUTION.md) permanece como registro histórico separado.
