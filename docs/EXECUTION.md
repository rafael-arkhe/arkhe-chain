# Registro de execução — 2026-10-17

Todos os resultados abaixo foram executados localmente. O registro reproduzível de comandos é
[RESULTS](evidence/2026-10-17-execution/RESULTS.md), com tentativas estruturadas em
[results.json](evidence/2026-10-17-execution/results.json). Os logs incluem a saída real
de processo; cada tentativa registra horário UTC, código de saída, duração, hashes de
arquivos-fonte e SHA-256 do log. Falhas anteriores permanecem visíveis.

| Portão | Resultado observado |
|---|---|
| Arquitetura | PASS: 19 crates Rust, quatro pacotes Node editáveis, oito migrações imutáveis |
| Cargo check/test/fmt | PASS com workspace raiz travado (`--locked`) |
| Nextest linha de base | PASS: 12 testes, dois testes SQL ignorados conforme configurado |
| Nextest com PostgreSQL | PASS: 16 testes, zero ignorados |
| ContainmentGate | PASS: rejeição de evidência WER ausente, `EmergencyStop` e `PolicyDenied` |
| Integridade do WER | PASS: todos os campos não assinados e a ordem de referências vinculados ao digest |
| Instalação travada Node / testes recursivos | PASS: todos os quatro pacotes executados, seis testes aprovados |
| Builds de apps Angular / WASM / adaptador TypeScript | PASS; o bundle inicial do melodic apresenta aviso não bloqueante de orçamento |
| Conformidade de cognição | PASS: seis módulos reais além de verificações de fronteira de dependência/assinatura |
| Vetores WorkIntent/WER | PASS: 17 vetores regenerados de forma independente com stdlib Python verificados em Rust |
| Vetores de artefatos / MMR | PASS: contrato nativo `READY` e provas MMR; status candidato preservado |
| Migrações/segurança SQL | PASS: oito migrações `arkhe-sql`, 13 portões SQL, auditorias de checksum/RLS/somente-acréscimo |
| Build e implantação completos via Compose | PASS via `podman-compose` na conexão `arkhe-runtime` |
| Redis / saúde MCP / Prometheus / Grafana | PASS: `PONG`, métricas, coleta real `up=1`, consulta autenticada via proxy de datasource |
| WormGraph ativo | PASS: persistência atômica, replay exato, pais causais, durabilidade após reinício e rejeição sob indisponibilidade real de banco |

A implantação Compose usa PostgreSQL 16, Redis 7, o runtime Rust não-root,
saúde/métricas MCP, Prometheus e Grafana. O volume nomeado existente do PostgreSQL
foi mantido. O serviço de saúde é apenas operacional; o adaptador MCP de verificação
separado foi testado por meio do protocolo stdio real e WASM.

Duas falhas de invocação do Compose foram corrigidas antes da adoção: argumentos globais
de conexão eram posicionados incorretamente pelo provedor e, em seguida, o `podman-compose` 1.5
classificou caminhos com letra de unidade do Windows como URLs Git. O wrapper local corrige
apenas esse classificador em seu próprio processo. A primeira verificação de regeneração de
vetores também detectou formatação CRLF; a normalização para LF restaurou a regeneração exata
sem alterar nenhum dado de vetor, hash ou status `READY`.

Os digests de objeto WI/WER usam `AKG-CBOR-v1` com domínios de objeto separados. Os protocolos
existentes `operation_id` e de referência de autorização `v0-REF` são fronteiras de referência
separadas. `C2PA-001` permanece `CANDIDATE`. Publicação Cosign, política Kubernetes e
conformidade de produção não foram executadas nem aprovadas. CI remoto, congelamento normativo,
validade factual de modelo e AGI não são reivindicados por esta evidência local.
Paybox empacotado e snapshots históricos permanecem fora do escopo ativo de testes.

Ciclo de vida e reprodução: [LIVE-RUNTIME](LIVE-RUNTIME.md).
O antigo relatório apenas de artefatos é mantido em
`archive/workspace-manifests/environment.EXECUTION.md`.

A execução remota subsequente é registrada separadamente em [REMOTE-CI](REMOTE-CI.md).
