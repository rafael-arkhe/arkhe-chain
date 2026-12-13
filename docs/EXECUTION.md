# Registro de execução — 2026-10-17

Todos os resultados abaixo foram executados localmente. O livro-razão reproduzível de comandos é
[RESULTS](evidence/2026-10-17-execution/RESULTS.md), com tentativas estruturadas em
[results.json](evidence/2026-10-17-execution/results.json). Os logs incluem saída real
de processo; cada tentativa registra horário UTC, código de saída, duração, hashes de arquivos-fonte
e SHA-256 do log. Falhas anteriores permanecem visíveis.

| Portão | Resultado observado |
|---|---|
| Arquitetura | PASS: 19 crates Rust, quatro pacotes Node editáveis, oito migrações imutáveis |
| Cargo check/test/fmt | PASS com workspace raiz travado |
| Baseline Nextest | PASS: 12 testes, dois testes SQL ignorados conforme configurado |
| Nextest com PostgreSQL habilitado | PASS: 16 testes, zero ignorados |
| ContainmentGate | PASS: rejeição por evidência WER ausente, `EmergencyStop` e `PolicyDenied` |
| Integridade WER | PASS: todos os campos não assinados e ordem de referências vinculados ao digest |
| Instalação congelada Node / testes recursivos | PASS: todos os quatro pacotes executados, seis testes aprovados |
| Builds de apps Angular / WASM / adaptador TypeScript | PASS; bundle inicial do melodic possui aviso não bloqueante de orçamento |
| Conformidade de cognição | PASS: seis módulos reais mais verificações de fronteira de dependências/assinatura |
| Vetores WorkIntent/WER | PASS: 17 vetores regenerados independentemente em stdlib Python verificados em Rust |
| Vetores de artefato / MMR | PASS: contrato nativo READY e provas MMR; status de candidato preservado |
| Migrações SQL/segurança | PASS: oito migrações `arkhe-sql`, 13 portões SQL, auditorias de checksum/RLS/append-only |
| Build e implantação completos via Compose | PASS via `podman-compose` na conexão `arkhe-runtime` |
| Redis / saúde MCP / Prometheus / Grafana | PASS: PONG, métricas, scrape real `up=1`, consulta autenticada via proxy de datasource |
| WormGraph ativo | PASS: persistência atômica, replay exato, pais causais, durabilidade após reinício e rejeição sob queda real do banco |

A implantação Compose utiliza PostgreSQL 16, Redis 7, runtime Rust não root,
saúde/métricas MCP, Prometheus e Grafana. O volume nomeado existente do PostgreSQL
foi mantido. O serviço de saúde é apenas operacional; o adaptador MCP de verificação separado
foi testado através do protocolo stdio real e WASM.

Duas falhas de invocação do Compose foram corrigidas antes da adoção: argumentos globais de conexão
foram mal posicionados pelo provedor, e depois o `podman-compose 1.5` classificou
caminhos com letra de unidade Windows como URLs Git. O wrapper local corrige apenas esse
classificador em seu próprio processo. A primeira verificação de regeneração de vetores também detectou
formatação CRLF; a normalização para LF restaurou a regeneração exata sem alterar
nenhum dado de vetor, hash ou status `READY`.

Os digests de objeto WI/WER usam `AKG-CBOR-v1` com domínios de objeto separados. Protocolos existentes
`v0-REF` de `operation_id` e referência de autorização são fronteiras de referência separadas.
`C2PA-001` permanece `CANDIDATE`. Publicação Cosign, política Kubernetes e conformidade de produção
não foram executadas nem aprovadas. CI remoto, congelamento normativo, validade factual de modelos e AGI
não são reivindicados por esta evidência local. Paybox empacotado e snapshots históricos permanecem fora do escopo ativo de testes.

Ciclo de vida e reprodução: [LIVE-RUNTIME](LIVE-RUNTIME.md).
O relatório anterior somente de artefatos é mantido em
`archive/workspace-manifests/environment.EXECUTION.md`.

Execução remota subsequente é registrada separadamente em [REMOTE-CI](REMOTE-CI.md).
