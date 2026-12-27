# `usf-contracts`

Crate Rust canônico para os contratos normativos **F1** da **Universal Systems Foundry (USF v0.1)** no workspace raiz de `rafael-arkhe/arkhe-chain`.

## Escopo F1 implementado

- **Rejeição estrita de campos desconhecidos:** todas as estruturas de contrato utilizam `#[serde(deny_unknown_fields)]` em modo *fail-closed*.
- **Perfil de canonicalização `USF-CANON-1` (`ADR-XCF-010`):**
  - rejeição de BOM UTF-8 e entrada vazia;
  - detecção e rejeição de chaves JSON duplicadas em qualquer nível de aninhamento;
  - rejeição estrita de strings fora de Unicode NFC (sem normalização silenciosa);
  - validação de inteiros no intervalo seguro interoperável JSON `-(2^53 - 1) <= n <= (2^53 - 1)` e rejeição de ponto flutuante em campos sensíveis;
  - serialização canônica JCS (RFC 8785) em UTF-8 e cálculo de digest SHA-256 hexadecimal minúsculo.
- **Contratos centrais F1 e vetores de referência (`FX-001`..`FX-004`):**
  - `ComponentDeclaration` (`FX-001`, UCC-D);
  - `ArtifactDescriptor` (`FX-002`, AC);
  - `PolicyDecision` (`FX-003`, UCC-P);
  - `EvidenceRecord` (`FX-004`, UCC-E).
- **Identidade e catálogo canônico (`ADR-XCF-001`):**
  - formato canônico `usf://<trust-domain>/<principal-type>/<principal-id>`;
  - vínculo obrigatório entre principals `COMPONENT` e `component_id` registrado;
  - catálogo dos 25 laboratórios canônicos da USF.
- **Máquinas de estado (`UCC §7`, `ADR-XCF-002`, `ADR-XCF-005`):**
  - `ComponentLifecycleState` com tabela de transições permitidas;
  - separação entre `ExecutionLifecycleState` e `ExecutionObservationState`, impedindo evidência positiva de conclusão quando a observação estiver em `UNKNOWN`, `RECONCILING` ou `UNRESOLVED`;
  - `MutationOperationState` para durabilidade e idempotência de operações mutáveis.
- **Grafo canônico de dependências (`ADR-XCF-009`):**
  - `DependencyEdge` tipado (`BUILD_DEPENDENCY`, `RUNTIME_DEPENDENCY`, `DEVELOPMENT_DEPENDENCY`, `VERIFICATION_DEPENDENCY`);
  - bloqueio de ciclos em `BUILD_DEPENDENCY` sem referência explícita de perfil de bootstrap.

## Compatibilidade WASM

O crate é puro em Rust (`#![forbid(unsafe_code)]`), sem dependências de sistema operacional ou I/O, preparado para compilação futura em `wasm32-unknown-unknown`.

## Verificação local

```bash
cargo test -p usf-contracts --locked
cargo clippy -p usf-contracts --all-targets --locked -- -D warnings
```
