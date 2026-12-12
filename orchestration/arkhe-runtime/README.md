# `arkhe-runtime` — Runtime Canônico da AGI

`arkhe-chain/orchestration/arkhe-runtime` é o **único binário de produção canônico** do ecossistema Arkhe para execução governada de ponta a ponta das cinco camadas da AGI:

1. **Cognição (`cognition_bridge`)**: Consome `arkhe-cognition-sdk`, `arkhe-perception`, `arkhe-rag`, `arkhe-metacognition`, `arkhe-world-model`, `arkhe-learning` e `PythonCognitionBridge` via `evaluate_cognitive_proposal_async` (sem acesso a credenciais ou escrita direta no executor).
2. **Verificação Formal (`lean_bridge`)**: Aplica o contrato `AgiVerdictCode` compatível com o núcleo Lean 4 (`safe-core-monorepo/crates/arkhe-agi-lean-bridge`) antes de `Runtime::authorize_protected_work`, operando em modo **fail-closed** (somente `AgiVerdictCode::Ok` avança).
3. **Contenção (`ContainmentGate` + `Gate::decide`)**: Aplica `arkhe-gate::Gate::decide` (via `arkhe-kernel::ContainmentGate`) e políticas assinadas antes de qualquer autorização.
4. **Proveniência (`PgWormGraph` + `arkhe-verify-core`)**: Registra cada etapa (`cognitive-proposal`, `formal-verdict`, `work-authorization` ou `containment-denial`, e `execution-receipt`) como `EvidenceEnvelope` causalmente encadeado, auditável offline via `arkhe_verify_core::pipeline_receipt::verify_agi_pipeline_receipt`.
5. **Execução (`LiveDispatchPipeline`)**: Inicializa `PgDispatchJournal` (fail-closed com kill-switch global) acoplado ao `ExecAdapterCapabilityExecutor` (`AsyncCapabilityExecutor` + `arkhe-exec-adapter`) mantendo todas as credenciais isoladas no host.

## Ilhas legadas fora do caminho canônico

Os pacotes abaixo são mantidos apenas como bibliotecas ou referências legadas e **não** substituem este binário:

- `arkhe/verification/arkhe-proof-release/runtime-reference` (removido/descontinuado)
- `arkhe/arkhe-monorepo` (`packages/arkhe-recurrency-daemon`, `services/safe-core`)
- `quadratic-agi/arkhe/crates/arkhe-core` (`ArkheKernel`, marcado como legado)
- `arkhe-os/crates/arkhe-os-core` / `arkhe-ai-core` (`EchoBackend`, stub legado sem execução de modelo)
