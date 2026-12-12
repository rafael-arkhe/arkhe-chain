1. **Entender o objetivo**: O objetivo é implementar o "AGI-bughunter", a camada autônoma adversarial de descoberta para os 119 invariantes no Arkhe. Isso envolve estruturar um agente composto (`Scout`, `Hypothesizer`, `Falsifier`, `Anchor`) que conecta os invariantes, o `arkhe-eval` e o `WormGraph`, com foco em *proveniência verificável offline*.
2. **Configurar os crates**: Criar os crates fundamentais necessários.
   - Criado `arkhe-eval` com as estruturas de `verdict` para armazenar critérios e vereditos de avaliação.
   - Criado `arkhe-agents` para representar o enxame ("swarm") de 119 agentes especializados com seus traits, representações e composições. Ele trata definições de `InvariantAgent`, `CompositeAgent`, `Family`, `Tool`, `Severity`, `Poc`, `SubInvariant`, etc.
   - Criado `arkhe-bughunter` para orquestrar essa lógica (interfaces e structs `Scout`, `Hypothesizer`, `Falsifier`, `Anchor`).
3. **Detalhar `arkhe-agents`**:
   - O trait `InvariantAgent` já está escrito em `arkhe-agents/src/agent.rs`, definindo o contrato que todo agente deve respeitar.
   - O `AgentOrchestrator` em `arkhe-agents/src/orchestrator.rs` gerencia seleção de agentes, verificações de frescor e lógica de composição.
   - Exemplos de agentes como `SignatureContextAgent` estão em `arkhe-agents/src/agent_impls.rs`.
4. **Detalhar `arkhe-bughunter`**:
   - Implementadas as interfaces do agente composto: `Scout`, `Hypothesizer`, `Falsifier`, `Anchor` em `arkhe-bughunter/src/core.rs`.
5. **Verificar a implementação**:
   - O workspace compila sem erros (`cargo check --workspace` e `cargo test --workspace` passam).
   - O Clippy não emite avisos.
6. **Pré-commit**: Concluir as etapas padrão de pré-commit garantindo que testes, verificações, revisões de código e validações sejam executados (`test_script.sh` cobre formatação, lint e testes).
7. **Enviar alterações**: Empacotar tudo em um commit Git e enviar para o repositório remoto.
