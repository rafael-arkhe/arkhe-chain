1. **Understand the Goal**: The objective is to implement the "AGI-bughunter", the adversarial autonomous discovery layer for the 119 invariants in Arkhe. This entails structuring a compound agent (`Scout`, `Hypothesizer`, `Falsifier`, `Anchor`) that bridges the invariants, `arkhe-eval` and `WormGraph`, with a focus on *offline verifiable provenance*.
2. **Setup the Crates**: Create the foundational crates needed.
   - I've created `arkhe-eval` with the `verdict` structures to hold criteria and evaluation verdicts.
   - I've created `arkhe-agents` to represent the "swarm" of 119 specialized agents with their traits, representations, and compositions. It handles definitions for `InvariantAgent`, `CompositeAgent`, `Family`, `Tool`, `Severity`, `Poc`, `SubInvariant`, etc.
   - I've created `arkhe-bughunter` to orchestrate this logic (`Scout`, `Hypothesizer`, `Falsifier`, `Anchor` interfaces and structs).
3. **Flesh Out `arkhe-agents`**:
   - `InvariantAgent` trait is already written in `arkhe-agents/src/agent.rs` defining the contract every agent must respect.
   - `AgentOrchestrator` in `arkhe-agents/src/orchestrator.rs` handles agent selection, freshness checks, and composition logic.
   - Examples of agents like `SignatureContextAgent` are in `arkhe-agents/src/agent_impls.rs`.
4. **Flesh Out `arkhe-bughunter`**:
   - Implemented the interfaces for the compound agent: `Scout`, `Hypothesizer`, `Falsifier`, `Anchor` in `arkhe-bughunter/src/core.rs`.
5. **Verify the implementation**:
   - The workspace builds cleanly (`cargo check --workspace` and `cargo test --workspace` pass).
   - Clippy has no warnings.
6. **Pre-commit**: Complete standard pre-commit steps by ensuring testing, verifications, code reviews and reflections are performed (`test_script.sh` covers formatting, linting, and testing).
7. **Submit Changes**: Wrap everything in a Git commit and push it up.
