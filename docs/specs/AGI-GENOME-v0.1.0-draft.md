# Arkhe — Genoma da AGI (`v0.1.0-draft`)

**Status:** `BLUEPRINT / DRAFT / NOT_FROZEN`  
**Empirical AGI status:** **`NOT_DEMONSTRATED`** ([INVARIANTS.md](file:///d:/arkhe/INVARIANTS.md))  
**Biological efficacy status:** **`NOT_DEMONSTRATED`** ([genomic-eval-v0.1.0.md](file:///d:/arkhe/docs/specs/genomic-eval-v0.1.0.md))

> **Definição operacional:** Aqui, "genoma da AGI" **não** é uma alegação de AGI pronta nem DNA biológico. É o **mapa arquitetural mínimo, versionado e falsificável** dos módulos ("genes") que compõem o Arkhe, seus invariantes, suas fronteiras de autoridade e o status real de cada peça em disco.

---

## 1. Os 7 Cromossomos (camadas reais do repositório)

| # | Cromossomo | Módulos reais (`d:\arkhe`) | Invariantes-chave | Status atual |
|---|---|---|---|---|
| **C1** | **Constituição e Autoridade** | `kernel/arkhe-core` (`worker.rs`, `review.rs`, `evidence.rs`), `kernel/arkhe-kernel` (`ContainmentGate::authorize_routed_admitted`) | `I01` Agent ≠ Authority, `I02` Fail-closed, `I12` Root protection, `I21` No self-promotion | `IMPLEMENTED / TESTED` |
| **C2** | **Memória e Proveniência** | `cognition/arkhe-cognition-sdk` (`EvidenceReader`, `HostAdmission`), `evidence/arkhe-wormgraph`, `evidence/arkhe-memory`, `storage/sql` | `I03` Identity binding, `I06` Evidence integrity, `AGI-MEM-01..06` | `IMPLEMENTED / TESTED` (escopo local) |
| **C3** | **Cognição Substituível (Multi-Modelo)** | `cognition/arkhe-cognition-sdk/src/model.rs` (`WeightPin`, `ModelProvider`, `ProposalSignal`, `aggregate_consensus`), `integration/arkhe-ollama`, `integration/arkhe-bugbounty`, `cognition/arkhe-rag` | `I01`, `I14` Scoped capability, `I20` Independent evaluation, anti-echo (`model_family`) | `IMPLEMENTED / TESTED` (`ef7681b3`); adapters remotos pendentes |
| **C4** | **Imunidade Epistêmica (Oráculos & Degeneração)** | `model.rs` (`EvaluatorRole`, `OracleVerdict`, `evaluate_dual_oracles`), `genomic_eval/degeneracy.rs`, `genomic_eval/features.rs`, `genomic_eval/evaluator.rs`, `genomic_eval/config.rs` | `GEN-I1`–`GEN-I7`, `I10` Unknown ≠ Success, `I16` Telemetry ≠ Proof | `IMPLEMENTED / TESTED` (`3ffb23b6`, `0da85546`, `628001ce`, `b99e5906`) |
| **C5** | **Governança e Roteamento Humano** | `governance/arkhe-governance`, `integration/arkhe-bugbounty/src/review.rs`, `review/votes.rs`, `tests/consensus_gate.rs` | `I04` Context binding, `I17` Identifiable mandate, `HumanReviewEvidence` | `IMPLEMENTED / TESTED` |
| **C6** | **Aprendizagem, Planejamento e Auto-modificação** | `agi-brain/`, `agi-coder/`, `agi-n1/`, `cognition/arkhe-learning`, `cognition/arkhe-agent`, `cognition/arkhe-metacognition` | `AGI-LEARN-01..06`, `AGI-PLAN-01..07`, `AGI-RSI-01..07` | `PROTOTYPE / NOT_DEMONSTRATED` (para `AGI-DEF-01`) |
| **C7** | **Avaliação Externa e Reprodutibilidade** | `eval/` (atualmente stub), `verification/`, `cognition/arkhe-runtime/experiments/route_c_holdout_220_*` | `AGI-EVAL-01..06`, `I20`, `I22` Falsifiable viability | `PARTIAL / NOT_HOMOLOGATED` |

---

## 2. Regras de Replicação e Mutação (governança de evolução)

Um "organismo" Arkhe só pode evoluir (trocar modelo, política, limiar ou código) se passar por este ciclo:

```mermaid
flowchart LR
    M["Mutação proposta (novo modelo / patch / política)"] --> P["Pinning (WeightPin / config_digest BLAKE3)"]
    P --> S["Triagem determinística (Degeneracy + Features + Bounds)"]
    S --> O["2+ Oráculos HeldOut distintos (evaluate_dual_oracles)"]
    O -->|"AutoReject / Falha"| D["Descartado + registrado no WormGraph"]
    O -->|"ReviewRequired (Disagreement / RemoteSnapshot)"| H["HumanReviewEvidence atestada"]
    O -->|"AutoAccept (somente se política aprovar)"| G["ContainmentGate::authorize_routed_admitted"]
    H --> G
    G --> E["Promoção reversível + EffectLedger"]
```

Regras duras (não negociáveis):
1. **Nenhum gene escreve no próprio critério de seleção (`I01`, `I12`, `GEN-I3`).**
2. **Nenhuma mutação é promovida com um único avaliador escalar (`GEN-I1`, `GEN-I2`).**
3. **Toda queda de complexidade ou padrão repetitivo falha fechado antes do oracle (`GEN-I6`).**
4. **Todo parâmetro de qualidade/parada é pré-registrado e verificado por digest (`GEN-I4`, `config.rs`).**
5. **Provedores remotos (`WeightPin::RemoteSnapshot`) nunca se auto-aprovam em política conservadora.**

---

## 3. O que falta para sair de `DRAFT` (lacunas reais abertas)

1. **Adapters reais multi-provedor** sob `ModelProvider` (Google, OpenAI, Anthropic, DeepSeek, Qwen, xAI) com chaves/egress isolados fora da cognição.
2. **Dois oráculos *held-out* reais em `eval/`** (hoje `eval/` é stub e `route_c_holdout_220` usa apenas 1 scorer, `SimulatedBody`).
3. **Assinatura de execução + persistência de amostras brutas** nos experimentos (`route_c_holdout_220_audit.json` ainda aponta `Var(I)` não reconstruível e log não assinado).
4. **Bridge/CLI mínima** conectando runners Python externos (`screen_judge.py` / `guards4.py`) ao pipeline Rust `genomic_eval::evaluator`.
5. **Evidência empírica pré-registrada** para `AGI-DEF-01` (generalização OOD, transferência, retenção pós-restart sob orçamento comparável) — hoje **`NOT_DEMONSTRATED`**.
