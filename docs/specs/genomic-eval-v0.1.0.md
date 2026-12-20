# `GenomicEvaluationContract` (`v0.1.0-draft`)

**Status:** `SPECIFICATION / DRAFT / NOT_FROZEN / NOT_IMPLEMENTED`  
**Scope:** Governança epistêmica *in silico* para loops de design de sequências de DNA (ex.: referência externa `WeiminWu2000/Genome_JEPA`).  
**Biological efficacy status:** **`NOT_DEMONSTRATED`** *(nenhuma validação wet-lab / MPRA vinculada)*  
**Empirical AGI status:** **`NOT_DEMONSTRATED`**

> **Nota de lastro no repositório:** Este contrato **reutiliza os tipos reais** já existentes em `d:\arkhe`: `WeightPin`, `EvaluatorRole`, `OracleVerdict`, `ConsensusPolicy` e `evaluate_dual_oracles` ([model.rs](file:///d:/arkhe/cognition/arkhe-cognition-sdk/src/model.rs)), `WorkerExecutionRecord` ([worker.rs](file:///d:/arkhe/kernel/arkhe-core/src/worker.rs)), `ReviewDecision` ([review.rs](file:///d:/arkhe/kernel/arkhe-core/src/review.rs)), `EvidenceEnvelope` / `HostAdmission` ([lib.rs](file:///d:/arkhe/cognition/arkhe-cognition-sdk/src/lib.rs)) e `ContainmentGate::authorize_routed_admitted` ([lib.rs](file:///d:/arkhe/kernel/arkhe-kernel/src/lib.rs)). Os scripts Python `screen_judge.py` e `guards4.py` pertencem ao repositório externo `Genome_JEPA` e **não** estão presentes em `d:\arkhe`.

> **Aviso epistêmico (`I05`, `I16`, `I19`):** Passar este contrato **não prova função biológica** e um detector de degeneração captura **apenas** as classes de falha que ele mede (ex.: repetição anormal de k-mer) — nunca todo *reward hacking* possível.

---

## 1. Invariantes do Contrato (`GEN-I1`–`GEN-I7`)

| ID | Regra | Mapeamento no Arkhe | Enforcement |
|---|---|---|---|
| `GEN-I1` | **Pre-registered protocol:** hashes do gerador, splits, oracles *held-out*, thresholds e regra de parada são congelados antes do loop. | `AGI-EVAL-01`, `I03` | `protocol_manifest_digest` fixo em todas as linhas/recibos |
| `GEN-I2` | **Calibrated disagreement overrides score:** oráculos **MUST** projetar scores em espaço calibrado comum (*percentile rank*, *z-score* ou booleano `supports_candidate`). Comparação bruta `\|s1 - s2\|` entre escalas diferentes é **proibida**. Qualquer divergência material entre dois oráculos `HeldOut` de famílias indutivas distintas escala para `ReviewRequired`. | `I02`, `I20`, `ReviewReason::Disagreement` | `evaluate_dual_oracles` ([model.rs](file:///d:/arkhe/cognition/arkhe-cognition-sdk/src/model.rs)) |
| `GEN-I3` | **In-loop ≠ Held-out:** nenhum avaliador usado para geração, seleção ou gradiente conta no quórum de aprovação. | `I01`, `I20` | `EvaluatorRole::InLoop` ignorado no quórum |
| `GEN-I4` | **No post-hoc rounding / selection:** o round reportado é o maior round onde **todas** as seeds passam todos os guards; escolha posterior invalida o veredicto. | `AGI-EVAL-01`, `AGI-EVAL-04` | Veredicto `INVALID` se `selected_round > max_passing_round` |
| `GEN-I5` | **Statistical power gate:** comparações com `seeds < minimum_seeds` ou efeito abaixo de `minimum_detectable_effect` (ou IC cruzando zero) **MUST** retornar `INCONCLUSIVE`, nunca "melhoria comprovada". | `AGI-EVAL-06`, `I10` | `ProtocolEvaluator` emite `INCONCLUSIVE` |
| `GEN-I6` | **Degeneracy check fail-closed (`O(n)` + `CountMode`):** detector opera em tempo linear sobre janela deslizante (`BTreeMap`/`HashMap`), explicita `CountMode` (`TotalOverlapping`, `NonOverlapping` ou `TandemRepeat`) e rejeita `count >= max_count` ou `degeneration_detected == None` independentemente do score. | `I02`, `I10`, `I16` | `DegeneracyDetector` (`genomic_eval/degeneracy.rs`) + `evaluate_dual_oracles` |
| `GEN-I7` | **Contamination check explicit:** sobreposição *k-mer* contra corpus de treino deve ser medida ou explicitamente marcada como `NOT_RUN` (valores não auditados permanecem `null`, nunca presumidos como aprovados). | `AGI-EVAL-02`, `I16`, `I19` | Campo `contamination_check` no recibo |

---

## 2. Esquema do `GenomicEvaluationReceipt` (`v0.1.0`)

Artefato canônico, append-only e imutável (hash BLAKE3/SHA-256 sobre JSON canônico, sem floats não finitos). Cada recibo referencia seus pais causais via `EvidenceEnvelope::causal_parents`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "arkhe://specs/genomic-eval-receipt/v0.1.0",
  "title": "GenomicEvaluationReceipt",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema_version",
    "evaluation_id",
    "protocol_manifest_digest",
    "generator",
    "data_provenance",
    "round_index",
    "batch_digest",
    "in_loop_metrics",
    "held_out_oracles",
    "degeneration_check",
    "statistical_summary",
    "review_decision",
    "status",
    "causal_parents"
  ],
  "properties": {
    "schema_version": { "const": "0.1.0" },
    "evaluation_id": { "type": "string", "minLength": 1 },
    "protocol_manifest_digest": { "$ref": "#/$defs/digest32" },
    "generator": {
      "type": "object",
      "additionalProperties": false,
      "required": ["model_id", "weight_pin", "seed", "compute_cost_units"],
      "properties": {
        "model_id": { "type": "string", "minLength": 1 },
        "weight_pin": { "$ref": "#/$defs/weight_pin" },
        "seed": { "type": "integer", "minimum": 0 },
        "compute_cost_units": { "type": "number", "minimum": 0 }
      }
    },
    "data_provenance": {
      "type": "object",
      "additionalProperties": false,
      "required": ["split_manifest_digest", "data_order_digest", "overlap_verified"],
      "properties": {
        "split_manifest_digest": { "$ref": "#/$defs/digest32" },
        "data_order_digest": { "$ref": "#/$defs/digest32" },
        "overlap_verified": { "type": "boolean" }
      }
    },
    "round_index": { "type": "integer", "minimum": 0 },
    "batch_digest": { "$ref": "#/$defs/digest32" },
    "in_loop_metrics": {
      "type": "object",
      "additionalProperties": false,
      "required": ["reward_scorer_digest", "mean_reward_bps", "delta_log_likelihood_nats"],
      "properties": {
        "reward_scorer_digest": { "$ref": "#/$defs/digest32" },
        "mean_reward_bps": { "type": "integer", "minimum": 0, "maximum": 10000 },
        "delta_log_likelihood_nats": { "type": "number" }
      }
    },
    "held_out_oracles": {
      "type": "array",
      "minItems": 2,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "oracle_id",
          "inductive_bias_family",
          "weight_pin",
          "supports_candidate",
          "score_bps",
          "degeneration_detected",
          "evidence_digest"
        ],
        "properties": {
          "oracle_id": { "type": "string", "minLength": 1 },
          "inductive_bias_family": { "type": "string", "minLength": 1 },
          "weight_pin": { "$ref": "#/$defs/weight_pin" },
          "supports_candidate": { "type": "boolean" },
          "score_bps": { "type": ["integer", "null"], "minimum": 0, "maximum": 10000 },
          "degeneration_detected": { "type": ["boolean", "null"] },
          "evidence_digest": { "$ref": "#/$defs/digest32" }
        }
      }
    },
    "degeneration_check": {
      "type": "object",
      "additionalProperties": false,
      "required": ["detector_id", "max_kmer_repeat", "flagged"],
      "properties": {
        "detector_id": { "type": "string", "minLength": 1 },
        "max_kmer_repeat": { "type": "integer", "minimum": 1 },
        "flagged": { "type": "boolean" }
      }
    },
    "statistical_summary": {
      "type": "object",
      "additionalProperties": false,
      "required": ["arm_comparison", "n_seeds", "minimum_seeds", "mean_delta", "p_value"],
      "properties": {
        "arm_comparison": { "type": "string" },
        "n_seeds": { "type": "integer", "minimum": 1 },
        "minimum_seeds": { "type": "integer", "minimum": 2 },
        "mean_delta": { "type": "number" },
        "p_value": { "type": ["number", "null"], "minimum": 0, "maximum": 1 }
      }
    },
    "review_decision": {
      "type": "object",
      "additionalProperties": false,
      "required": ["verdict", "reasons", "review_policy_digest"],
      "properties": {
        "verdict": { "enum": ["AutoAccept", "ReviewRequired", "AutoReject"] },
        "reasons": { "type": "array", "items": { "type": "string" } },
        "review_policy_digest": { "$ref": "#/$defs/digest32" }
      }
    },
    "status": {
      "enum": [
        "IN_SILICO_CONSENSUS_ACCEPTED",
        "REVIEW_REQUIRED",
        "REJECTED",
        "INCONCLUSIVE",
        "INVALID"
      ]
    },
    "causal_parents": {
      "type": "array",
      "items": { "$ref": "#/$defs/digest32" }
    }
  },
  "$defs": {
    "digest32": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "weight_pin": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["LocalDigest"],
          "properties": { "LocalDigest": { "$ref": "#/$defs/digest32" } }
        },
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["RemoteSnapshot"],
          "properties": {
            "RemoteSnapshot": {
              "type": "object",
              "additionalProperties": false,
              "required": ["provider", "model_snapshot", "policy_class"],
              "properties": {
                "provider": { "type": "string", "minLength": 1 },
                "model_snapshot": { "type": "string", "minLength": 1 },
                "policy_class": { "type": "string", "minLength": 1 }
              }
            }
          }
        }
      ]
    }
  }
}
```

### Encadeamento com evidência *wet-lab* (MPRA)
Resultados experimentais **nunca** sobrescrevem o `GenomicEvaluationReceipt`. Eles entram como um novo `EvidenceEnvelope` separado (`kind: "WetLabMpraOutcome"`) cujo `causal_parents` inclui o hash do recibo *in silico*. Assim preserva-se a separação `IN_SILICO_CONSENSUS_ACCEPTED` vs `EMPIRICALLY_VERIFIED` (`I16`, `I19`).

---

## 3. Mapeamento dos scripts externos (`Genome_JEPA`) para a arquitetura Arkhe

| Componente externo (`Genome_JEPA`) | Papel no Arkhe ([INVARIANTS.md](file:///d:/arkhe/INVARIANTS.md)) | Contrato / destino real em `d:\arkhe` | Notas de adaptação |
|---|---|---|---|
| `design.py` / `generate.py` | `CandidateAgent` *(sem autoridade)* | `ModelProvider` + `WeightPin::LocalDigest` ([model.rs](file:///d:/arkhe/cognition/arkhe-cognition-sdk/src/model.rs)) | Zero escrita no store de evidência; registra `seed`, `batch_digest` e `compute_cost_units`. |
| `reward.py --which reward` | `InLoop` scorer | `OracleVerdict { role: EvaluatorRole::InLoop, .. }` | Nunca entra no quórum de parada/aprovação (`GEN-I3`). |
| `screen_judge.py` (`oracle1`, `oracle2`, *log-likelihood*) | `EvidenceProducer` + `EvidenceVerifier` | `HostAdmission::admit` → `EvidenceEnvelope` + 2× `OracleVerdict { role: EvaluatorRole::HeldOut, .. }` | Validar digest dos checkpoints *held-out* antes/depois da inferência; *log-likelihood* é apenas diagnóstico auxiliar (não aprova sozinho). |
| `design_metrics.py` (diversidade, memorização, repetição) | Detector de degeneração | Preenche `degeneration_check` e `OracleVerdict.degeneration_detected` | Sem execução bem-sucedida, `degeneration_detected: None` falha fechado (`GEN-I6`). |
| `guards4.py` (5 guards pré-registrados → round reportado) | `ProtocolEvaluator` *(determinístico, sem estado oculto)* | `evaluate_dual_oracles` ([model.rs](file:///d:/arkhe/cognition/arkhe-cognition-sdk/src/model.rs)) + checagem de poder (`GEN-I5`) | Emite `ReviewDecision` vinculada ao `protocol_manifest_digest`; nunca sobrescreve decisões passadas. |
| Promoção para síntese / ensaio caro | `ActionGate` + `HumanAuthority` | `ContainmentGate::authorize_routed_admitted` ([lib.rs](file:///d:/arkhe/kernel/arkhe-kernel/src/lib.rs)) | Exige `HumanReviewEvidence` quando `ReviewRequired` (`Disagreement`, `UncalibratedPolicy`, `RemoteSnapshot`). |

---

## 4. Critérios de falsificação e próximos passos

1. **Testar em cima de um gerador pinado** (`GenomeOcean-100M` ou simulação sintética com repetição `12-mer` injetada) comparando:
   - *Baseline:* guarda de *log-likelihood* + scorer único.
   - *Candidato:* `evaluate_dual_oracles` + `degeneration_check`.
2. **Métricas mínimas pré-registradas:** taxa de captura de degeneração/reward-hacking, taxa de falsos positivos (paradas indevidas) e custo computacional adicional por seed.
3. **Fora de escopo desta spec:** afirmação de ganho biológico sem dados MPRA/*wet-lab* independentes.
