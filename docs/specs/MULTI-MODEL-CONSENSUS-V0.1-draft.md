# Multi-Model Consensus & `RemoteSnapshot` Policy (`v0.1.0-draft`)

**Status:** `SPECIFICATION / DRAFT / NOT_FROZEN`  
**Implementation target:** `cognition/arkhe-cognition-sdk/src/model.rs` (sem novo crate)  
**Gate target:** `ContainmentGate::authorize_routed_admitted` (`kernel/arkhe-kernel/src/lib.rs`)  
**Empirical AGI status:** `NOT_DEMONSTRATED`

> **Invariantes aplicáveis:** `I01` (Agent ≠ Authority), `I02` (Fail-closed), `I06` (Evidence integrity), `I10` (Unknown ≠ Success), `I16` (Telemetry ≠ Proof), `I20` (Independent evaluation).

---

## 1. Objetivo

Unificar provedores heterogêneos (local/Ollama, Google, OpenAI, Anthropic, DeepSeek, Qwen, xAI) sob um único contrato **sem autoridade**, com:

1. Identidade de peso/snapshot explícita (`WeightPin`).
2. Campos comparáveis canônicos para consenso e revisão adversarial (sem floats, sem texto livre na função de decisão).
3. Agregador determinístico puro emitindo `arkhe_core::review::ReviewDecision`, que **nunca autoriza** execução por conta própria — apenas alimenta `ContainmentGate::authorize_routed_admitted`.

---

## 2. Política de `WeightPin` e `RemoteSnapshot`

```rust
pub enum WeightPin {
    /// Peso local verificado por digest SHA-256/BLAKE3 (ex.: Ollama, GGUF).
    LocalDigest(Digest32),
    /// API externa sem atestação de pesos.
    RemoteSnapshot {
        provider: String,       // ex.: "google", "openai", "anthropic"
        model_snapshot: String, // ex.: id exato do snapshot da API
        policy_class: String,   // classificação de egress/privacidade aprovada pelo host
    },
}
```

Regras normativas (*fail-closed*):
1. **`RemoteSnapshot` nunca atesta pesos.** `weights_attested() == false` sempre.
2. **Ação protegida / `high_impact` / `irreversible`:** propostas com `RemoteSnapshot` **MUST NOT** satisfazer `AutoAccept` sozinhas; o agregador **MUST** escalar para `ReviewRequired` (com `ReviewReason::UncalibratedPolicy` ou `ReviewReason::HighImpact`).
3. **Efeito assimétrico permitido:** um `RemoteSnapshot` **MAY** contribuir para **detectar divergência** (`ReviewReason::Disagreement`) ou **registrar refutação** para revisão humana, nunca para *promover* autoridade.
4. **Chaves e egress fora da cognição:** `models/client.toml` permanece `holds_keys = false`, `writes_evidence = false`, `releases_effect = false`.
5. **Rejeição de pin inválido:** `provider`, `model_snapshot` ou `policy_class` vazios (ou com whitespace nas bordas), ou `LocalDigest(Digest32::ZERO)`, são inválidos e **MUST** falhar fechado.

---

## 3. Campos comparáveis do consenso (`ProposalSignal`)

A comparação entre propostas usa apenas campos tipados e canônicos (sem `f32`/`f64` e sem leitura de prosa livre):

| Campo | Tipo | Regra de validação / papel no consenso |
|---|---|---|
| `provider_id` | `String` | Não vazio; identifica o adaptador/fornecedor |
| `model_family` | `String` | Não vazio; **chave de deduplicação anti-echo** (2 aliases da mesma família contam como 1 voto) |
| `pin` | `WeightPin` | `LocalDigest` (não-zero) ou `RemoteSnapshot` (campos não vazios) |
| `intent_digest` | `Digest32` | Deve coincidir com o `WorkIntent::digest()` esperado |
| `proposal_digest` | `Digest32` | Digest canônico da proposta estruturada; `ZERO` invalida |
| `supports_proposal` | `bool` | Voto booleano explícito |
| `confidence_bps` | `Option<u16>` | `0..=10000`; `None` ou `> 10000` => `UnknownConfidence` |
| `schema_valid` | `bool` | `false` => falha fechada (não vota a favor; escala) |
| `finish_reason` | `String` | Somente `"stop"` é aceito como término completo |
| `refutation_digest` | `Option<Digest32>` | Opcional; digest de contraexemplo/crítica admitida |
| `evaluator_role` *(planejado v0.2)* | `InLoop \| HeldOut` | Separa avaliadores usados no loop de otimização de avaliadores *held-out* |
| `degeneration_flag` *(planejado v0.2)* | `Option<bool>` | Detecta colapso/repetição (ex.: n-gram degenerado onde log-likelihood sobe) |

### 3.1 Guarda de divergência de viés indutivo e degeneração (lição `12-mer` / Genome-JEPA)

Um único avaliador escalar — ou *log-likelihood* / confiança autodeclarada — pode **subir** em saídas degeneradas (ex.: repetição de um `12-mer` explorando o *reward model* do próprio loop). Por isso, para evoluções `v0.2+` e políticas críticas:

1. **Separação `InLoop` vs `HeldOut`:** avaliadores usados para gerar, filtrar ou otimizar candidatos **MUST NOT** contar como evidência independente no quórum de parada/aprovação. O quórum exige ao menos **dois avaliadores `HeldOut` com `model_family` e vieses indutivos distintos**.
2. **Discordância vence confiança escalar:** qualquer divergência entre avaliadores `HeldOut` **MUST** emitir `ReviewReason::Disagreement` e escalar para `ReviewRequired`, mesmo que `confidence_bps` ou *log-likelihood* estejam elevados.
3. **Sinal explícito de degeneração:** `degeneration_flag == Some(true)` ou `None` em política estrita falha fechado (`ReviewRequired`), impedindo que saídas trivialmente previsíveis passem como "alta confiança".
4. **Guards pré-registrados (`AGI-EVAL-01`):** limiares de divergência e critérios de parada **MUST** ser congelados antes do score final; a escolha *post hoc* do round/candidato invalida a alegação.

---

## 4. Agregação pura (`aggregate_consensus`)

Entrada: `expected_intent: Digest32`, `proposals: &[ProposalSignal]`, `policy: &ConsensusPolicy`.  
Saída: `arkhe_core::review::ReviewDecision { verdict, reasons, review_policy_digest }`.

Regras em ordem *fail-closed*:
1. **Política / entrada vazia:** `policy.validate()` falha ou `proposals.is_empty()` => `ReviewRequired` (`UncalibratedPolicy`).
2. **Sinais de risco da operação:** `policy_exception` => `PolicyException`; `irreversible` => `Irreversible`; `high_impact` => `HighImpact`.
3. **Integridade de cada proposta:** `intent_digest != expected_intent`, `!pin.is_valid()`, `proposal_digest == Digest32::ZERO`, `!schema_valid` ou `finish_reason != "stop"` => `UnknownAmbiguity`.
4. **Deduplicação por `model_family`:**
   - Se a mesma família emitir opiniões conflitantes (`supports_proposal` ou `proposal_digest` distintos) => `Disagreement`.
   - Caso contrário, a família conta **uma única vez** no quórum.
5. **Conflito entre famílias:** se houver suporte e oposição entre famílias distintas, ou mais de um `proposal_digest` distinto => `Disagreement`.
6. **Confiança:** qualquer família sem `confidence_bps` válido => `UnknownConfidence`; abaixo de `policy.min_confidence_bps` => `LowConfidence`.
7. **Política de `RemoteSnapshot`:** se `!policy.allow_remote_auto_accept` e alguma família do quórum for `RemoteSnapshot` => `UncalibratedPolicy`.
8. **Quórum mínimo:** famílias válidas distintas `< policy.min_distinct_families` => `UncalibratedPolicy`.
9. **Decisão:**
   - Se houver qualquer razão em `reasons` => `ReviewRequired`.
   - Se consenso unânime for `!supports_proposal` => `AutoReject` (`ModelRejects`).
   - Se `!policy.automation_approved` => `ReviewRequired` (`UncalibratedPolicy`).
   - Caso contrário => `AutoAccept`.

> `ReviewDecision` é apenas uma recomendação roteada. `ContainmentGate::authorize_routed_admitted` continua aplicando `emergency_stop`, vinculação ao `WorkIntent`, admissão no `EvidenceReader`, `HumanReviewEvidence` (quando `ReviewRequired`) e aprovação de governança para `AutoAccept`.

---

## 5. Migração sem novo crate

- `cognition/arkhe-cognition-sdk/src/model.rs`: `WeightPin`, `ModelRequest`, `ModelProposal`, `ProposalSignal`, `ConsensusPolicy`, `ModelProvider` e `aggregate_consensus`.
- `integration/arkhe-bugbounty`: `LlmAnalyzer` ganha metadado/adaptador de integração com `model::ModelProvider` / `model::ProposalSignal` sem quebrar impls existentes.
- `cognition/arkhe-rag`: `NcmGenerator` ganha `pin(&self) -> WeightPin` com default compatível derivando `LocalDigest(self.model_digest())`.
- Teste de integração em `integration/arkhe-bugbounty/tests/` cobrindo consenso de famílias distintas, anti-echo (mesma família), `RemoteSnapshot` escalado, divergência e passagem real por `ContainmentGate::authorize_routed_admitted`.
