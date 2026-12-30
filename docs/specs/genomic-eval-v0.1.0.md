# Especificação `genomic_eval` v0.1.0 (`arkhe-cognition-sdk`)

- **Estado da especificação:** `NOT_FROZEN`
- **Estado de benchmarks externos:** `RATTLE / AnTT NOT_RUN`
- **Escopo:** contrato determinístico puro e *fail-closed* de avaliação genômica em `cognition/arkhe-cognition-sdk/src/genomic_eval.rs`, sem I/O de rede, sem chaves criptográficas, sem gravação direta de evidências e sem autoridade de liberação de efeito.

## 1. Fronteira Selada

O módulo `genomic_eval` compartilha as mesmas invariantes de fronteira de `ConsensusReviewRouter`:

- `GENOMIC_EVAL_HOLDS_KEYS = false`
- `GENOMIC_EVAL_WRITES_EVIDENCE = false`
- `GENOMIC_EVAL_RELEASES_EFFECT = false`
- Zero chamadas a LLM, zero `unsafe`, zero ponto flutuante bruto (`f32`/`f64`) em vereditos e recibos.

Toda saída de `evaluate_genomic_candidate` é um insumo determinístico que se converte em `arkhe_core::review::ReviewDecision` para verificação independente por `ContainmentGate::authorize_routed_admitted`.

## 2. Métricas Determinísticas Obrigatórias (Inteiros / Basis Points)

1. **`count_tandem_repeats(seq: &[u8], k: usize) -> usize` (`O(n)`)**
   - Normalização: comparação ASCII insensível a maiúsculas/minúsculas.
   - Bordas obrigatórias: retorna `0` quando `k == 0`, `seq.is_empty()`, `seq.len() < 2 * k` ou overflow de `2 * k`.
   - Complexidade: passada única `O(n)` em tempo e `O(1)` em espaço auxiliar cobrindo todos os offsets de fase `0..k` (incluindo repetições sobrepostas em fases distintas), contando todas as posições `i` em que `seq[i..i+k] == seq[i+k..i+2*k]` por meio do comprimento de casamento consecutivo `seq[j] == seq[j + k]`.

2. **`kmer_overlap_bps(seq_a: &[u8], seq_b: &[u8], k: usize) -> Option<u32>`**
   - Bordas obrigatórias: retorna `None` quando `k == 0`, `seq_a.len() < k` ou `seq_b.len() < k`.
   - Denominador explícito: índice de **Jaccard** sobre conjuntos determinísticos (`BTreeSet`) de `k`-mers distintos normalizados em ASCII maiúsculo, escalado em *basis points* inteiros (`0..=10_000`):
     `floor((|A ∩ B| * 10_000) / |A ∪ B|)`.
   - Como ambas as sequências têm comprimento `>= k > 0`, `|A ∪ B| >= 1` (sem divisão por zero).

3. **`cpg_oe_bps(seq: &[u8]) -> Option<u32>`**
   - Bordas obrigatórias (sem *panic*): retorna `None` quando `seq.len() < 2`, contagem de `'C'` igual a `0` ou contagem de `'G'` igual a `0`.
   - Fórmula determinística inteira em *basis points* (`10_000` representa razão `1.0000`):
     `floor((count_cg * L * 10_000) / (count_c * count_g))`, usando aritmética intermediária `u128`.

4. **Representação sem floats brutos**
   - Métricas e limites são armazenados em inteiros (`usize`, `u32`, `u16`).
   - Projeções legíveis em recibos utilizam strings decimais ASCII exatas (4 casas decimais, ex.: `10_000` -> `"1.0000"`, `8_750` -> `"0.8750"`).

## 3. Regra de Desempate `GEN-I2` (`RequireThirdAdjudicator`)

A regra `GEN-I2` governa a agregação de votos de adjudicadores independentes (`AdjudicatorVote`) de forma estritamente *fail-closed*:

1. **Anti-*echo chamber*:** `adjudicator_family` é normalizado com `trim()` + ASCII minúsculo. Múltiplos votos consistentes da mesma família contam como **no máximo 1 voto efetivo**; votos conflitantes na mesma família disparam `AdjudicatorTieOrDivergence`.
2. **Prevalência de métricas determinísticas:** qualquer violação dura de métrica (`SequenceTooShort`, `TandemRepeatsExceeded`, `KmerOverlapBelowFloor`, `CpgOeOutOfBounds`) produz `GenomicEvalVerdict::Reject` (`ReviewVerdict::AutoReject`), mesmo que adjudicadores aprovem o candidato.
3. **Indisponibilidade ou política inválida:** métricas ausentes (`KmerOverlapUnavailable`, `CpgOeUnavailable`) ou política mal calibrada (`InvalidPolicy`) produzem `RequireThirdAdjudicator` (`ReviewVerdict::ReviewRequired`).
4. **Desempate `GEN-I2` (nunca promove automaticamente em empate ou divergência):**
   - Se o número de famílias distintas for menor que `min_distinct_adjudicators`, emite `RequireThirdAdjudicator` (`InsufficientAdjudicators`).
   - Se houver **empate** (`approve_count == reject_count`) ou **qualquer divergência** (`approve_count > 0 && reject_count > 0`), o avaliador emite obrigatoriamente `GenomicEvalVerdict::RequireThirdAdjudicator` (`AdjudicatorTieOrDivergence`), mapeado para `ReviewVerdict::ReviewRequired` (`ReviewReason::Disagreement`).
   - Nenhum desempate implícito (por confiança, ordem de chegada ou maioria simples) é permitido para promoção automática.
   - Somente unanimidade de aprovação entre `>= min_distinct_adjudicators` famílias distintas, com confiança `>= min_confidence_bps`, todas as métricas dentro dos limites e `automation_approved == true`, produz `GenomicEvalVerdict::Approve` (`ReviewVerdict::AutoAccept`).

## 4. Fixture Canônico de Recibo (`v0.3.3`, sem floats brutos)

```json
{
  "receipt_schema_version": "0.3.3",
  "spec_status": "NOT_FROZEN",
  "benchmark_status": "RATTLE / AnTT NOT_RUN",
  "candidate_id": "cand-genomic-001",
  "metrics": {
    "sequence_len": 16,
    "tandem_repeats": 0,
    "kmer_overlap_bps": 10000,
    "kmer_overlap_decimal": "1.0000",
    "cpg_oe_bps": 10000,
    "cpg_oe_decimal": "1.0000"
  },
  "verdict": "RequireThirdAdjudicator",
  "reasons": [
    "AdjudicatorTieOrDivergence"
  ]
}
```

## 5. Protocolo JSON da Bridge/CLI (`genomic_eval_bridge`)

O binário mínimo `genomic_eval_bridge` (em `cognition/arkhe-cognition-sdk/src/bin/genomic_eval_bridge.rs`) conecta runners Python externos (`screen_judge.py` e `guards4.py`) ao avaliador determinístico `evaluate_genomic_candidate` exclusivamente via `stdin` -> `stdout` em JSON, preservando a fronteira selada (zero I/O de rede, zero escrita em disco, zero `unsafe`, zero chaves, zero ponto flutuante bruto).

- **Versão de schema da bridge:** `"genomic-eval-bridge/v0.1.0"` (`GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION`).
- **Teto de entrada (`stdin`):** `1_048_576` bytes (`GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES`, 1 MiB) — qualquer payload maior falha fechado sem alocar memória arbitrária.
- **Regras *fail-closed* de entrada:**
  - Rejeita `stdin` vazio, JSON malformado, campos desconhecidos (`#[serde(deny_unknown_fields)]`), `schema_version` incompatível, floats brutos em qualquer campo numérico, bytes não-ASCII em sequências, overrides de `policy` via `stdin` (`UntrustedPolicyOverride`) e argumentos CLI inesperados.
  - Aceita `sequence` e `reference_sequence` como string ASCII (ergonomia direta com Python) ou vetor de bytes ASCII.
  - Aceita votos externos explícitos via `screen_judge` (família padrão `"screen_judge"`), `guards4` (família padrão `"guards4"`) e/ou lista `adjudicator_votes`, todos deduplicados por família sob a regra `GEN-I2`.
  - A bridge CLI aplica sempre `GenomicEvalPolicy::default()` (`automation_approved = false`) e deriva `review_policy_digest` exclusivamente de `GenomicEvalPolicy::digest()` (BLAKE3 canônico sobre todos os campos efetivos da política). Somente o host confiável fora do `stdin` pode fornecer uma política alternativa via `evaluate_genomic_bridge_json_with_policy`.
- **Códigos de saída determinísticos (`exit_code`):**
  - `0` (`GENOMIC_EVAL_BRIDGE_EXIT_OK`): entrada válida avaliada; emite `ok: true`, `report` (`v0.3.3`, `NOT_FROZEN`, `RATTLE / AnTT NOT_RUN`) e `review_decision` (`AutoAccept`, `ReviewRequired` ou `AutoReject`).
  - `2` (`GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT`): falha de protocolo/validação (`EmptyInput`, `InvalidJson`, `RawFloatRejected`, `IncompatibleSchemaVersion`, `InvalidPolicyDigest`, `UntrustedPolicyOverride`, `NonAsciiSequence`, `UnexpectedCliArguments`); emite `ok: false`, `report: null`, `review_decision: null` e `error` estruturado.
  - `3` (`GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE`): entrada excedeu `1 MiB` (`InputTooLarge`).
  - `4` (`GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR`): falha de leitura/escrita em `stdin`/`stdout` (`IoError`).

## 6. Escopo Delimitado face ao Observatório `ARKHE-QGEN` (`QG-1`)

> **Nota normativa de fronteira (`FAIL-CLOSED`):** o módulo `genomic_eval` em `rafael-arkhe/arkhe-chain` **não** implementa nem absorve o observatório genômico **`ARKHE-QGEN` (`QG-1`)** especificado em `rafael-arkhe/arkhe-os` (`docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md`), tampouco o domínio de simulação molecular **`QG-3`** (`docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`).

1. **Escopo estritamente restrito de `genomic_eval`:** este contrato permanece limitado exclusivamente a:
   - cálculo determinístico e puro de métricas de sequência em inteiros / *basis points* (`count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps`, sem ponto flutuante bruto);
   - aplicação *fail-closed* da regra de desempate **`GEN-I2`** (`RequireThirdAdjudicator`) com deduplicação anti-*echo chamber* por família de adjudicador;
   - emissão determinística de `GenomicEvalReport` (`v0.3.3`) e conversão para `arkhe_core::review::ReviewDecision` destinada à verificação independente em `ContainmentGate::authorize_routed_admitted`.
2. **Responsabilidades fora de escopo (delegadas ao contrato `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` em `arkhe-os`):**
   - orquestração de estágios de pipeline genômico (`QG-1`), ingestão/QC de arquivos de sequenciamento, alinhamento/montagem, anotação de variantes, custódia de consentimento LGPD de pipeline e triagem ampla de biossegurança de fluxo;
   - qualquer simulação molecular, cálculo de energia/Hamiltoniano ou dobramento estrutural (domínio `QG-3`, regido por `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`).
3. **Relação de consumo unidirecional e preservação da fronteira selada:**
   - o observatório `ARKHE-QGEN` (`QG-1`) pode consumir `genomic_eval` (via `evaluate_genomic_candidate` ou `genomic_eval_bridge`) exclusivamente como primitiva determinística de triagem de sequência e arbitragem `GEN-I2`;
   - permanecem imutáveis `GENOMIC_EVAL_HOLDS_KEYS = false`, `GENOMIC_EVAL_WRITES_EVIDENCE = false`, `GENOMIC_EVAL_RELEASES_EFFECT = false`, `NOT_FROZEN`, `RATTLE / AnTT NOT_RUN`, bem como a proibição absoluta de uso clínico/diagnóstico e de execução autônoma de wet-lab.
