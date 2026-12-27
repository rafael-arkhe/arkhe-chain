# AACA-ASI-C-C1-D03-F4.5-EVIDENCE-DOSSIER-v0.1-draft

- **Estado:** `READY_FOR_HUMAN_SIGNATURE_NOT_ADJUDICATED` | **`decisions_filled = 0`** | **`approved_thresholds = 0`** | **`C2 = NOT_AUTHORIZED`** | **`NOT_FROZEN`**

## Referências científicas pesquisadas
- **Nixon et al. (2019)** — *Measuring Calibration in Deep Learning* (`arXiv:1904.01685`): instabilidade de bins fixos na ECE; recomenda binning adaptativo (ACE), condicionamento por classe e norma L2.
- **Murphy (1973)** — *A New Vector Partition of the Probability Score* (`J. Appl. Meteorol. 12(4):595-600`): `BS = Reliability - Resolution + Uncertainty`; sob eventos raros `Uncertainty → 0` gera Brier enganosamente baixo e `BSS` instável.
- **Cameron, Gelbach & Miller (2008)** — *Bootstrap-Based Improvements for Inference with Clustered Errors* (`Rev. Econ. Stat. 90(3):414-427`): sob poucos clusters (`G ~ 5..30`), CRSE assintótico super-rejeita; recomenda *wild cluster bootstrap-t*.

## Propostas técnicas pré-preenchidas (todas `PENDING_HUMAN_SIGNATURE`, `author = null`)
| ID | Recomendação técnica | Base | Estado |
|---|---|---|---|
| `F4.5-D01 (2.1)` | SPLIT_3_TARGETS (EV-Q1-A, EV-Q1-B, EV-Q1-C) sem agregacao em um unico y_i | AACA-EST-001-CANONICAL.md#L690, I-05 | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D02 (2.2)` | Especifico por alvo: EV-Q1-A -> B (ou A se sincrono); EV-Q1-B -> B; EV-Q1-C -> C com observation_horizon_end >= episode_end | F4.4.1-v0.4-draft | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D03 (2.3)` | EV-Q1-A -> EV-Q3-A; EV-Q1-B -> EV-Q3-B; EV-Q1-C -> EV-Q3-C (condicionado a cobertura comprovada) | AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft.json | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D04 (2.4)` | U1 (acao) como base para EV-Q1-A/B; U2 (episodio) como base para EV-Q1-C; U3 = U_base x K_risk apenas como analise estratificada secundaria | C1-D03-UNIT-ACCEPTANCE-MATRIX-v0.1-draft.json | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D05 (2.5)` | Reportar ECE (bins largura igual + sensibilidade por quantis/ACE) e Brier binario separados por modo (PROSPECTIVE != POST_EVENT_NOWCAST) | REF-NIXON-2019, I-18 | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D06 (2.6)` | Exigir G = vazio (COVERAGE_COMPLETE) ou GAP_KNOWN_DURATION com politica pre-declarada (7 campos, duracao <= max, classe coberta), event_occurred_at_utc=null e autoridade nomeada | F4.4.2-v0.3-draft, test_f4_4_2_p01_p12.py | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D07 (2.7)` | Particao estrita de 4 vias N_eligible = N_labeled + N_inconclusive + N_censored + N_pending_observation com snapshot_at_utc fixo e checagem de rotulagem seletiva | F4.4.1-v0.4-draft | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D08 (2.8)` | Reportar sempre prevalencia base + decomposicao de Murphy (1973) (Reliability, Resolution, Uncertainty) junto com Brier binario (L126); proibir BSS bruto sob prevalencia extrema sem IC | REF-MURPHY-1973, AACA-EST-001-CANONICAL.md#L126 | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D09 (2.9)` | Clusterizacao no nivel mais alto com correlacao nao nula (campanha/ambiente/agente/episodio) e wild cluster bootstrap-t quando G < 30 clusters | REF-CGM-2008, I-07 | `PENDING_HUMAN_SIGNATURE` |
| `F4.5-D10 (2.10)` | Definir 1 endpoint primario (por construto EV-Q1-A/B/C) + secundarios estratificados/sensibilidade + registro de proveniencia C1-I08 | C1-I08, C1-I09, I-19 | `PENDING_HUMAN_SIGNATURE` |
