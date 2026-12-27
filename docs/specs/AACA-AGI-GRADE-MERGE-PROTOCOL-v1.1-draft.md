# AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft

**Document ID:** `AACA-REPO-MERGE-SPEC-001`  
**Version:** `1.1-draft`  
**Date:** 26 December 2026  
**Status:** `DRAFT | NOT_FROZEN | IMPLEMENTED_F1_F5_READ_ONLY | APPROVAL_PENDING`  
**Operational defaults:** `MERGE_AUTHORIZED = false` | `DELETE_AUTHORIZED = false` | `ARCHIVE_AUTHORIZED = false`

## Artefatos `F1–F5` implementados neste pacote

- **F1:** [`schemas/merge-protocol/merge-readiness-manifest.schema.json`](../../schemas/merge-protocol/merge-readiness-manifest.schema.json)
- **F2:** [`schemas/merge-protocol/invariant-impact-matrix.schema.json`](../../schemas/merge-protocol/invariant-impact-matrix.schema.json)
- **F3:** [`schemas/merge-protocol/merge-decision-record.schema.json`](../../schemas/merge-protocol/merge-decision-record.schema.json) e [`schemas/merge-protocol/authorization-record.schema.json`](../../schemas/merge-protocol/authorization-record.schema.json)
- **F4:** [`ops/merge_gate/readonly_actiongate.py`](../../ops/merge_gate/readonly_actiongate.py) *(estritamente somente leitura; nunca executa merge/delete/archive)*
- **F5:** [`scripts/tests/test_merge_protocol_f1_f5.py`](../../scripts/tests/test_merge_protocol_f1_f5.py) *(casos positivos + os 12 casos negativos de §10.2)*

## Ajustes normativos incorporados na `v1.1-draft`

1. `epistemic_status` em `AACA_MERGE_DECISION` formalizado com os 9 estados independentes (`SPECIFIED`, `IMPLEMENTED`, `TESTED`, `VERIFIED_IN_SCOPE`, `INDEPENDENTLY_REVIEWED`, `APPROVED`, `MERGED`, `POST_MERGE_OBSERVED`, `FROZEN`) + `NOT_VERIFIED`.
2. Gates `AG-01..AG-10` exigem `not_applicable_rationale` não vazio quando marcados como `NOT_APPLICABLE`.
3. **Reconciliação exata do inventário `stitch/*` (`270 / 270`, `compare_errors = 0`):**
   - `138` `UNKNOWN_REQUIRES_REVIEW` (`MERGED` com `ahead_by > 0`)
   - `113` `ACTIVE_WITH_UNMERGED_WORK` (`109 NO_PR_FOUND` + **`4 CLOSED_NOT_MERGED`**, todos `ahead_by > 0`)
   - `10` `ACTIVE_WITH_OPEN_PR`
   - `9` `MERGED_AND_RETAINED` (`MERGED` e `ahead_by == 0`)
   - **Total:** `138 + 113 + 10 + 9 = 270` (os `4` `CLOSED_NOT_MERGED` já estavam incluídos em `113`).

## Invariantes centrais (`I-01..I-08`)

- `I-01` Authority Separation · `I-02` Fail-Closed · `I-03` Scope-Bound Invariant Preservation (`UNKNOWN ≠ NOT_AFFECTED`) · `I-04` Evidence Integrity · `I-05` Independent Adjudication · `I-06` No Auto-Merge by Default · `I-07` Reversibility or Containment (`ROLLBACK` vs `CONTAINMENT`) · `I-08` No Capability Promotion (`MERGE` nunca altera estado de competência AGI).

## Autorizações independentes

- `MERGE_AUTHORIZED`, `DELETE_AUTHORIZED` e `ARCHIVE_AUTHORIZED` são independentes; nenhuma implica outra.
- Na ausência de registro explícito, válido e não expirado, todas permanecem `false`.
- `F6–F10` permanecem `NOT_IMPLEMENTED` / `NOT_AUTHORIZED`.
