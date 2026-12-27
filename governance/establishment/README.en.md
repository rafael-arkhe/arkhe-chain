# Establishment — AACA-EST-001 alignment

This directory anchors the **AACA-AGI-ASI-ESTABLISHMENT-PROTOCOL**
(`AACA-EST-001 v1.0-draft`, fail-closed) acceptance layer inside arkhe-chain,
aligned with the full Arkhe repo (fullstack dashboard v12.1.0 + kernel suites).

## What lives here

| File | Role |
|:---|:---|
| `AACA-EST-001-claim-contract.json` | EV-01 Claim Contract v1.0.0 — versioned definition of the claim, scope, conditions and criteria (Block 0) |
| `block0-assessments.json` | Block 0 assessment snapshot: 19/20 PASS with evidence, check 0.20 (independent review) **NOT_RUN** — G0 stays INCOMPLETE by design |
| `sweep-evidence.json` | EV-14 candidate evidence: seed×defect sweep, 24/24 cells conforming (`ADV-14`: Anti-pickle guard against disguised deserialization gadgets) |

## Rule of promotion (fail-closed)

`ESTABLISHED(C,S,E) iff D ∧ V ∧ R ∧ I ∧ G ∧ X ∧ A ∧ P ∧ Q` — evaluated by
sequential gates G0–G6. A single critical failure blocks promotion; no manual
verdict; no AGI→ASI shortcut (EST-I09). Current verdict:
**AGI NOT_ESTABLISHED · ASI NOT_ESTABLISHED**.

## Alignment with this repo

- **G0** ↔ arkhe-gate G0 policy activation + this claim contract
- **G1** ↔ arkhe-gate thresholds X=0.10 delta_R=0.05 tau=0.01 + benchmark registry
- **G2** ↔ v12 tau capabilities + battery coverage
- **G3** ↔ v12 pipeline autonomy + P6 lifecycle
- **G4** ↔ v12 review adjudication + verifiability P4-P7
- **G5** ↔ sweep replication + independent verifier (kernel suites)
- **G6** ↔ governance journal (MMR ledger) + signed attestation

## Live dashboard

- Panel: <https://arkhe-governance-ncgq.zai-ai.site/#agi>
- API: `GET /api/v12/establishment` (protocol state, digest-pinned assessments)
