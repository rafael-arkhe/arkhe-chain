# AGI-N1 — Copiloto de Atendimento N1 (Stages 0–3)

Verifiable pre-action governance runtime for the **AGI-N1 (Copiloto de Atendimento N1)** architecture, specified in [`docs/specs/AGI-N1-ARCHITECTURE.md`](../docs/specs/AGI-N1-ARCHITECTURE.md).

## Core Principle

The copilot has **no authority over execution effects**. It enriches context deterministically, retrieves versioned evidence and episodic continuity, and signs a `Proposal` (Seam S3). Before any human agent sees the proposal, `ActionGate` runs fail-closed verification (**G1 -> G2 -> G3 -> Seam S1/G4**), seals a pre-presentation `Receipt`, and logs the decision. Human approval/edit/escalation is recorded separately as a post-seal `HumanDecision` without invalidating the receipt seal.

## Modules (Stages 0–3)

- `agi_n1/crypto.py`: Canonical JSON, SHA-256, `ED25519` & `ECDSA_SECP256K1` domain-separated signatures (`PROPOSAL`, `SAFETY`, `RECEIPT`, `AUDITOR`).
- `agi_n1/schemas.py`: Seam S1–S4 dataclasses, `Policy`, `SafetyDecision`, `Receipt`, `HumanDecision`, and Layer 5 UI risk calibration.
- `agi_n1/model_registry.py`: Immutable `(name, version)` registry with quorum-governed `promote()` aliases, pinned resolution, and JSON snapshot export/restore.
- `agi_n1/safety_plane.py`: Independent signed `SafetyPlane` (JSONL-persisted sliding-window rate limit, write scope, PII consent guard, Decreto 13.135/2026 escalation guarantee) and `SafetyPlaneStub`.
- `agi_n1/action_gate.py`: Fail-closed `ActionGate` (with optional Stage-3 auditor co-signature) and post-seal `HumanDecision` recorder.
- `agi_n1/receipt_log.py`: Append-only JSONL log with `prev_receipt_hash` chaining.
- `agi_n1/wormgraph_memory.py`: Stage-1 hash-chained `EpisodicWormGraph` (JSONL + SQLite index, TF-IDF similarity search, conversation continuity, Decreto 13.135/2026 retention bounds >= 180d / >= 90d).
- `agi_n1/retriever.py`: Stage-1/2 `HybridSOPRetriever` combining BM25 + hashed dense n-gram cosine similarity via Reciprocal Rank Fusion and explicit `INSUFFICIENT_EVIDENCE` detection.
- `agi_n1/orchestrator.py`: Stage-2 `AdaptiveOrchestrator` (4-mode dynamic routing + `RegulatoryClock`) grounded in episodic history and policy thresholds.
- `agi_n1/metrics.py`: Stage-2 calibration benchmark computing AHT reduction, escalation rate, acceptance rate, FCR delta, gate rejection rate, and unsafe executions.
- `agi_n1/server.py`: Stage-3 loopback-only (`127.0.0.1`) HTTP API + risk-calibrated operator UI console.
- `verify_proposal_receipt.py`: **Zero-internal-import external verifier** (stdlib + `cryptography` only). Re-derives G1–G4, verifies auditor co-signatures, and audits `--log` JSONL chains end-to-end.

## Running Tests

From `d:\arkhe\agi-n1`:

```powershell
python -m pytest -v
```
