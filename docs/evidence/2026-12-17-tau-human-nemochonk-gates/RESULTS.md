# Evidence Report — `arkhe-tau`, `arkhe-human` & NemoChonk/MXFP4 G3–G5 Gates

- **Date:** 2026-12-17 / 2026-12-18 UTC
- **Repository:** `d:\arkhe` (branch `feat/native-control-lab-l1-l2-l3`)
- **Scope:** Direct monorepo implementation in `agi-n1` (Python runtime + standalone verifier) and `agi-coder/crates/agi-coder-core` (Rust core crate, `--locked` dependency-free).

## Implemented Modules & Changes

### 1. Epistemic Status Discipline (`arkhe-tau`)
- **Python:** [agi-n1/agi_n1/tau.py](../../../agi-n1/agi_n1/tau.py) — `TauLabel` (`CONFIRMADO`, `REPORTADO`, `DERIVADO`, `HIPOTESE`, `NAO_ENCONTRADO`), fail-closed `audit_claim()`, `VALID_TRANSITIONS`, append-only SHA-256 hash-chained `AuditLog`, and `ClaimRegistry` with snapshot verification.
- **Rust:** [agi-coder/crates/agi-coder-core/src/tau.rs](../../../agi-coder/crates/agi-coder-core/src/tau.rs) — `TauLabel`, `Claim`, `audit_claim()`, `ClaimRegistry` with BLAKE3 hash-chained `AuditEntry` log (exported in [lib.rs](../../../agi-coder/crates/agi-coder-core/src/lib.rs)).

### 2. Non-Verified Human Boundary (`arkhe-human`)
- **Python:** [agi-n1/agi_n1/human_boundary.py](../../../agi-n1/agi_n1/human_boundary.py) — `ConsentScope`, `ImputationPoint`, `OperatorManifest`, `HumanBoundary` (`__init_subclass__` rejects any subclass defining `verify`, `verify_human`, `attest_human`, or `authenticate_human`), and `HumanOperatorBoundary` (`is_verified_entity() == False`).
- **Rust:** [agi-coder/crates/agi-coder-core/src/human.rs](../../../agi-coder/crates/agi-coder-core/src/human.rs) — `RiskTier`, `ConsentScope`, `ImputationPoint`, `ImputationRecord`, `HumanBoundary`, and `HumanOperatorBoundary` (exported in [lib.rs](../../../agi-coder/crates/agi-coder-core/src/lib.rs)).

### 3. NemoChonk / MXFP4 Inference Verification & ModelRegistry 4-Axes
- **Domains:** Added `INFERENCE_PROOF_DOMAIN`, `TEE_BINDING_DOMAIN`, and `MANIFEST_DOMAIN` to [agi-n1/agi_n1/crypto.py](../../../agi-n1/agi_n1/crypto.py).
- **Sidecar & Cross-SKU Replay:** Added `InferenceProofSidecar`, `sign_inference_proof()`, `bind_tee_attestation()`, and `verify_replay_divergence()` in [agi-n1/agi_n1/inference_proof.py](../../../agi-n1/agi_n1/inference_proof.py).
- **ModelRegistry Extensions:** Added 4-axis pinning `(model_name, model_hash, quantization, hardware_sku)`, `resolve_four_axis()`, signed manifest anchor ingestion (`register_from_signed_manifest()`), and exponential trust decay (`effective_trust_score()`) in [agi-n1/agi_n1/model_registry.py](../../../agi-n1/agi_n1/model_registry.py).
- **ActionGate & Standalone Verifier:** Extended `GateStatus`, `Proposal`, `Policy`, and `Receipt` in [agi-n1/agi_n1/schemas.py](../../../agi-n1/agi_n1/schemas.py) and [agi-n1/agi_n1/copilot.py](../../../agi-n1/agi_n1/copilot.py); implemented G3 reasoning/MTP policy, G4 sidecar signature/hash/SKU/context checks, G4.5 canary audit, and G5 TEE correlation binding identically in [agi-n1/agi_n1/action_gate.py](../../../agi-n1/agi_n1/action_gate.py) and [agi-n1/verify_proposal_receipt.py](../../../agi-n1/verify_proposal_receipt.py) (zero internal imports preserved). Re-exported all public APIs in [agi-n1/agi_n1/__init__.py](../../../agi-n1/agi_n1/__init__.py).

## Verified Execution Results

| Suite | Command | Result | Label |
| --- | --- | --- | --- |
| `agi-n1` pytest | `python -m pytest -v` (in `d:\arkhe\agi-n1`) | **24 passed, 0 failed** in 4.77s | `CONFIRMADO` |
| `agi-coder` fmt | `cargo fmt --all --check` (in `d:\arkhe\agi-coder`) | Exit 0 (clean) | `CONFIRMADO` |
| `agi-coder` clippy | `cargo clippy --locked --workspace --all-targets -- -D warnings` | Exit 0 (0 warnings) | `CONFIRMADO` |
| `agi-coder` tests | `cargo test --locked --workspace` | **88 passed, 0 failed**, 3 ignored subprocess fixtures (`agi-coder-core`: 3 passed) | `CONFIRMADO` |
