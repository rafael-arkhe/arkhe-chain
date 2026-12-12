# Arkhe OS Formal Verification

This directory contains formal specifications and proofs for Arkhe OS invariants using Lean 4.

## Prerequisites

- Lean 4 toolchain (`elan`)
- Lake build system

## Running Proof Verification

```bash
cd formal
lake build
```

## Proved Invariants

- `Invariants.lean`: `INV-AI-V-02` Verified Boot State Machine.
- `Defense.lean`: `INV-EGO-01` Fail-Closed Access Control.
- `Exec.lean`: `INV-EXEC-03` Workload Isolation.
