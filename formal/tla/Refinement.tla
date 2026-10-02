----------------------------- MODULE Refinement -----------------------------
EXTENDS WormGraph

VARIABLE rust_state_hash

RefinementMap ==
    rust_state_hash = Len(ledger)

RefinementInvariant ==
    RefinementMap => InvState04
=============================================================================
