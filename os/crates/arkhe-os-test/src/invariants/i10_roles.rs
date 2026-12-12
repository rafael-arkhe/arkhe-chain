//! I-10 — Papéis disjuntos: No node class may simultaneously execute and validate in the same epoch.
//! Falsificador: Worker tentando atuar como validador no mesmo epoch => Rejeição fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use std::collections::HashSet;

pub struct EpochRoleRegistry {
    pub epoch: u64,
    workers: HashSet<String>,
    validators: HashSet<String>,
}

impl EpochRoleRegistry {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            workers: HashSet::new(),
            validators: HashSet::new(),
        }
    }

    pub fn register_worker(&mut self, node_id: &str) -> Result<(), &'static str> {
        if self.validators.contains(node_id) {
            return Err("Violação de INV-I-10: Nó já registrado como validador neste epoch");
        }
        self.workers.insert(node_id.to_string());
        Ok(())
    }

    pub fn register_validator(&mut self, node_id: &str) -> Result<(), &'static str> {
        if self.workers.contains(node_id) {
            return Err("Violação de INV-I-10: Nó já registrado como worker/executor neste epoch");
        }
        self.validators.insert(node_id.to_string());
        Ok(())
    }
}

pub fn run_test_i10() -> FalsifierResult {
    let mut registry = EpochRoleRegistry::new(42);
    let worker_node = "node-gpu-east-1";
    let validator_node = "node-val-west-1";

    let w_ok = registry.register_worker(worker_node).is_ok();
    let v_ok = registry.register_validator(validator_node).is_ok();
    let valid_ok = w_ok && v_ok;

    // Falsificador 1: Worker tentando registrar como validador no mesmo epoch
    let f1_worker_as_val_rejected = registry.register_validator(worker_node).is_err();

    // Falsificador 2: Validador tentando registrar como worker no mesmo epoch
    let f2_val_as_worker_rejected = registry.register_worker(validator_node).is_err();

    FalsifierResult::evaluate(
        InvariantId::I10,
        valid_ok,
        f1_worker_as_val_rejected && f2_val_as_worker_rejected,
        "Papéis de Worker e Validador estritamente disjuntos por epoch",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i10_falsifier() {
        let res = run_test_i10();
        assert!(res.passed);
    }
}
