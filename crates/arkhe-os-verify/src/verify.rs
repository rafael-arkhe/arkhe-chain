use crate::gates::*;
use arkhe_os_core::types::GateResult;

pub fn verify_4_gates(data: &[u8]) -> GateResult {
    if let GateResult::Fail(err) = gate_sanitization(data) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_hash(data) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_signature(data) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_inclusion(data) {
        return GateResult::Fail(err);
    }
    GateResult::Pass
}
