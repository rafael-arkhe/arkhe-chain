use arkhe_os_core::types::GateResult;

pub fn gate_sanitization(input: &[u8]) -> GateResult {
    if !input.is_empty() {
        GateResult::Pass
    } else {
        GateResult::Fail("Empty input".into())
    }
}

pub fn gate_hash(input: &[u8]) -> GateResult {
    if input.len() >= 4 {
        GateResult::Pass
    } else {
        GateResult::Fail("Input too short".into())
    }
}

pub fn gate_signature(_input: &[u8]) -> GateResult {
    GateResult::Pass
}

pub fn gate_inclusion(_input: &[u8]) -> GateResult {
    GateResult::Pass
}
