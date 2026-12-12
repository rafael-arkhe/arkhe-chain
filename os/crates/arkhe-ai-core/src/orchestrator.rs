use arkhe_os_core::error::ArkheError;

pub struct FailClosedOrchestrator {
    pub lock_points: usize,
}

impl Default for FailClosedOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

impl FailClosedOrchestrator {
    pub fn new() -> Self {
        Self { lock_points: 4 }
    }

    pub fn execute(&self, request: &[u8]) -> Result<Vec<u8>, ArkheError> {
        if request.is_empty() {
            return Err(ArkheError::VerificationFailed(
                "Lock point 1: empty request".into(),
            ));
        }
        Ok(request.to_vec())
    }
}
