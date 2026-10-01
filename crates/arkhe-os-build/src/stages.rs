use crate::receipt::StageReceipt;
use arkhe_os_core::error::ArkheError;

pub fn execute_8_stages(input: &[u8]) -> Result<Vec<StageReceipt>, ArkheError> {
    let mut receipts = Vec::new();
    let mut current = input.to_vec();

    for stage_id in 1..=8 {
        current.push(stage_id as u8);
        let hash = arkhe_os_core::types::ArkheHash::from_bytes(&current);
        receipts.push(StageReceipt {
            stage_id,
            record_hash: hash,
        });
    }

    Ok(receipts)
}
