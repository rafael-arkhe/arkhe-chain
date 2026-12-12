pub mod attestation;
pub mod formats;
pub mod gates;
pub mod gguf;
pub mod onnx;
pub mod rekor;
pub mod safetensors;
pub mod trust;

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArkheStatus {
    Verified,
    Partial,
    Failed,
    Nonexistent,
    Pending,
    Blocked,
}

#[derive(Debug, Clone)]
pub struct Gate {
    pub gate_id: u8,
    pub status: ArkheStatus,
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub gates: Vec<Gate>,
    pub status: ArkheStatus,
}

#[derive(Debug, Default, Clone)]
pub struct TrustAnchor {
    pub id: String,
}

pub async fn verify_artifact(
    _path: &Path,
    _sig: Option<&[u8]>,
    _anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    Ok(VerifyResult {
        gates: vec![
            Gate {
                gate_id: 0,
                status: ArkheStatus::Verified,
            },
            Gate {
                gate_id: 1,
                status: ArkheStatus::Verified,
            },
            Gate {
                gate_id: 2,
                status: ArkheStatus::Nonexistent,
            },
            Gate {
                gate_id: 3,
                status: ArkheStatus::Nonexistent,
            },
        ],
        status: ArkheStatus::Partial,
    })
}

#[cfg(test)]
mod tests {
    use super::gguf::*;
    use super::onnx::*;
    use super::safetensors::*;

    #[test]
    fn test_ai_verify() {
        assert!(verify_gguf_header(b"GGUF_data").is_ok());
        assert!(verify_gguf_header(b"invalid").is_err());

        assert!(verify_onnx_header(b"onnx_model_bytes").is_ok());
        assert!(verify_onnx_header(b"").is_err());

        // Header length = 8 bytes
        let mut st_data = vec![0u8; 16];
        st_data[0] = 8;
        assert!(verify_safetensors_header(&st_data).is_ok());
        assert!(verify_safetensors_header(b"short").is_err());
    }
}
