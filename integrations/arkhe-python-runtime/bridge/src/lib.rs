//! Import-free ABI for Python/Wasmtime, sharing the existing Rust MMR verifier
//! and exposing non-blocking fused perception snapshots from `arkhe-perception`.
#[cfg(feature = "ethercat")]
pub mod ethercat;

#[cfg(feature = "perception")]
use arkhe_perception::{
    fuse_proprioceptive_and_vision, FusedPerceptionSnapshot, ImuSample, ProprioceptiveEkf,
    TemporalAlignmentValidator, VisionSnapshot, DEFAULT_MAX_SKEW_NS,
    DEFAULT_VISION_STALE_THRESHOLD_NS,
};
#[cfg(feature = "mmr")]
use arkhe_verify_core::mmr::{verify_proof, ProofStep};
#[cfg(any(feature = "mmr", feature = "perception"))]
use serde::Deserialize;

#[cfg(feature = "mmr")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    leaf: Vec<u8>,
    leaf_count: u32,
    proof: Vec<ProofStep>,
    root: [u8; 32],
}

/// Requisição JSON para fusão não bloqueante de snapshot proprioceptivo + visão via ponte Python.
#[cfg(feature = "perception")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerceptionFusionRequest {
    pub imu: ImuSample,
    #[serde(default)]
    pub vision: Option<VisionSnapshot>,
    pub dt_s: f64,
    pub now_ns: u64,
    #[serde(default)]
    pub max_skew_ns: Option<u64>,
    #[serde(default)]
    pub vision_stale_threshold_ns: Option<u64>,
}

/// Executa um passo determinístico do EKF proprioceptivo e funde com o snapshot de visão,
/// retornando um `FusedPerceptionSnapshot` serializado em JSON para o runtime Python.
#[cfg(feature = "perception")]
pub fn fuse_perception_snapshot_json(bytes: &[u8]) -> Result<String, String> {
    let req: PerceptionFusionRequest =
        serde_json::from_slice(bytes).map_err(|e| format!("payload de percepção inválido: {e}"))?;
    let validator = TemporalAlignmentValidator::new(req.max_skew_ns.unwrap_or(DEFAULT_MAX_SKEW_NS));
    let mut ekf = ProprioceptiveEkf::new();
    let ekf_state = ekf.step(&req.imu, req.dt_s);
    let fused = fuse_proprioceptive_and_vision(
        &req.imu,
        &ekf_state,
        req.vision.as_ref(),
        req.now_ns,
        req.imu.timing.captured_at_ns,
        req.vision_stale_threshold_ns
            .unwrap_or(DEFAULT_VISION_STALE_THRESHOLD_NS),
        &validator,
    );
    let snapshot = FusedPerceptionSnapshot {
        vision_stale: fused.vision_stale(),
        skew_rejected: fused.skew_rejected(),
        proprioceptive: fused,
        vision: req.vision,
        skew_rejections_total: validator.rejected_count(),
        camera_fault_count: u64::from(req.vision.as_ref().is_some_and(|v| !v.camera_online)),
        mcu_packets_produced: fused.sequence,
    };
    serde_json::to_string(&snapshot)
        .map_err(|e| format!("falha ao serializar snapshot fundido: {e}"))
}

#[cfg(feature = "mmr")]
pub fn verify_json(bytes: &[u8]) -> i32 {
    let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
        return -1;
    };
    match verify_proof(
        &request.leaf,
        request.leaf_count as usize,
        &request.proof,
        &request.root,
    ) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -1,
    }
}

// Each Python call creates a fresh single-threaded instance. The host owns writes
// before verification; no borrowed view escapes this function or overlaps a write.
#[cfg(all(feature = "mmr", target_arch = "wasm32"))]
mod abi {
    const CAPACITY: usize = 65_536;
    static mut INPUT: [u8; CAPACITY] = [0; CAPACITY];

    #[no_mangle]
    pub extern "C" fn arkhe_abi_version() -> u32 {
        1
    }
    #[no_mangle]
    pub extern "C" fn arkhe_input_ptr() -> *mut u8 {
        core::ptr::addr_of_mut!(INPUT).cast::<u8>()
    }
    #[no_mangle]
    pub extern "C" fn arkhe_input_capacity() -> usize {
        CAPACITY
    }
    #[no_mangle]
    pub extern "C" fn arkhe_verify_mmr(length: usize) -> i32 {
        if length > CAPACITY {
            return -1;
        }
        // SAFETY: the fixed buffer is initialized and length is bounded above.
        let bytes = unsafe { core::slice::from_raw_parts(arkhe_input_ptr(), length) };
        super::verify_json(bytes)
    }
}

#[cfg(all(test, feature = "mmr"))]
mod tests {
    #[test]
    fn real_proof_and_tampering() {
        let leaves = vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
        let (root, proof) = arkhe_verify_core::mmr::build_root_and_proof(&leaves, 1).unwrap();
        let mut request =
            serde_json::json!({"leaf": leaves[1], "leaf_count": 3, "proof": proof, "root": root});
        assert_eq!(
            super::verify_json(&serde_json::to_vec(&request).unwrap()),
            1
        );
        request["leaf"] = serde_json::json!([0]);
        assert_eq!(
            super::verify_json(&serde_json::to_vec(&request).unwrap()),
            0
        );
        assert_eq!(super::verify_json(b"{}"), -1);
    }
}
