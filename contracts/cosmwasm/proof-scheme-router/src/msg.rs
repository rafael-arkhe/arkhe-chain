use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

use crate::state::{ProofSchemeStatus, StarkVerifierParams, VerifierBackend};
#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
use crate::state::{Config, ProofSchemePolicy};

#[cw_serde]
pub struct InstantiateMsg {
    pub governance: String,
    pub max_tee_age_secs: u64,
    pub pinned_tee_measurements_hex: Vec<String>,
    pub authorized_tee_pubkeys_hex: Vec<String>,
}

/// Pacote de co-atestação TEE WAVS/SGX submetido junto à prova ZK/PQ.
#[cw_serde]
pub struct TeeAttestationEnvelope {
    /// Medição fixada do enclave (`MRTD` ou `MRENCLAVE`) em hexadecimal.
    pub measurement_hex: String,
    /// `report_data` de 64 bytes derivado de `BLAKE3("ARKHE-TEE-COATTEST-V1" || scheme || action || proof)`.
    pub report_data: Binary,
    /// Timestamp UNIX (segundos) de emissão da atestação.
    pub issued_at: u64,
    /// Chave pública secp256k1 do atestador WAVS/SGX autorizado (hex comprimido 33 bytes ou 65 bytes).
    pub attestor_pubkey_hex: String,
    /// Assinatura secp256k1 compacta de 64 bytes (`r || s`).
    pub signature: Binary,
}

#[cw_serde]
pub enum ExecuteMsg {
    RegisterSchemePolicy {
        scheme_id: String,
        backend: VerifierBackend,
        status: ProofSchemeStatus,
        sunset_timestamp: u64,
        requires_tee_co_attestation: bool,
        pinned_image_id_hex: String,
        #[serde(default)]
        verifying_key: Option<Binary>,
        #[serde(default)]
        stark_params: Option<StarkVerifierParams>,
    },
    DeprecateScheme {
        scheme_id: String,
    },
    RevokeScheme {
        scheme_id: String,
    },
    BindModelScheme {
        model_id: String,
        scheme_id: String,
    },
    VerifyCoAttestedAction {
        model_id: String,
        proof_scheme_id: String,
        action_digest_hex: String,
        proof_envelope: Binary,
        public_inputs_hex: Vec<String>,
        tee_attestation: Option<TeeAttestationEnvelope>,
    },
}

#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    #[returns(Config)]
    GetConfig {},

    #[returns(Option<ProofSchemePolicy>)]
    GetSchemePolicy { scheme_id: String },

    #[returns(EvaluateSchemeResponse)]
    EvaluateScheme { scheme_id: String },

    #[returns(Option<String>)]
    GetModelScheme { model_id: String },
}

#[cw_serde]
pub struct EvaluateSchemeResponse {
    pub active: bool,
    pub reason_code: String,
    pub requires_tee_co_attestation: bool,
}
