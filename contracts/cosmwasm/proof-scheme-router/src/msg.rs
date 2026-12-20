use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Binary;

#[cfg(not(target_arch = "wasm32"))]
use crate::state::Config;
use crate::state::ProofSchemePolicy;

#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço de governança autorizado a registrar ou remover contratos verificadores.
    #[serde(default)]
    pub governance: Option<String>,
    /// Identificador EIP-155 da cadeia onde reside o hub EVM autoritativo.
    pub evm_hub_chain_id: u64,
    /// Endereço canônico (`0x` + 40 hex) do hub EVM autoritativo.
    pub evm_hub_contract: String,
    /// Chave pública Ed25519 (32 bytes) autorizada a assinar snapshots do hub EVM.
    pub hub_signer_pubkey: Binary,
    pub max_tee_age_secs: u64,
    pub pinned_tee_measurements_hex: Vec<String>,
    pub authorized_tee_pubkeys_hex: Vec<String>,
}

/// Vínculo `(model_id -> scheme_id)` incluído em um snapshot assinado do hub EVM.
#[cw_serde]
pub struct ModelSchemeBinding {
    pub model_id: String,
    pub scheme_id: String,
}

/// Snapshot assinado de políticas de esquemas de prova emitido pelo hub EVM.
#[cw_serde]
pub struct EvmProofPolicySnapshot {
    pub evm_hub_chain_id: u64,
    pub evm_hub_contract: String,
    /// Cadeia CosmWasm de destino (deve coincidir exatamente com `env.block.chain_id`).
    pub target_chain_id: String,
    /// Nonce estritamente monotônico do snapshot.
    pub snapshot_nonce: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scheme_policies: Vec<ProofSchemePolicy>,
    pub model_bindings: Vec<ModelSchemeBinding>,
}

/// Pacote de co-atestação TEE WAVS/SGX submetido junto à prova ZK/PQ.
#[cw_serde]
pub struct TeeAttestationEnvelope {
    /// Identificador canônico de 32 bytes (hex normalizado) do workload atestado pelo enclave TEE.
    pub workload_id: String,
    /// Medição fixada do enclave (`MRTD` ou `MRENCLAVE`) em hexadecimal.
    pub measurement_hex: String,
    /// `report_data` de 64 bytes derivado de `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme || action || workload_id || proof)`.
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
    /// Transfere a autoridade de governança do roteador para um novo endereço validado.
    SetGovernance { new_governance: String },
    /// Sincroniza políticas de esquemas de prova e vínculos de modelos a partir de um
    /// snapshot assinado emitido pelo hub de governança EVM.
    SyncProofPolicySnapshot {
        snapshot: EvmProofPolicySnapshot,
        signature: Binary,
    },
    /// Verifica localmente uma ação co-atestada (prova ZK/PQ + TEE WAVS/SGX) usando
    /// exclusivamente as políticas espelhadas do hub EVM, exigindo vínculo simultâneo de `workload_id`.
    VerifyCoAttestedAction {
        model_id: String,
        proof_scheme_id: String,
        action_digest_hex: String,
        /// Identificador canônico de 32 bytes (hex normalizado) do workload vinculado
        /// simultaneamente a `public_inputs[1]` da prova ZK/PQ e à atestação TEE WAVS/SGX.
        workload_id: String,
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
