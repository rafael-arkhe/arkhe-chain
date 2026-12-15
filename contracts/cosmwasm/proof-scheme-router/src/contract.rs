#[cfg(not(feature = "library"))]
use cosmwasm_std::entry_point;
use cosmwasm_std::{to_json_binary, Binary, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw2::set_contract_version;
use sha2::{Digest, Sha256};

use crate::error::ContractError;
use crate::msg::{
    EvaluateSchemeResponse, EvmProofPolicySnapshot, ExecuteMsg, InstantiateMsg, QueryMsg,
};
use crate::state::{
    Config, ProofSchemePolicy, ProofSchemeStatus, VerifierBackend, CONFIG, MODEL_SCHEMES,
    SCHEME_BN254_GROTH16, SCHEME_POLICIES,
};
use crate::verifiers::{decode_hex32, verify_proof_by_backend, verify_tee_co_attestation};

const CONTRACT_NAME: &str = "crates.io:proof-scheme-router";
const CONTRACT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Separador de domínio canônico para snapshots de política de esquemas do hub EVM.
pub const POLICY_SNAPSHOT_DOMAIN_PREFIX: &str = "ARKHE-EVM-HUB-PROOF-POLICY-SNAPSHOT-V2";

fn normalize_evm_address(addr: &str) -> Result<String, ContractError> {
    let trimmed = addr.trim();
    if trimmed.len() != 42 || !trimmed.starts_with("0x") {
        return Err(ContractError::InvalidEvmHub {
            reason: "endereço EVM deve possuir 42 caracteres iniciando com 0x".to_string(),
        });
    }
    if !trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ContractError::InvalidEvmHub {
            reason: "endereço EVM contém caracteres não hexadecimais".to_string(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn backend_tag(backend: &VerifierBackend) -> u8 {
    match backend {
        VerifierBackend::Bn254Groth16 => 1,
        VerifierBackend::Bls12381Groth16 => 2,
        VerifierBackend::PqHashStark => 3,
    }
}

fn status_tag(status: &ProofSchemeStatus) -> u8 {
    match status {
        ProofSchemeStatus::Active => 1,
        ProofSchemeStatus::Deprecated => 2,
        ProofSchemeStatus::Revoked => 3,
    }
}

/// Calcula o digest canônico separado por domínio de um `EvmProofPolicySnapshot`.
pub fn compute_policy_snapshot_digest(snapshot: &EvmProofPolicySnapshot) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(POLICY_SNAPSHOT_DOMAIN_PREFIX.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_chain_id.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.evm_hub_contract.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.target_chain_id.as_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.snapshot_nonce.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.issued_at.to_be_bytes());
    hasher.update(b"|");
    hasher.update(snapshot.expires_at.to_be_bytes());
    hasher.update(b"|policies:");
    hasher.update((snapshot.scheme_policies.len() as u64).to_be_bytes());
    for p in &snapshot.scheme_policies {
        hasher.update(b"|");
        hasher.update(p.scheme_id.as_bytes());
        hasher.update([backend_tag(&p.backend), status_tag(&p.status)]);
        hasher.update(p.sunset_timestamp.to_be_bytes());
        hasher.update([u8::from(p.requires_tee_co_attestation)]);
        hasher.update(p.pinned_image_id_hex.as_bytes());
        match &p.verifying_key {
            None => {
                hasher.update(b"|vk:none");
            }
            Some(vk) => {
                hasher.update(b"|vk:some");
                hasher.update((vk.alpha_g1.len() as u64).to_be_bytes());
                hasher.update(vk.alpha_g1.as_slice());
                hasher.update((vk.beta_g2.len() as u64).to_be_bytes());
                hasher.update(vk.beta_g2.as_slice());
                hasher.update((vk.gamma_g2.len() as u64).to_be_bytes());
                hasher.update(vk.gamma_g2.as_slice());
                hasher.update((vk.delta_g2.len() as u64).to_be_bytes());
                hasher.update(vk.delta_g2.as_slice());
                hasher.update((vk.ic.len() as u64).to_be_bytes());
                for pt in &vk.ic {
                    hasher.update((pt.len() as u64).to_be_bytes());
                    hasher.update(pt.as_slice());
                }
            }
        }
    }
    hasher.update(b"|bindings:");
    hasher.update((snapshot.model_bindings.len() as u64).to_be_bytes());
    for b in &snapshot.model_bindings {
        hasher.update(b"|");
        hasher.update(b.model_id.as_bytes());
        hasher.update(b"->");
        hasher.update(b.scheme_id.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    msg: InstantiateMsg,
) -> Result<Response, ContractError> {
    if msg.evm_hub_chain_id == 0 {
        return Err(ContractError::InvalidEvmHub {
            reason: "evm_hub_chain_id deve ser maior que zero".to_string(),
        });
    }
    if msg.hub_signer_pubkey.len() != 32 {
        return Err(ContractError::InvalidSignerPubkey {});
    }
    let normalized_hub = normalize_evm_address(&msg.evm_hub_contract)?;

    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    let config = Config {
        evm_hub_chain_id: msg.evm_hub_chain_id,
        evm_hub_contract: normalized_hub.clone(),
        hub_signer_pubkey: msg.hub_signer_pubkey,
        last_snapshot_nonce: 0,
        max_tee_age_secs: if msg.max_tee_age_secs == 0 {
            3600
        } else {
            msg.max_tee_age_secs
        },
        pinned_tee_measurements_hex: msg.pinned_tee_measurements_hex,
        authorized_tee_pubkeys_hex: msg.authorized_tee_pubkeys_hex,
    };
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new()
        .add_attribute("action", "instantiate_mirror_router")
        .add_attribute("evm_hub_chain_id", msg.evm_hub_chain_id.to_string())
        .add_attribute("evm_hub_contract", normalized_hub))
}

fn evaluate_policy(policy: &ProofSchemePolicy, now_secs: u64) -> EvaluateSchemeResponse {
    match policy.status {
        ProofSchemeStatus::Deprecated | ProofSchemeStatus::Revoked => EvaluateSchemeResponse {
            active: false,
            reason_code: "REJECTED_DEPRECATED_PROOF_SCHEME".into(),
            requires_tee_co_attestation: policy.requires_tee_co_attestation,
        },
        ProofSchemeStatus::Active => {
            if policy.sunset_timestamp != 0 && now_secs >= policy.sunset_timestamp {
                EvaluateSchemeResponse {
                    active: false,
                    reason_code: "REJECTED_DEPRECATED_PROOF_SCHEME".into(),
                    requires_tee_co_attestation: policy.requires_tee_co_attestation,
                }
            } else {
                EvaluateSchemeResponse {
                    active: true,
                    reason_code: "APPROVED".into(),
                    requires_tee_co_attestation: policy.requires_tee_co_attestation,
                }
            }
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(
    deps: DepsMut,
    env: Env,
    _info: MessageInfo,
    msg: ExecuteMsg,
) -> Result<Response, ContractError> {
    match msg {
        ExecuteMsg::SyncProofPolicySnapshot {
            snapshot,
            signature,
        } => {
            let mut config = CONFIG.load(deps.storage)?;

            // 1. Validação estrita de domínio do hub EVM e da cadeia de destino.
            if snapshot.evm_hub_chain_id != config.evm_hub_chain_id {
                return Err(ContractError::OutOfDomainSnapshot {
                    reason: format!(
                        "evm_hub_chain_id divergente: esperado {}, recebido {}",
                        config.evm_hub_chain_id, snapshot.evm_hub_chain_id
                    ),
                });
            }
            let snap_hub = normalize_evm_address(&snapshot.evm_hub_contract).map_err(|_| {
                ContractError::OutOfDomainSnapshot {
                    reason: "evm_hub_contract malformado".to_string(),
                }
            })?;
            if snap_hub != config.evm_hub_contract {
                return Err(ContractError::OutOfDomainSnapshot {
                    reason: format!(
                        "evm_hub_contract divergente: esperado {}, recebido {}",
                        config.evm_hub_contract, snap_hub
                    ),
                });
            }
            if snapshot.target_chain_id != env.block.chain_id {
                return Err(ContractError::OutOfDomainSnapshot {
                    reason: format!(
                        "target_chain_id divergente: esperado {}, recebido {}",
                        env.block.chain_id, snapshot.target_chain_id
                    ),
                });
            }

            // 2. Monotonicidade de nonce e janela de validade.
            if snapshot.snapshot_nonce <= config.last_snapshot_nonce {
                return Err(ContractError::StaleSnapshotNonce {
                    last: config.last_snapshot_nonce,
                    received: snapshot.snapshot_nonce,
                });
            }
            let now = env.block.time.seconds();
            if snapshot.expires_at <= now || snapshot.issued_at > snapshot.expires_at {
                return Err(ContractError::ExpiredSnapshot {
                    expires_at: snapshot.expires_at,
                    now,
                });
            }

            // 3. Verificação criptográfica Ed25519 do snapshot.
            if signature.len() != 64 {
                return Err(ContractError::InvalidSignature {});
            }
            let digest = compute_policy_snapshot_digest(&snapshot);
            let verified = deps
                .api
                .ed25519_verify(
                    &digest,
                    signature.as_slice(),
                    config.hub_signer_pubkey.as_slice(),
                )
                .unwrap_or(false);
            if !verified {
                return Err(ContractError::InvalidSignature {});
            }

            // 4. Aplicação atômica das políticas e vínculos espelhados.
            for policy in &snapshot.scheme_policies {
                if policy.scheme_id == SCHEME_BN254_GROTH16 && !policy.requires_tee_co_attestation {
                    return Err(ContractError::Bn254RequiresTeeCoAttestation {});
                }
                SCHEME_POLICIES.save(deps.storage, &policy.scheme_id, policy)?;
            }

            for binding in &snapshot.model_bindings {
                let policy = SCHEME_POLICIES
                    .may_load(deps.storage, &binding.scheme_id)?
                    .ok_or_else(|| ContractError::UnsupportedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    })?;
                let eval = evaluate_policy(&policy, now);
                if !eval.active {
                    return Err(ContractError::DeprecatedProofScheme {
                        scheme_id: binding.scheme_id.clone(),
                    });
                }
                MODEL_SCHEMES.save(deps.storage, &binding.model_id, &binding.scheme_id)?;
            }

            config.last_snapshot_nonce = snapshot.snapshot_nonce;
            CONFIG.save(deps.storage, &config)?;

            Ok(Response::new()
                .add_attribute("action", "sync_proof_policy_snapshot")
                .add_attribute("snapshot_nonce", snapshot.snapshot_nonce.to_string())
                .add_attribute("policies_count", snapshot.scheme_policies.len().to_string())
                .add_attribute("bindings_count", snapshot.model_bindings.len().to_string()))
        }
        ExecuteMsg::VerifyCoAttestedAction {
            model_id,
            proof_scheme_id,
            action_digest_hex,
            proof_envelope,
            public_inputs_hex,
            tee_attestation,
        } => {
            let config = CONFIG.load(deps.storage)?;
            if let Some(bound) = MODEL_SCHEMES.may_load(deps.storage, &model_id)? {
                if bound != proof_scheme_id {
                    return Err(ContractError::UnsupportedProofScheme {
                        scheme_id: proof_scheme_id,
                    });
                }
            }
            let policy = SCHEME_POLICIES
                .may_load(deps.storage, &proof_scheme_id)?
                .ok_or_else(|| ContractError::UnsupportedProofScheme {
                    scheme_id: proof_scheme_id.clone(),
                })?;

            let eval = evaluate_policy(&policy, env.block.time.seconds());
            if !eval.active {
                return Err(ContractError::DeprecatedProofScheme {
                    scheme_id: proof_scheme_id,
                });
            }

            let tee = tee_attestation.ok_or(ContractError::MissingTeeAttestation {})?;

            verify_proof_by_backend(
                &policy.backend,
                proof_envelope.as_slice(),
                &public_inputs_hex,
                &policy.pinned_image_id_hex,
            )?;

            let action_digest = decode_hex32(&action_digest_hex)
                .map_err(|reason| ContractError::InvalidProof { reason })?;
            let proof_digest_hash = blake3::hash(proof_envelope.as_slice());
            let mut proof_digest = [0u8; 32];
            proof_digest.copy_from_slice(proof_digest_hash.as_bytes());

            verify_tee_co_attestation(
                deps.api,
                &config,
                env.block.time.seconds(),
                &proof_scheme_id,
                &action_digest,
                &proof_digest,
                &tee,
            )?;

            Ok(Response::new()
                .add_attribute("action", "verify_co_attested_action")
                .add_attribute("model_id", model_id)
                .add_attribute("proof_scheme_id", proof_scheme_id)
                .add_attribute("decision", "APPROVED"))
        }
    }
}

#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> {
    match msg {
        QueryMsg::GetConfig {} => to_json_binary(&CONFIG.load(deps.storage)?),
        QueryMsg::GetSchemePolicy { scheme_id } => {
            to_json_binary(&SCHEME_POLICIES.may_load(deps.storage, &scheme_id)?)
        }
        QueryMsg::EvaluateScheme { scheme_id } => {
            let resp = match SCHEME_POLICIES.may_load(deps.storage, &scheme_id)? {
                None => EvaluateSchemeResponse {
                    active: false,
                    reason_code: "REJECTED_UNSUPPORTED_PROOF_SCHEME".into(),
                    requires_tee_co_attestation: true,
                },
                Some(policy) => evaluate_policy(&policy, env.block.time.seconds()),
            };
            to_json_binary(&resp)
        }
        QueryMsg::GetModelScheme { model_id } => {
            to_json_binary(&MODEL_SCHEMES.may_load(deps.storage, &model_id)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{ModelSchemeBinding, TeeAttestationEnvelope};
    use crate::state::{SCHEME_BLS12_381_GROTH16, SCHEME_PQ_STARK_HASH};
    use crate::verifiers::{
        derive_co_attestation_report_data, CO_ATTESTATION_DOMAIN, PQ_STARK_DOMAIN,
    };
    use cosmwasm_std::testing::{message_info, mock_dependencies, mock_env};
    use cosmwasm_std::{from_json, Addr, Timestamp};
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};

    const EVM_HUB_CHAIN_ID: u64 = 42161;
    const EVM_HUB_CONTRACT: &str = "0x1111111111111111111111111111111111111111";
    const MEASUREMENT_HEX: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PQ_IMAGE_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn hub_key() -> EdSigningKey {
        EdSigningKey::from_bytes(&[0x55u8; 32])
    }

    fn tee_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap()
    }

    fn tee_pubkey_hex(sk: &SigningKey) -> String {
        let vk = sk.verifying_key();
        let bytes = vk.to_encoded_point(true);
        bytes
            .as_bytes()
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    fn sign_policy_snapshot(key: &EdSigningKey, snapshot: &EvmProofPolicySnapshot) -> Binary {
        let digest = compute_policy_snapshot_digest(snapshot);
        Binary::from(key.sign(&digest).to_bytes().to_vec())
    }

    fn make_pq_proof(public_inputs: &[[u8; 32]]) -> Binary {
        let image_id = decode_hex32(PQ_IMAGE_HEX).unwrap();
        let trace_root = [0x33u8; 32];
        let fri_root = [0x44u8; 32];

        let mut seal_h = blake3::Hasher::new();
        seal_h.update(PQ_STARK_DOMAIN);
        seal_h.update(&image_id);
        seal_h.update(&trace_root);
        seal_h.update(&fri_root);
        for inp in public_inputs {
            seal_h.update(inp);
        }
        let query_seal = *seal_h.finalize().as_bytes();

        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&image_id);
        out.extend_from_slice(&trace_root);
        out.extend_from_slice(&fri_root);
        out.extend_from_slice(&query_seal);
        Binary::from(out)
    }

    fn make_tee_envelope(
        sk: &SigningKey,
        scheme_id: &str,
        action_digest: &[u8; 32],
        proof_bytes: &[u8],
        issued_at: u64,
    ) -> TeeAttestationEnvelope {
        let proof_digest: [u8; 32] = *blake3::hash(proof_bytes).as_bytes();
        let report_data =
            derive_co_attestation_report_data(scheme_id, action_digest, &proof_digest);
        let mut h = Sha256::new();
        h.update(CO_ATTESTATION_DOMAIN);
        h.update(MEASUREMENT_HEX.as_bytes());
        h.update(report_data);
        h.update(issued_at.to_be_bytes());
        let signing_digest: [u8; 32] = h.finalize().into();
        let sig: Signature = sk.sign_prehash(&signing_digest).unwrap();
        let normalized = sig.normalize_s().unwrap_or(sig);
        TeeAttestationEnvelope {
            measurement_hex: MEASUREMENT_HEX.to_string(),
            report_data: Binary::from(report_data.to_vec()),
            issued_at,
            attestor_pubkey_hex: tee_pubkey_hex(sk),
            signature: Binary::from(normalized.to_bytes().to_vec()),
        }
    }

    #[test]
    fn signed_evm_policy_snapshot_syncs_and_verifies_co_attested_pq_action() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Deprecated,
                    sunset_timestamp: env.block.time.seconds(),
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
                },
            ],
            model_bindings: vec![ModelSchemeBinding {
                model_id: "model-pq-1".to_string(),
                scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
            }],
        };

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .expect("snapshot assinado do hub EVM deve ser sincronizado");

        // Consulta confirma depreciação de BN254 e ativação de PQ STARK.
        let bn_eval: EvaluateSchemeResponse = from_json(
            query(
                deps.as_ref(),
                env.clone(),
                QueryMsg::EvaluateScheme {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                },
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!bn_eval.active);
        assert_eq!(bn_eval.reason_code, "REJECTED_DEPRECATED_PROOF_SCHEME");

        // Verifica ação co-atestada PQ STARK + TEE com política espelhada.
        let inp0 = [0x12u8; 32];
        let inp1 = [0x34u8; 32];
        let pq_proof = make_pq_proof(&[inp0, inp1]);
        let action_digest = [0x99u8; 32];
        let tee = make_tee_envelope(
            &tkey,
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_proof.as_slice(),
            env.block.time.seconds(),
        );

        execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-1".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex: action_digest.iter().map(|b| format!("{b:02x}")).collect(),
                proof_envelope: pq_proof,
                public_inputs_hex: vec![
                    inp0.iter().map(|b| format!("{b:02x}")).collect(),
                    inp1.iter().map(|b| format!("{b:02x}")).collect(),
                ],
                tee_attestation: Some(tee),
            },
        )
        .expect("ação co-atestada PQ STARK deve ser aprovada sob política espelhada");
    }

    #[test]
    fn rejects_out_of_domain_forged_and_bn254_without_tee_snapshots() {
        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let rogue_key = EdSigningKey::from_bytes(&[0x99u8; 32]);
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let base = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![ProofSchemePolicy {
                scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                backend: VerifierBackend::Bls12381Groth16,
                status: ProofSchemeStatus::Active,
                sunset_timestamp: 0,
                requires_tee_co_attestation: true,
                pinned_image_id_hex: String::new(),
                verifying_key: None,
            }],
            model_bindings: vec![],
        };

        // 1. Rejeita chainId EVM fora de domínio.
        let mut bad_chain = base.clone();
        bad_chain.evm_hub_chain_id = 137;
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_chain),
                snapshot: bad_chain,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

        // 2. Rejeita target_chain_id fora de domínio.
        let mut bad_target = base.clone();
        bad_target.target_chain_id = "cadeia-errada-1".to_string();
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_target),
                snapshot: bad_target,
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::OutOfDomainSnapshot { .. }));

        // 3. Rejeita assinatura forjada.
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&rogue_key, &base),
                snapshot: base.clone(),
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::InvalidSignature {});

        // 4. Rejeita BN254 sem co-atestação TEE mesmo se assinado pelo hub.
        let mut bad_bn = base;
        bad_bn.scheme_policies = vec![ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: false,
            pinned_image_id_hex: String::new(),
            verifying_key: None,
        }];
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &bad_bn),
                snapshot: bad_bn,
            },
        )
        .unwrap_err();
        assert_eq!(err, ContractError::Bn254RequiresTeeCoAttestation {});
    }

    #[test]
    fn rejects_forged_groth16_and_pq_stark_envelopes() {
        use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1, G2Affine as BlsG2};
        use ark_bn254::{Fr as BnFr, G1Affine as BnG1, G2Affine as BnG2};
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::PrimeField;
        use ark_serialize::CanonicalSerialize;

        let mut deps = mock_dependencies();
        let mut env = mock_env();
        env.block.chain_id = "cosmos-mirror-1".to_string();
        env.block.time = Timestamp::from_seconds(1_800_000_000);

        let hkey = hub_key();
        let tkey = tee_key();
        let info = message_info(&Addr::unchecked("relayer"), &[]);

        instantiate(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            InstantiateMsg {
                evm_hub_chain_id: EVM_HUB_CHAIN_ID,
                evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
                hub_signer_pubkey: Binary::from(hkey.verifying_key().to_bytes().to_vec()),
                max_tee_age_secs: 3600,
                pinned_tee_measurements_hex: vec![MEASUREMENT_HEX.to_string()],
                authorized_tee_pubkeys_hex: vec![tee_pubkey_hex(&tkey)],
            },
        )
        .unwrap();

        let snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: env.block.chain_id.clone(),
            snapshot_nonce: 1,
            issued_at: env.block.time.seconds(),
            expires_at: env.block.time.seconds() + 3600,
            scheme_policies: vec![
                ProofSchemePolicy {
                    scheme_id: SCHEME_BN254_GROTH16.to_string(),
                    backend: VerifierBackend::Bn254Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                    backend: VerifierBackend::Bls12381Groth16,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: String::new(),
                    verifying_key: None,
                },
                ProofSchemePolicy {
                    scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                    backend: VerifierBackend::PqHashStark,
                    status: ProofSchemeStatus::Active,
                    sunset_timestamp: 0,
                    requires_tee_co_attestation: true,
                    pinned_image_id_hex: PQ_IMAGE_HEX.to_string(),
                    verifying_key: None,
                },
            ],
            model_bindings: vec![],
        };

        execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::SyncProofPolicySnapshot {
                signature: sign_policy_snapshot(&hkey, &snap),
                snapshot: snap,
            },
        )
        .unwrap();

        let inp0 = [0x01u8; 32];
        let inp1 = [0x02u8; 32];
        let public_inputs_hex = vec![
            inp0.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            inp1.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        ];
        let action_digest = [0x77u8; 32];
        let action_digest_hex: String = action_digest.iter().map(|b| format!("{b:02x}")).collect();

        // 1. Prova BN254 forjada contra chaves hardcoded: A = (6 + 5*x0 + 7*x1)*G1, B = G2, C = G1.
        let bn_x0 = BnFr::from_be_bytes_mod_order(&inp0);
        let bn_x1 = BnFr::from_be_bytes_mod_order(&inp1);
        let bn_g1 = BnG1::generator().into_group();
        let bn_a =
            (bn_g1 * (BnFr::from(6u64) + BnFr::from(5u64) * bn_x0 + BnFr::from(7u64) * bn_x1))
                .into_affine();
        let mut bn_forged = Vec::with_capacity(128);
        bn_a.serialize_compressed(&mut bn_forged).unwrap();
        BnG2::generator()
            .serialize_compressed(&mut bn_forged)
            .unwrap();
        BnG1::generator()
            .serialize_compressed(&mut bn_forged)
            .unwrap();
        let bn_tee = make_tee_envelope(
            &tkey,
            SCHEME_BN254_GROTH16,
            &action_digest,
            &bn_forged,
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bn-forged".to_string(),
                proof_scheme_id: SCHEME_BN254_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: Binary::from(bn_forged),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(bn_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 2. Prova BLS12-381 forjada contra chaves hardcoded: A = (6 + 5*x0 + 7*x1)*G1, B = G2, C = G1.
        let bls_x0 = BlsFr::from_be_bytes_mod_order(&inp0);
        let bls_x1 = BlsFr::from_be_bytes_mod_order(&inp1);
        let bls_g1 = BlsG1::generator().into_group();
        let bls_a = (bls_g1
            * (BlsFr::from(6u64) + BlsFr::from(5u64) * bls_x0 + BlsFr::from(7u64) * bls_x1))
            .into_affine();
        let mut bls_forged = Vec::with_capacity(192);
        bls_a.serialize_compressed(&mut bls_forged).unwrap();
        BlsG2::generator()
            .serialize_compressed(&mut bls_forged)
            .unwrap();
        BlsG1::generator()
            .serialize_compressed(&mut bls_forged)
            .unwrap();
        let bls_tee = make_tee_envelope(
            &tkey,
            SCHEME_BLS12_381_GROTH16,
            &action_digest,
            &bls_forged,
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env.clone(),
            info.clone(),
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-bls-forged".to_string(),
                proof_scheme_id: SCHEME_BLS12_381_GROTH16.to_string(),
                action_digest_hex: action_digest_hex.clone(),
                proof_envelope: Binary::from(bls_forged),
                public_inputs_hex: public_inputs_hex.clone(),
                tee_attestation: Some(bls_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));

        // 3. Envelope PQ STARK fabricado localmente via hash-only deve falhar fechado.
        let pq_forged = make_pq_proof(&[inp0, inp1]);
        let pq_tee = make_tee_envelope(
            &tkey,
            SCHEME_PQ_STARK_HASH,
            &action_digest,
            pq_forged.as_slice(),
            env.block.time.seconds(),
        );
        let err = execute(
            deps.as_mut(),
            env,
            info,
            ExecuteMsg::VerifyCoAttestedAction {
                model_id: "model-pq-forged".to_string(),
                proof_scheme_id: SCHEME_PQ_STARK_HASH.to_string(),
                action_digest_hex,
                proof_envelope: pq_forged,
                public_inputs_hex,
                tee_attestation: Some(pq_tee),
            },
        )
        .unwrap_err();
        assert!(matches!(err, ContractError::InvalidProof { .. }));
    }

    #[test]
    fn policy_verifying_key_serialization_and_digest_binding_seam() {
        use crate::state::Groth16VerifyingKey;

        assert_eq!(
            POLICY_SNAPSHOT_DOMAIN_PREFIX,
            "ARKHE-EVM-HUB-PROOF-POLICY-SNAPSHOT-V2"
        );

        let vk = Groth16VerifyingKey {
            alpha_g1: Binary::from(vec![0x01; 32]),
            beta_g2: Binary::from(vec![0x02; 64]),
            gamma_g2: Binary::from(vec![0x03; 64]),
            delta_g2: Binary::from(vec![0x04; 64]),
            ic: vec![
                Binary::from(vec![0x05; 32]),
                Binary::from(vec![0x06; 32]),
                Binary::from(vec![0x07; 32]),
            ],
        };

        let policy_with_vk = ProofSchemePolicy {
            scheme_id: SCHEME_BN254_GROTH16.to_string(),
            backend: VerifierBackend::Bn254Groth16,
            status: ProofSchemeStatus::Active,
            sunset_timestamp: 0,
            requires_tee_co_attestation: true,
            pinned_image_id_hex: String::new(),
            verifying_key: Some(vk.clone()),
        };

        // Round-trip JSON da política com chave de verificação.
        let encoded = to_json_binary(&policy_with_vk).unwrap();
        let decoded: ProofSchemePolicy = from_json(&encoded).unwrap();
        assert_eq!(decoded, policy_with_vk);

        let base_snap = EvmProofPolicySnapshot {
            evm_hub_chain_id: EVM_HUB_CHAIN_ID,
            evm_hub_contract: EVM_HUB_CONTRACT.to_string(),
            target_chain_id: "cosmos-mirror-1".to_string(),
            snapshot_nonce: 1,
            issued_at: 1_800_000_000,
            expires_at: 1_800_003_600,
            scheme_policies: vec![policy_with_vk],
            model_bindings: vec![],
        };
        let base_digest = compute_policy_snapshot_digest(&base_snap);

        // Remover a VK deve alterar o digest do snapshot.
        let mut snap_none = base_snap.clone();
        snap_none.scheme_policies[0].verifying_key = None;
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_none));

        // Alterar alpha_g1 deve alterar o digest do snapshot.
        let mut snap_alpha = base_snap.clone();
        let mut vk_alpha = vk.clone();
        vk_alpha.alpha_g1 = Binary::from(vec![0xff; 32]);
        snap_alpha.scheme_policies[0].verifying_key = Some(vk_alpha);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_alpha));

        // Alterar delta_g2 deve alterar o digest do snapshot.
        let mut snap_delta = base_snap.clone();
        let mut vk_delta = vk.clone();
        vk_delta.delta_g2 = Binary::from(vec![0xfe; 64]);
        snap_delta.scheme_policies[0].verifying_key = Some(vk_delta);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_delta));

        // Alterar um ponto IC deve alterar o digest do snapshot.
        let mut snap_ic = base_snap;
        let mut vk_ic = vk;
        vk_ic.ic[1] = Binary::from(vec![0xfd; 32]);
        snap_ic.scheme_policies[0].verifying_key = Some(vk_ic);
        assert_ne!(base_digest, compute_policy_snapshot_digest(&snap_ic));
    }
}
