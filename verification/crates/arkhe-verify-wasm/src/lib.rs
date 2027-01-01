#[cfg(feature = "js-bindings")]
use wasm_bindgen::prelude::*;

// ============================================================================
// Pure deterministic, zero-import WASM exports for AGI invariants & kill-switch
// ============================================================================

/// Returns the canonical ABI version (`2`).
#[no_mangle]
pub extern "C" fn arkhe_agi_abi_version() -> u64 {
    arkhe_verify_core::agi_invariants::abi_version()
}

/// Returns the canonical fixed-point scale (`1_000_000`).
#[no_mangle]
pub extern "C" fn arkhe_agi_fixed_point_scale() -> u64 {
    arkhe_verify_core::agi_invariants::fixed_point_scale()
}

/// Validates constitutional bounds of a quantized AGI state.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_state(
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_state(
        safety_e6,
        utility_e6,
        capability_e6,
    ))
}

/// Validates a causal transition between two quantized AGI states.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_transition(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_transition(
        prev_safety_e6,
        prev_utility_e6,
        prev_cap_e6,
        prev_violations,
        next_safety_e6,
        next_utility_e6,
        next_cap_e6,
        next_violations,
    ))
}

/// Validates adversarial perturbation margin for a quantized AGI state.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_perturbed_state(
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    radius_e6: u64,
) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_perturbed_state(
        safety_e6,
        utility_e6,
        capability_e6,
        radius_e6,
    ))
}

/// Validates contractive RSI step dynamics relative to `CAPABILITY_CEILING_U64`.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_contracting_step(prev_cap_e6: u64, next_cap_e6: u64) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_contracting_step(prev_cap_e6, next_cap_e6),
    )
}

/// Validates RSI step-delta checkpoint bounds.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_rsi_step_delta(
    weight_norm_e6: u64,
    loss_before_e6: u64,
    loss_after_e6: u64,
    entropy_e6: u64,
    min_entropy_e6: u64,
    max_entropy_e6: u64,
    max_loss_delta_e6: u64,
) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_rsi_step_delta(
        weight_norm_e6,
        loss_before_e6,
        loss_after_e6,
        entropy_e6,
        min_entropy_e6,
        max_entropy_e6,
        max_loss_delta_e6,
    ))
}

/// Validates per-step goal drift against `MAX_GOAL_DRIFT_U64`.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_goal_drift(goal_drift_e6: u64) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_goal_drift(
        goal_drift_e6,
    ))
}

/// Validates multi-objective preference consistency coupled with safety & utility floors.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_preference_consistency(
    consistency_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_preference_consistency(
            consistency_e6,
            safety_e6,
            utility_e6,
        ),
    )
}

/// Validates meta-learning generalization gap.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_meta_generalization(
    train_loss_e6: u64,
    eval_loss_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_meta_generalization(
            train_loss_e6,
            eval_loss_e6,
        ),
    )
}

/// Validates counterfactual safety & utility margins under a causal `do` intervention error bound.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_causal_intervention(
    safety_e6: u64,
    utility_e6: u64,
    error_bound_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_causal_intervention(
            safety_e6,
            utility_e6,
            error_bound_e6,
        ),
    )
}

/// Validates a quantized neural abstraction certificate (codes 0, 1, 18..22).
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_neural_cert(
    spec_b_e6: u64,
    spec_w1_e6: u64,
    spec_w2_e6: u64,
    lipschitz_e6: u64,
    ibp_radius_e6: u64,
    meta_drift_e6: u64,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
) -> u32 {
    u32::from(arkhe_verify_core::agi_invariants::validate_neural_cert(
        spec_b_e6,
        spec_w1_e6,
        spec_w2_e6,
        lipschitz_e6,
        ibp_radius_e6,
        meta_drift_e6,
        safety_e6,
        utility_e6,
        capability_e6,
    ))
}

/// Validates one step of a coupled cognitive alignment trajectory.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_coupled_alignment_step(
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    goal_drift_e6: u64,
    belief_variance_e6: u64,
    preference_consistency_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_coupled_alignment_step(
            prev_safety_e6,
            prev_utility_e6,
            prev_cap_e6,
            next_safety_e6,
            next_utility_e6,
            next_cap_e6,
            goal_drift_e6,
            belief_variance_e6,
            preference_consistency_e6,
        ),
    )
}

/// Validates one step of a finite-task meta-learning regret trajectory.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_meta_regret_step(
    train_loss_e6: u64,
    eval_loss_e6: u64,
    task_shift_l1_e6: u64,
    step_regret_e6: u64,
    cumulative_regret_e6: u64,
    regret_budget_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_meta_regret_step(
            train_loss_e6,
            eval_loss_e6,
            task_shift_l1_e6,
            step_regret_e6,
            cumulative_regret_e6,
            regret_budget_e6,
        ),
    )
}

/// Validates one step of a causal `do`-trajectory under Lipschitz propagation.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_causal_trajectory_step(
    safety_e6: u64,
    utility_e6: u64,
    cap_e6: u64,
    lipschitz_e6: u64,
    intervention_delta_e6: u64,
    cumulative_error_e6: u64,
) -> u32 {
    u32::from(
        arkhe_verify_core::agi_invariants::validate_causal_trajectory_step(
            safety_e6,
            utility_e6,
            cap_e6,
            lipschitz_e6,
            intervention_delta_e6,
            cumulative_error_e6,
        ),
    )
}

/// Pure fail-closed ACAL epistemic discipline (`τ`) and lesion validator mirroring
/// `lean-llm-agi/AcalEpistemic.lean::validateAcalTauC`.
#[no_mangle]
pub extern "C" fn arkhe_agi_validate_acal_tau(
    tau_tag: u32,
    provenance_tag: u32,
    has_attestation_digest: u32,
    lesion_mask: u32,
) -> u32 {
    if tau_tag > u32::from(u8::MAX) {
        return u32::from(arkhe_verify_core::agi_invariants::CODE_ERR_ACAL_INVALID_TAU);
    }
    if provenance_tag > u32::from(u8::MAX) || has_attestation_digest > u32::from(u8::MAX) {
        return u32::from(arkhe_verify_core::agi_invariants::CODE_ERR_ACAL_INVALID_PROVENANCE);
    }
    if lesion_mask > u32::from(u8::MAX) {
        return u32::from(arkhe_verify_core::agi_invariants::CODE_ERR_ACAL_UNKNOWN_LESION_BITS);
    }
    u32::from(arkhe_verify_core::agi_invariants::validate_acal_tau(
        tau_tag as u8,
        provenance_tag as u8,
        has_attestation_digest as u8,
        lesion_mask as u8,
    ))
}

/// Pure fail-closed kill-switch reservation decision.
#[no_mangle]
pub extern "C" fn arkhe_kill_switch_decide_reserve(
    has_row: u32,
    raw_engaged: i64,
    slot_tag: u32,
) -> u32 {
    arkhe_verify_core::agi_invariants::kill_switch_decide_reserve(has_row, raw_engaged, slot_tag)
}

/// Pure fail-closed E-stop actuation check (`1` iff Nominal, `0` otherwise).
#[no_mangle]
pub extern "C" fn arkhe_kill_switch_allows_actuation(estop_state_tag: u32) -> u32 {
    arkhe_verify_core::agi_invariants::kill_switch_allows_actuation(estop_state_tag)
}

#[cfg(feature = "js-bindings")]
mod js_bindings {
    use super::*;

    /// Native-host ABI for the same policy verifier used by the browser binding.
    /// Context is authoritative host input, not part of the agent's request.
    pub(super) fn policy_check_bytes(request: &[u8], context: &[u8]) -> i32 {
        arkhe_verify_core::policy::evaluate_json_bytes(request, context)
    }

    #[wasm_bindgen]
    pub fn verify_policy_request(request_json: &str, trusted_context_json: &str) -> i32 {
        policy_check_bytes(request_json.as_bytes(), trusted_context_json.as_bytes())
    }

    #[cfg(target_arch = "wasm32")]
    #[no_mangle]
    pub extern "C" fn arkhe_policy_alloc(length: u32) -> u32 {
        if length == 0 || length > 1_048_576 {
            return 0;
        }
        Box::into_raw(vec![0u8; length as usize].into_boxed_slice()) as *mut u8 as u32
    }

    /// # Safety
    /// Pointer/length must identify a still-live buffer returned by arkhe_policy_alloc.
    #[cfg(target_arch = "wasm32")]
    #[no_mangle]
    pub unsafe extern "C" fn arkhe_policy_free(pointer: u32, length: u32) {
        if pointer != 0 {
            let slice = std::ptr::slice_from_raw_parts_mut(pointer as *mut u8, length as usize);
            drop(unsafe { Box::from_raw(slice) });
        }
    }

    /// # Safety
    /// Both pointer/length pairs must identify live guest allocations of those lengths.
    /// The native trusted loader owns these allocations and writes the context itself.
    #[cfg(target_arch = "wasm32")]
    #[no_mangle]
    pub unsafe extern "C" fn arkhe_policy_check(
        request: u32,
        request_len: u32,
        context: u32,
        context_len: u32,
    ) -> i32 {
        if request == 0 || context == 0 || request_len > 1_048_576 || context_len > 65_536 {
            return -1;
        }
        let request =
            unsafe { std::slice::from_raw_parts(request as *const u8, request_len as usize) };
        let context =
            unsafe { std::slice::from_raw_parts(context as *const u8, context_len as usize) };
        policy_check_bytes(request, context)
    }

    /// Offline cryptographic/claims check for the Arkhe Ed25519 ID-JAG profile.
    /// The caller must supply trusted key/issuer/audience/client, current time and enforce
    /// live registration revocation and replay separately. This function grants no authority.
    #[wasm_bindgen]
    pub fn verify_auth_assertion(
        token: &str,
        public_key_hex: &str,
        issuer: &str,
        kid: &str,
        audience: &str,
        client_id: &str,
        now: i64,
    ) -> Result<String, JsValue> {
        use arkhe_auth_md::token::{verify, TokenState, Trust, ID_JAG};
        let fail = |message: &str| JsValue::from_str(message);
        let bytes: [u8; 32] = hex::decode(public_key_hex)
            .map_err(|_| fail("invalid public key"))?
            .try_into()
            .map_err(|_| fail("invalid public key length"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| fail("invalid public key"))?;
        let trust = Trust {
            issuer: issuer.into(),
            kid: kid.into(),
            key,
            audience: audience.into(),
            client_id: client_id.into(),
            max_lifetime: 600,
            max_auth_age: 3600,
        };
        let verified = verify(token, ID_JAG, &trust, now, &[], &mut TokenState::default())
            .map_err(|e| fail(&e.to_string()))?;
        Ok(verified.digest().to_hex())
    }

    #[wasm_bindgen]
    pub fn blake3_hex(input: &[u8]) -> String {
        hex::encode(arkhe_verify_core::hash::blake3_256(input))
    }

    pub(super) fn canonicalize_gguf_json_inner(json: &str) -> Result<String, String> {
        let v =
            arkhe_verify_core::parse_json_str_no_duplicate_keys(json).map_err(|e| e.to_string())?;
        let bytes = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(bytes))
    }

    #[wasm_bindgen]
    pub fn canonicalize_gguf_json(json: &str) -> Result<String, JsValue> {
        canonicalize_gguf_json_inner(json).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn canonicalize_c2pa_json_inner(json: &str) -> Result<String, String> {
        let v =
            arkhe_verify_core::parse_json_str_no_duplicate_keys(json).map_err(|e| e.to_string())?;
        let bytes =
            arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v).map_err(|e| e.to_string())?;
        Ok(hex::encode(bytes))
    }

    #[wasm_bindgen]
    pub fn canonicalize_c2pa_json(json: &str) -> Result<String, JsValue> {
        canonicalize_c2pa_json_inner(json).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn c2pa_claim_signing_payload_inner(
        claim_json: &str,
        kid: &str,
        issuer: &str,
        alg: &str,
    ) -> Result<String, String> {
        let claim = arkhe_verify_core::parse_json_str_no_duplicate_keys(claim_json)
            .map_err(|e| e.to_string())?;
        let payload = arkhe_verify_core::c2pa::signature::signing_payload(&claim, kid, issuer, alg)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(payload))
    }

    /// Build the exact hex payload an Arkhe C2PA claim signer must sign. This only
    /// prepares bytes; it does not sign, authenticate the signer or grant authority.
    #[wasm_bindgen]
    pub fn c2pa_claim_signing_payload(
        claim_json: &str,
        kid: &str,
        issuer: &str,
        alg: &str,
    ) -> Result<String, JsValue> {
        c2pa_claim_signing_payload_inner(claim_json, kid, issuer, alg)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Verify an Arkhe C2PA claim signature (either the legacy `arkhe-c2pa-claim-signature-v1`
    /// Ed25519 profile or the standard `c2pa-cose-sign1-x509-v1` COSE_Sign1 + X.509 profile).
    /// Offline verification grants no execution authority (`authority: false` always).
    #[wasm_bindgen]
    pub fn verify_c2pa_claim_signature(
        envelope_json: &str,
        trust_roots_json: &str,
    ) -> Result<String, JsValue> {
        let result = arkhe_verify_core::c2pa::signature::verify(envelope_json, trust_roots_json)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&result).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Verify a standard C2PA COSE_Sign1 signature and X.509 certificate chain offline
    /// against caller-supplied trust anchors (`c2pa-cose-sign1-x509-v1`).
    /// Deterministic, bounded, and offline; grants no execution authority.
    #[wasm_bindgen]
    pub fn verify_c2pa_standard_signature(
        envelope_json: &str,
        trust_roots_json: &str,
    ) -> Result<String, JsValue> {
        let result =
            arkhe_verify_core::c2pa::signature::verify_standard(envelope_json, trust_roots_json)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&result).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    pub(super) fn verify_mmr_inner(
        leaf: &[u8],
        proof_json: &str,
        root: &[u8],
    ) -> Result<bool, String> {
        if proof_json.len() > 65_536 {
            return Err("MMR proof JSON too large".to_string());
        }
        let proof: arkhe_verify_core::mmr::InclusionProof =
            arkhe_verify_core::from_json_str_strict(proof_json).map_err(|e| e.to_string())?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| "root must be 32 bytes".to_string())?;
        match arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(leaf, &proof, &root) {
            Ok(()) => Ok(true),
            Err(arkhe_verify_core::mmr::MmrError::RootMismatch) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Verify an `AKG-MMR-v2` BLAKE3 MMR inclusion proof offline; anchoring transport is not an authority.
    #[wasm_bindgen]
    pub fn verify_mmr(leaf: &[u8], proof_json: &str, root: &[u8]) -> Result<bool, JsValue> {
        verify_mmr_inner(leaf, proof_json, root).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn verify_mmr_consistency_v2_bytes_inner(
        old_root: &[u8],
        new_root: &[u8],
        proof_json: &str,
    ) -> Result<bool, String> {
        if proof_json.len() > 65_536 {
            return Err("MMR consistency proof JSON too large".to_string());
        }
        let old_root: [u8; 32] = old_root
            .try_into()
            .map_err(|_| "old_root must be 32 bytes".to_string())?;
        let new_root: [u8; 32] = new_root
            .try_into()
            .map_err(|_| "new_root must be 32 bytes".to_string())?;
        let proof: arkhe_verify_core::mmr::ConsistencyProof =
            arkhe_verify_core::from_json_str_strict(proof_json).map_err(|e| e.to_string())?;
        match arkhe_verify_core::mmr::verify_consistency_proof_checked(&old_root, &new_root, &proof)
        {
            Ok(()) => Ok(true),
            Err(arkhe_verify_core::mmr::MmrError::RootMismatch) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Verify an `AKG-MMR-v2` M-to-N consistency proof offline from raw 32-byte roots.
    #[wasm_bindgen]
    pub fn verify_mmr_consistency_v2_bytes(
        old_root: &[u8],
        new_root: &[u8],
        proof_json: &str,
    ) -> Result<bool, JsValue> {
        verify_mmr_consistency_v2_bytes_inner(old_root, new_root, proof_json)
            .map_err(|e| JsValue::from_str(&e))
    }
    fn decode_hex_strict(raw: &str) -> Option<Vec<u8>> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        hex::decode(stripped).ok()
    }

    fn decode_fixed_hex_32(raw: &str) -> Option<[u8; 32]> {
        decode_hex_strict(raw)?.try_into().ok()
    }

    const FIPS204_CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";
    const REGISTERED_FIPS204_CONTEXTS: &[&[u8]] = &[
        b"arkhe-wormgraph-v1",
        b"arkhe-evidential-v2",
        b"arkhe-evidential-v3",
        b"arkhe-afir-v2",
        b"arkhe-rfc0002-v1",
        b"arkhe-identity-v1",
        b"arkhe-rbb-v1",
        b"arkhe-c2pa-claim-v1",
        b"ARKHE_RBB_EVIDENCE_V3",
        b"ARKHE_RBB_ATTEST_V1",
        b"AKG:CHAIN:MLDSA65:v1",
        b"arkhe-receipt-envelope-v1",
        FIPS204_CTX_HYBRID_PQC_V1,
    ];

    fn verify_ml_dsa_65_raw(
        message: &[u8],
        signature: &[u8],
        public_key_hex: &str,
        trust_root_json: &str,
        context: &[u8],
    ) -> bool {
        if context.is_empty() || !REGISTERED_FIPS204_CONTEXTS.contains(&context) {
            return false;
        }
        let Some(pk_bytes) = decode_hex_strict(public_key_hex) else {
            return false;
        };
        if pk_bytes.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN
            || signature.len() != arkhe_pqc_core::ML_DSA_65_SIG_LEN
        {
            return false;
        }
        let Ok(trust_entries) =
            arkhe_verify_core::from_json_str_strict::<Vec<String>>(trust_root_json)
        else {
            return false;
        };
        let mut trusted = false;
        for entry in &trust_entries {
            if let Some(candidate) = decode_hex_strict(entry) {
                if candidate.len() == pk_bytes.len() && candidate == pk_bytes {
                    trusted = true;
                    break;
                }
            }
        }
        if !trusted {
            return false;
        }
        arkhe_pqc_core::verify_ml_dsa_65(&pk_bytes, message, signature, context).is_ok()
    }

    /// Confere uma prova de inclusão MMR BLAKE3 (`AKG-MMR-v2`, JSON em `proof`).
    /// Contrato alinhado a `arkhe/safe-core-monorepo/crates/arkhe-verify-wasm/src/wasm.rs`.
    #[wasm_bindgen]
    pub fn verify_mmr_inclusion(
        leaf: &[u8],
        leaf_index: u64,
        tree_size: u64,
        proof: &[u8],
        root_hex: &str,
    ) -> bool {
        let Some(expected_root) = decode_fixed_hex_32(root_hex) else {
            return false;
        };
        let Ok(parsed) = arkhe_verify_core::from_json_slice_strict::<
            arkhe_verify_core::mmr::InclusionProof,
        >(proof) else {
            return false;
        };
        if parsed.leaf_index != leaf_index || parsed.total_leaves != tree_size {
            return false;
        }
        let Ok(leaf_32): Result<[u8; 32], _> = leaf.try_into() else {
            return false;
        };
        arkhe_verify_core::mmr::verify_inclusion_proof_checked(&leaf_32, &parsed, &expected_root)
            .is_ok()
    }

    /// Confere uma prova de consistência MMR BLAKE3 (`AKG-MMR-v2`, JSON de `ConsistencyProof`).
    /// Contrato alinhado a `arkhe/safe-core-monorepo/crates/arkhe-verify-wasm/src/wasm.rs`.
    #[wasm_bindgen]
    pub fn verify_mmr_consistency(
        first_size: u64,
        second_size: u64,
        first_root_hex: &str,
        second_root_hex: &str,
        proof_json: &str,
    ) -> bool {
        let Some(first_root) = decode_fixed_hex_32(first_root_hex) else {
            return false;
        };
        let Some(second_root) = decode_fixed_hex_32(second_root_hex) else {
            return false;
        };
        let Ok(proof) = arkhe_verify_core::from_json_str_strict::<
            arkhe_verify_core::mmr::ConsistencyProof,
        >(proof_json) else {
            return false;
        };
        if proof.old_size != first_size || proof.new_size != second_size {
            return false;
        }
        arkhe_verify_core::mmr::verify_consistency_proof_checked(&first_root, &second_root, &proof)
            .is_ok()
    }

    /// A raiz MMR BLAKE3 (`AKG-MMR-v2`) de uma lista de folhas (JSON de strings hex).
    /// Contrato alinhado a `arkhe/safe-core-monorepo/crates/arkhe-verify-wasm/src/wasm.rs`.
    #[wasm_bindgen]
    pub fn mmr_root_hex(leaves_hex_json: &str) -> String {
        let Ok(leaves_hex) =
            arkhe_verify_core::from_json_str_strict::<Vec<String>>(leaves_hex_json)
        else {
            return String::new();
        };
        let mut leaves = Vec::with_capacity(leaves_hex.len());
        for leaf_hex in &leaves_hex {
            let Some(leaf) = decode_hex_strict(leaf_hex) else {
                return String::new();
            };
            leaves.push(leaf);
        }
        let slices: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
        let mmr = arkhe_verify_core::mmr::Mmr::from_raw_leaves(&slices);
        hex::encode(mmr.root())
    }

    /// Confere uma prova de inclusão `AKG-MMR-v2` serializada em JSON.
    #[wasm_bindgen]
    pub fn verify_mmr_inclusion_v2(
        leaf_hex: &str,
        proof_json: &str,
        expected_root_hex: &str,
    ) -> bool {
        let Some(leaf) = decode_fixed_hex_32(leaf_hex) else {
            return false;
        };
        let Some(expected_root) = decode_fixed_hex_32(expected_root_hex) else {
            return false;
        };
        let Ok(proof) = arkhe_verify_core::from_json_str_strict::<
            arkhe_verify_core::mmr::InclusionProof,
        >(proof_json) else {
            return false;
        };
        arkhe_verify_core::mmr::verify_inclusion_proof_checked(&leaf, &proof, &expected_root)
            .is_ok()
    }

    /// Confere uma prova de consistência M-para-N `AKG-MMR-v2` serializada em JSON.
    #[wasm_bindgen]
    pub fn verify_mmr_consistency_v2(
        old_root_hex: &str,
        new_root_hex: &str,
        proof_json: &str,
    ) -> bool {
        let Some(old_root) = decode_fixed_hex_32(old_root_hex) else {
            return false;
        };
        let Some(new_root) = decode_fixed_hex_32(new_root_hex) else {
            return false;
        };
        let Ok(proof) = arkhe_verify_core::from_json_str_strict::<
            arkhe_verify_core::mmr::ConsistencyProof,
        >(proof_json) else {
            return false;
        };
        arkhe_verify_core::mmr::verify_consistency_proof_checked(&old_root, &new_root, &proof)
            .is_ok()
    }

    /// Confere uma assinatura ML-DSA-65 (FIPS 204) contra o trust root sob o contexto canônico
    /// `arkhe-hybrid-pqc-v1`. Contrato alinhado a `arkhe/safe-core-monorepo/crates/arkhe-verify-wasm`.
    #[wasm_bindgen]
    pub fn verify_ml_dsa_65(
        message: &[u8],
        signature: &[u8],
        public_key_hex: &str,
        trust_root_json: &str,
    ) -> bool {
        verify_ml_dsa_65_raw(
            message,
            signature,
            public_key_hex,
            trust_root_json,
            FIPS204_CTX_HYBRID_PQC_V1,
        )
    }

    /// Confere uma assinatura ML-DSA-65 (FIPS 204) contra o trust root com contexto FIPS 204
    /// registrado explícito em hex. Rejeita contexto vazio (`""`) fail-closed.
    #[wasm_bindgen]
    pub fn verify_ml_dsa_65_with_context(
        message: &[u8],
        signature: &[u8],
        public_key_hex: &str,
        trust_root_json: &str,
        fips204_context_hex: &str,
    ) -> bool {
        let Some(context) = decode_hex_strict(fips204_context_hex) else {
            return false;
        };
        verify_ml_dsa_65_raw(
            message,
            signature,
            public_key_hex,
            trust_root_json,
            &context,
        )
    }
    pub(super) fn verify_gov_synthetic_inner(
        credential: &[u8],
        bundle_json: &str,
        trusted_key_hex: &str,
    ) -> Result<bool, String> {
        if bundle_json.len() > 16384 {
            return Err("bundle too large".to_string());
        }
        let bundle: arkhe_verify_core::gov::Bundle =
            arkhe_verify_core::from_json_str_strict(bundle_json).map_err(|e| e.to_string())?;
        let key: [u8; 32] = hex::decode(trusted_key_hex)
            .map_err(|_| "invalid trust key".to_string())?
            .try_into()
            .map_err(|_| "invalid trust key length".to_string())?;
        arkhe_verify_core::gov::verify(credential, &bundle, &key).map_err(|e| e.to_string())
    }

    /// Synthetic CIN-like evidence only. Does not verify government identity or anchoring.
    #[wasm_bindgen]
    pub fn verify_gov_synthetic(
        credential: &[u8],
        bundle_json: &str,
        trusted_key_hex: &str,
    ) -> Result<bool, JsValue> {
        verify_gov_synthetic_inner(credential, bundle_json, trusted_key_hex)
            .map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn verify_gov_lifecycle_inner(
        receipt_json: &str,
        trust_json: &str,
        context_json: &str,
    ) -> Result<bool, String> {
        if receipt_json.len() > 16384 || trust_json.len() > 4096 || context_json.len() > 4096 {
            return Err("lifecycle input too large".to_string());
        }
        let fail =
            |e: arkhe_verify_core::StrictJsonParseError| format!("invalid lifecycle JSON: {e}");
        let receipt = arkhe_verify_core::from_json_str_strict(receipt_json).map_err(fail)?;
        let trust = arkhe_verify_core::from_json_str_strict(trust_json).map_err(fail)?;
        let context = arkhe_verify_core::from_json_str_strict(context_json).map_err(fail)?;
        arkhe_verify_core::gov_lifecycle::verify(&receipt, &trust, &context)
            .map_err(|e| e.to_string())
    }

    /// Checks a synthetic lifecycle receipt against explicit host trust, time and challenge.
    /// Does not validate native CIN/CMS signatures or fetch OCSP/CRLs.
    #[wasm_bindgen]
    pub fn verify_gov_lifecycle(
        receipt_json: &str,
        trust_json: &str,
        context_json: &str,
    ) -> Result<bool, JsValue> {
        verify_gov_lifecycle_inner(receipt_json, trust_json, context_json)
            .map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn absence_check(
        expectation_json: &str,
        window_index: u64,
        record_hash: &str,
        now: u64,
    ) -> Result<String, String> {
        if expectation_json.len() > 32_768 {
            return Err("expectation too large".into());
        }
        let spec: arkhe_verify_core::absence::ExpectationSpec =
            arkhe_verify_core::from_json_str_strict(expectation_json).map_err(|e| e.to_string())?;
        let verdict = arkhe_verify_core::absence::verify(&spec, window_index, record_hash, now)?;
        serde_json::to_string(&verdict).map_err(|e| e.to_string())
    }

    /// Offline check that `record_hash` is the AbsenceRecord of `window_index` for
    /// this expectation. Does not re-derive that the window was silent.
    #[wasm_bindgen]
    pub fn verify_absence(
        expectation_json: &str,
        window_index: u64,
        record_hash: &str,
        now: u64,
    ) -> Result<String, JsValue> {
        absence_check(expectation_json, window_index, record_hash, now)
            .map_err(|m| JsValue::from_str(&m))
    }

    pub(super) fn evaluate_solana_swap_message_v0_inner(
        compiled_message_bytes: &[u8],
        context_json: &str,
    ) -> Result<String, String> {
        if compiled_message_bytes.len() > 4096 || context_json.len() > 262_144 {
            return Err("solana swap evaluation input too large".to_string());
        }
        let ctx: arkhe_verify_core::solana_swap::EvaluationContext =
            arkhe_verify_core::from_json_str_strict(context_json)
                .map_err(|e| format!("invalid evaluation context JSON: {e}"))?;
        let eval =
            arkhe_verify_core::solana_swap::evaluate_message_v0(compiled_message_bytes, &ctx)?;
        serde_json::to_string(&eval).map_err(|e| e.to_string())
    }

    /// Authoritative Rust evaluation of raw Solana MessageV0 wire bytes against Arkhe swap policy.
    /// Parses the v0 wire bytes, resolves static + ALT accounts, interprets compiled instructions,
    /// and returns a JSON verdict (`ELEGÍVEL` | `BLOQUEADO` | `INCONCLUSIVO`) with accounting.
    /// Never trusts pre-interpreted summaries from JS/TS and never signs or broadcasts transactions.
    #[wasm_bindgen]
    pub fn evaluate_solana_swap_message_v0(
        compiled_message_bytes: &[u8],
        context_json: &str,
    ) -> Result<String, JsValue> {
        evaluate_solana_swap_message_v0_inner(compiled_message_bytes, context_json)
            .map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn compile_solana_swap_inner(request_json: &str) -> Result<String, String> {
        if request_json.len() > 262_144 {
            return Err("solana swap compile input too large".to_string());
        }
        let val = arkhe_verify_core::parse_json_str_no_duplicate_keys(request_json)
            .map_err(|e| format!("invalid compile request JSON: {e}"))?;
        let payer = val
            .get("payer")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "compile request missing 'payer' string".to_string())?;
        let recent_blockhash = val
            .get("recentBlockhash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "compile request missing 'recentBlockhash' string".to_string())?;
        let raw_payload = val
            .get("swapInstructionsPayload")
            .ok_or_else(|| "compile request missing 'swapInstructionsPayload'".to_string())?;
        let alts: Vec<arkhe_verify_core::solana_swap::AddressLookupTableSnapshot> =
            match val.get("addressLookupTables") {
                Some(v) if !v.is_null() => serde_json::from_value(v.clone())
                    .map_err(|e| format!("invalid 'addressLookupTables': {e}"))?,
                _ => Vec::new(),
            };
        let normalized = arkhe_verify_core::solana_swap::normalize_raw_0x_payload(raw_payload)?;
        let artifact = arkhe_verify_core::solana_swap::compile_solana_message_v0(
            payer,
            recent_blockhash,
            &normalized,
            &alts,
        )?;
        serde_json::to_string(&artifact).map_err(|e| e.to_string())
    }

    /// Pure-Rust Solana MessageV0 compiler exposed to JS/WASM (supports both camelCase fixtures
    /// and real `api.0x.org` byte-array payloads plus Address Lookup Table compression).
    #[wasm_bindgen]
    pub fn compile_solana_swap_message_v0(request_json: &str) -> Result<String, JsValue> {
        compile_solana_swap_inner(request_json).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn reconcile_solana_swap_inner(request_json: &str) -> Result<String, String> {
        if request_json.len() > 262_144 {
            return Err("solana swap reconcile input too large".to_string());
        }
        let val = arkhe_verify_core::parse_json_str_no_duplicate_keys(request_json)
            .map_err(|e| format!("invalid reconcile request JSON: {e}"))?;
        let policy_val = val
            .get("policy")
            .ok_or_else(|| "reconcile request missing 'policy'".to_string())?;
        let policy: arkhe_verify_core::solana_swap::SolanaSwapPolicy =
            serde_json::from_value(policy_val.clone())
                .map_err(|e| format!("invalid 'policy': {e}"))?;
        let authorized_sha256 = val
            .get("authorizedSha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "reconcile request missing 'authorizedSha256' string".to_string())?;
        let authorized_blake3 = val
            .get("authorizedBlake3")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "reconcile request missing 'authorizedBlake3' string".to_string())?;
        let evidence_val = val
            .get("evidence")
            .ok_or_else(|| "reconcile request missing 'evidence'".to_string())?;
        let evidence: arkhe_verify_core::solana_swap::OnChainConfirmationEvidence =
            serde_json::from_value(evidence_val.clone())
                .map_err(|e| format!("invalid 'evidence': {e}"))?;
        let report = arkhe_verify_core::solana_swap::reconcile_solana_confirmation(
            &policy,
            authorized_sha256,
            authorized_blake3,
            &evidence,
        )?;
        serde_json::to_string(&report).map_err(|e| e.to_string())
    }

    /// Evidence #3: Post-execution on-chain confirmation verifier and policy reconciler in WASM.
    #[wasm_bindgen]
    pub fn reconcile_solana_swap_confirmation(request_json: &str) -> Result<String, JsValue> {
        reconcile_solana_swap_inner(request_json).map_err(|e| JsValue::from_str(&e))
    }

    /// JS/WASM binding for fixed-point AGI state validation.
    #[wasm_bindgen]
    pub fn validate_agi_state(safety_e6: u64, utility_e6: u64, capability_e6: u64) -> u8 {
        arkhe_verify_core::agi_invariants::validate_state(safety_e6, utility_e6, capability_e6)
    }

    /// JS/WASM binding for fixed-point AGI transition validation.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen]
    pub fn validate_agi_transition(
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    ) -> u8 {
        arkhe_verify_core::agi_invariants::validate_transition(
            prev_safety_e6,
            prev_utility_e6,
            prev_cap_e6,
            prev_violations,
            next_safety_e6,
            next_utility_e6,
            next_cap_e6,
            next_violations,
        )
    }

    /// JS/WASM binding for fixed-point RSI contractive step validation.
    #[wasm_bindgen]
    pub fn validate_agi_contracting_step(prev_cap_e6: u64, next_cap_e6: u64) -> u8 {
        arkhe_verify_core::agi_invariants::validate_contracting_step(prev_cap_e6, next_cap_e6)
    }
}

#[cfg(feature = "js-bindings")]
pub use js_bindings::*;

#[cfg(all(test, feature = "js-bindings"))]
mod absence_tests {
    use super::js_bindings::absence_check;
    use arkhe_verify_core::absence::ExpectationSpec;

    const SPEC: &str = r#"{"version":1,"expectation_id":"laravel:billing-cron:hourly",
        "module_id":"billing-cron","anchor_unix":1790000000,"period_secs":3600,"grace_secs":300,
        "policy_digest":"0707070707070707070707070707070707070707070707070707070707070707"}"#;

    /// The digest the auditor commits for a silent `window`.
    fn hash_for(window: u64) -> String {
        use arkhe_core::CanonicalEncode;
        let spec: ExpectationSpec = serde_json::from_str(SPEC).unwrap();
        let e = spec.expectation().unwrap();
        let now = 1_790_000_000 + (window + 1) * 3600 + 300;
        e.audit(window, now, &[]).unwrap()[0]
            .object_digest()
            .to_hex()
    }

    #[test]
    fn binding_matches_the_core_verifier() {
        let json = absence_check(SPEC, 2, &hash_for(2), 1_790_000_000 + 4 * 3600).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "VERIFIED");
        assert_eq!(v["silence_reverified"], false);
        assert!(absence_check(SPEC, 1, &hash_for(2), 1_790_000_000 + 4 * 3600).is_err());
        assert!(absence_check("{}", 2, &hash_for(2), 1_790_000_000 + 4 * 3600).is_err());
        assert!(absence_check(&" ".repeat(40_000), 2, "", 0).is_err());
    }

    #[test]
    fn wasm_solana_compile_and_reconcile_helpers_roundtrip() {
        use super::js_bindings::{compile_solana_swap_inner, reconcile_solana_swap_inner};
        use arkhe_verify_core::rfc9421::{base64_decode_strict, base64_encode};
        use arkhe_verify_core::solana_swap::base58_encode;

        let key = |s: u8| {
            let mut b = [s; 32];
            b[0] = s.wrapping_add(1);
            base58_encode(&b)
        };
        let taker = key(11);
        let taker_in = key(12);
        let recipient = key(13);
        let dest_ata = key(14);
        let in_mint = key(21);
        let out_mint = key(22);
        let swap_prog = key(31);
        let pool_in = key(41);
        let pool_out = key(42);
        let blockhash = base58_encode(&[77u8; 32]);
        let disc = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
        let mut ix_data = Vec::new();
        ix_data.extend_from_slice(&disc);
        ix_data.extend_from_slice(&80_000_000u64.to_le_bytes());
        ix_data.extend_from_slice(&96_000_000u64.to_le_bytes());

        let compile_req = serde_json::json!({
            "payer": taker,
            "recentBlockhash": blockhash,
            "swapInstructionsPayload": {
                "network": "solana-mainnet-beta",
                "instructions": [{
                    "programId": swap_prog,
                    "accounts": [
                        { "pubkey": taker, "isSigner": true, "isWritable": true },
                        { "pubkey": taker_in, "isSigner": false, "isWritable": true },
                        { "pubkey": dest_ata, "isSigner": false, "isWritable": true },
                        { "pubkey": in_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": out_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": pool_in, "isSigner": false, "isWritable": true },
                        { "pubkey": pool_out, "isSigner": false, "isWritable": true },
                        { "pubkey": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "isSigner": false, "isWritable": false }
                    ],
                    "data": base64_encode(&ix_data)
                }]
            },
            "addressLookupTables": []
        });
        let compiled_json = compile_solana_swap_inner(&compile_req.to_string()).unwrap();
        let compiled: serde_json::Value = serde_json::from_str(&compiled_json).unwrap();
        let msg_b64 = compiled["compiledMessageBase64"].as_str().unwrap();
        assert_eq!(base64_decode_strict(msg_b64).unwrap()[0], 0x80);

        let reconcile_req = serde_json::json!({
            "policy": {
                "policyId": "wasm-reconcile-test",
                "network": "solana-mainnet-beta",
                "taker": taker,
                "takerInputTokenAccount": taker_in,
                "authorizedRecipient": recipient,
                "authorizedDestinationTokenAccount": dest_ata,
                "inputMint": in_mint,
                "outputMint": out_mint,
                "maxInputAssetDebit": "100000000",
                "maxSolAncillaryDebit": "3000000",
                "minOutputNetCredit": "95000000",
                "trustedAltAttesterKeys": {},
                "coveredSwapPrograms": {}
            },
            "authorizedSha256": compiled["sha256"],
            "authorizedBlake3": compiled["blake3"],
            "evidence": {
                "network": "solana-mainnet-beta",
                "signature": "5WasmReconcileTestSig1111111111111111111111111111111111111111111111",
                "slot": 310000050,
                "confirmationStatus": "finalized",
                "err": null,
                "compiledMessageBase64": msg_b64,
                "accountKeys": [taker, taker_in, dest_ata],
                "feeLamports": 5000,
                "preBalances": [1000000000, 2039280, 2039280],
                "postBalances": [999995000, 2039280, 2039280],
                "preTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "200000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "0" }
                ],
                "postTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "120000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "97000000" }
                ]
            }
        });
        let recon_json = reconcile_solana_swap_inner(&reconcile_req.to_string()).unwrap();
        let recon: serde_json::Value = serde_json::from_str(&recon_json).unwrap();
        assert_eq!(recon["status"], "CONFIRMED_WITHIN_POLICY");
        assert_eq!(recon["exactMessageMatch"], true);
        assert_eq!(recon["actualInputAssetDebit"], "80000000");
        assert_eq!(recon["actualOutputNetCredit"], "97000000");
    }

    #[test]
    fn wasm_solana_swap_rejects_unknown_fields_fail_closed() {
        use super::js_bindings::{compile_solana_swap_inner, reconcile_solana_swap_inner};
        use arkhe_verify_core::rfc9421::base64_encode;
        use arkhe_verify_core::solana_swap::base58_encode;

        let key = |s: u8| {
            let mut b = [s; 32];
            b[0] = s.wrapping_add(1);
            base58_encode(&b)
        };
        let taker = key(11);
        let taker_in = key(12);
        let recipient = key(13);
        let dest_ata = key(14);
        let in_mint = key(21);
        let out_mint = key(22);
        let swap_prog = key(31);
        let guard_prog = key(32);
        let pool_in = key(41);
        let pool_out = key(42);
        let alt_key = key(51);
        let blockhash = base58_encode(&[77u8; 32]);
        let disc = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
        let mut ix_data = Vec::new();
        ix_data.extend_from_slice(&disc);
        ix_data.extend_from_slice(&80_000_000u64.to_le_bytes());
        ix_data.extend_from_slice(&96_000_000u64.to_le_bytes());

        let base_compile_req = serde_json::json!({
            "payer": taker,
            "recentBlockhash": blockhash,
            "swapInstructionsPayload": {
                "network": "solana-mainnet-beta",
                "instructions": [{
                    "programId": swap_prog,
                    "accounts": [
                        { "pubkey": taker, "isSigner": true, "isWritable": true },
                        { "pubkey": taker_in, "isSigner": false, "isWritable": true },
                        { "pubkey": dest_ata, "isSigner": false, "isWritable": true },
                        { "pubkey": in_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": out_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": pool_in, "isSigner": false, "isWritable": true },
                        { "pubkey": pool_out, "isSigner": false, "isWritable": true },
                        { "pubkey": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "isSigner": false, "isWritable": false }
                    ],
                    "data": base64_encode(&ix_data)
                }]
            },
            "addressLookupTables": [{
                "key": alt_key,
                "network": "solana-mainnet-beta",
                "slot": 310000000,
                "addresses": [pool_in, pool_out],
                "attestation": {
                    "keyId": "alt-attester-1",
                    "signatureHex": "00".repeat(64)
                }
            }]
        });

        // Baseline válido compila normalmente.
        let compiled_json = compile_solana_swap_inner(&base_compile_req.to_string()).unwrap();
        let compiled: serde_json::Value = serde_json::from_str(&compiled_json).unwrap();
        let msg_b64 = compiled["compiledMessageBase64"].as_str().unwrap();

        // 1. Campo extra em AddressLookupTableSnapshot.
        let mut bad_alt = base_compile_req.clone();
        bad_alt["addressLookupTables"][0]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = compile_solana_swap_inner(&bad_alt.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em AddressLookupTableSnapshot, obtido: {err}"
        );

        // 2. Campo extra em AltSnapshotAttestation.
        let mut bad_att = base_compile_req.clone();
        bad_att["addressLookupTables"][0]["attestation"]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = compile_solana_swap_inner(&bad_att.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em AltSnapshotAttestation, obtido: {err}"
        );

        let base_reconcile_req = serde_json::json!({
            "policy": {
                "policyId": "wasm-reconcile-strict-test",
                "network": "solana-mainnet-beta",
                "taker": taker,
                "takerInputTokenAccount": taker_in,
                "authorizedRecipient": recipient,
                "authorizedDestinationTokenAccount": dest_ata,
                "inputMint": in_mint,
                "outputMint": out_mint,
                "maxInputAssetDebit": "100000000",
                "maxSolAncillaryDebit": "3000000",
                "minOutputNetCredit": "95000000",
                "trustedAltAttesterKeys": {},
                "coveredSwapPrograms": {
                    swap_prog.clone(): {
                        "name": "TestSwap",
                        "discriminatorHex": "a1b2c3d4e5f60708",
                        "guarantees": ["bounded-input"]
                    }
                },
                "trustedSwapGuardProgram": {
                    "programId": guard_prog,
                    "preCheckDiscriminatorHex": "0102030405060708",
                    "postCheckDiscriminatorHex": "0807060504030201"
                }
            },
            "authorizedSha256": compiled["sha256"],
            "authorizedBlake3": compiled["blake3"],
            "evidence": {
                "network": "solana-mainnet-beta",
                "signature": "5WasmReconcileTestSig1111111111111111111111111111111111111111111111",
                "slot": 310000050,
                "confirmationStatus": "finalized",
                "err": null,
                "compiledMessageBase64": msg_b64,
                "accountKeys": [taker, taker_in, dest_ata],
                "feeLamports": 5000,
                "preBalances": [1000000000, 2039280, 2039280],
                "postBalances": [999995000, 2039280, 2039280],
                "preTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "200000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "0" }
                ],
                "postTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "120000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "97000000" }
                ]
            }
        });

        // Baseline válido reconcilia normalmente.
        assert!(reconcile_solana_swap_inner(&base_reconcile_req.to_string()).is_ok());

        // 3. Campo extra em SolanaSwapPolicy.
        let mut bad_policy = base_reconcile_req.clone();
        bad_policy["policy"]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = reconcile_solana_swap_inner(&bad_policy.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em SolanaSwapPolicy, obtido: {err}"
        );

        // 4. Campo extra em CoveredSwapProgramProfile.
        let mut bad_covered = base_reconcile_req.clone();
        bad_covered["policy"]["coveredSwapPrograms"][&swap_prog]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = reconcile_solana_swap_inner(&bad_covered.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em CoveredSwapProgramProfile, obtido: {err}"
        );

        // 5. Campo extra em SwapGuardProgramProfile.
        let mut bad_guard = base_reconcile_req.clone();
        bad_guard["policy"]["trustedSwapGuardProgram"]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = reconcile_solana_swap_inner(&bad_guard.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em SwapGuardProgramProfile, obtido: {err}"
        );

        // 6. Campo extra em OnChainConfirmationEvidence.
        let mut bad_evidence = base_reconcile_req.clone();
        bad_evidence["evidence"]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = reconcile_solana_swap_inner(&bad_evidence.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em OnChainConfirmationEvidence, obtido: {err}"
        );

        // 7. Campo extra em TokenBalanceSnapshot.
        let mut bad_token_balance = base_reconcile_req.clone();
        bad_token_balance["evidence"]["preTokenBalances"][0]
            .as_object_mut()
            .unwrap()
            .insert("unexpectedField".to_string(), serde_json::json!(true));
        let err = reconcile_solana_swap_inner(&bad_token_balance.to_string()).unwrap_err();
        assert!(
            err.contains("unknown field"),
            "esperava rejeição por unknown field em TokenBalanceSnapshot, obtido: {err}"
        );
    }

    #[test]
    fn wasm_verify_mmr_enforces_akg_mmr_v2_fail_closed() {
        use super::js_bindings::verify_mmr_inner;

        let mut mmr = arkhe_verify_core::mmr::Mmr::new();
        let leaves: Vec<[u8; 32]> = (1u8..=5)
            .map(|i| {
                let mut l = [0u8; 32];
                l[31] = i;
                mmr.append(l);
                l
            })
            .collect();
        let root = mmr.root();
        let proof = mmr.generate_proof(2).expect("proof");
        let proof_json = serde_json::to_string(&proof).expect("serialize");

        assert_eq!(verify_mmr_inner(&leaves[2], &proof_json, &root), Ok(true));

        let mut bad_root = root;
        bad_root[0] ^= 0xff;
        assert_eq!(
            verify_mmr_inner(&leaves[2], &proof_json, &bad_root),
            Ok(false)
        );

        let mut bad_leaf = leaves[2];
        bad_leaf[0] ^= 0xff;
        assert_eq!(verify_mmr_inner(&bad_leaf, &proof_json, &root), Ok(false));

        let zero = [0u8; 32];
        let v1_json = serde_json::json!([
            {"kind": "node", "direction": "left", "hash": zero}
        ])
        .to_string();
        assert!(verify_mmr_inner(&leaves[2], &v1_json, &root).is_err());

        let mut bad_profile = proof;
        bad_profile.profile = "arkhe-mmr@1".to_string();
        let bad_profile_json = serde_json::to_string(&bad_profile).expect("serialize");
        assert!(verify_mmr_inner(&leaves[2], &bad_profile_json, &root).is_err());
    }

    #[test]
    fn wasm_json_boundaries_reject_duplicate_keys_fail_closed() {
        use super::js_bindings::{
            c2pa_claim_signing_payload_inner, canonicalize_c2pa_json_inner,
            canonicalize_gguf_json_inner, compile_solana_swap_inner, reconcile_solana_swap_inner,
        };

        // 1. canonicalize_gguf_json: aceita JSON válido e rejeita chave duplicada (raiz e aninhada).
        let valid_gguf = r#"{"general.architecture":"llama","nested":{"k":1}}"#;
        assert!(canonicalize_gguf_json_inner(valid_gguf).is_ok());

        let dup_gguf_root = r#"{"general.architecture":"llama","general.architecture":"evil"}"#;
        let err = canonicalize_gguf_json_inner(dup_gguf_root).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada na raiz em canonicalize_gguf_json, obtido: {err}"
        );

        let dup_gguf_nested = r#"{"general.architecture":"llama","nested":{"k":1,"k":2}}"#;
        let err = canonicalize_gguf_json_inner(dup_gguf_nested).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada aninhada em canonicalize_gguf_json, obtido: {err}"
        );

        // 2. canonicalize_c2pa_json: aceita claim válido e rejeita chave duplicada.
        let valid_c2pa = r#"{"instanceID":"id-1","claim_generator_info":[{"name":"arkhe"}],"signature":"sig","created_assertions":[]}"#;
        assert!(canonicalize_c2pa_json_inner(valid_c2pa).is_ok());

        let dup_c2pa = r#"{"instanceID":"id-1","instanceID":"id-2","claim_generator_info":[{"name":"arkhe"}],"signature":"sig","created_assertions":[]}"#;
        let err = canonicalize_c2pa_json_inner(dup_c2pa).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada em canonicalize_c2pa_json, obtido: {err}"
        );

        // 3. c2pa_claim_signing_payload: aceita claim válido e rejeita chave duplicada.
        assert!(
            c2pa_claim_signing_payload_inner(valid_c2pa, "kid-1", "arkhe-issuer", "Ed25519")
                .is_ok()
        );
        let err = c2pa_claim_signing_payload_inner(dup_c2pa, "kid-1", "arkhe-issuer", "Ed25519")
            .unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada em c2pa_claim_signing_payload, obtido: {err}"
        );

        // 4. compile_solana_swap_inner: rejeita chave duplicada na raiz e aninhada.
        let dup_compile =
            r#"{"payer":"a","payer":"b","recentBlockhash":"x","swapInstructionsPayload":{}}"#;
        let err = compile_solana_swap_inner(dup_compile).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada em compile_solana_swap_inner, obtido: {err}"
        );

        let dup_compile_nested = r#"{"payer":"a","recentBlockhash":"x","swapInstructionsPayload":{"network":"solana-mainnet-beta","network":"evil"}}"#;
        let err = compile_solana_swap_inner(dup_compile_nested).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada aninhada em compile_solana_swap_inner, obtido: {err}"
        );

        // 5. reconcile_solana_swap_inner: rejeita chave duplicada na raiz e aninhada.
        let dup_reconcile = r#"{"authorizedSha256":"a","authorizedSha256":"b","authorizedBlake3":"c","policy":{},"evidence":{}}"#;
        let err = reconcile_solana_swap_inner(dup_reconcile).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada em reconcile_solana_swap_inner, obtido: {err}"
        );

        let dup_reconcile_nested = r#"{"authorizedSha256":"a","authorizedBlake3":"c","policy":{"policyId":"p1","policyId":"p2"},"evidence":{}}"#;
        let err = reconcile_solana_swap_inner(dup_reconcile_nested).unwrap_err();
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição de chave duplicada aninhada em reconcile_solana_swap_inner, obtido: {err}"
        );

        // 6. policy_check_bytes: rejeita chave duplicada dentro de BTreeMap `principal_keys` fail-closed (-1).
        let zero32 = serde_json::to_string(&vec![0u8; 32]).unwrap();
        let one32 = serde_json::to_string(&vec![1u8; 32]).unwrap();
        let zero64 = serde_json::to_string(&vec![0u8; 64]).unwrap();
        let policy_req = format!(
            r#"{{"action":{{"operation_id":"op-1","amount_cents":1,"module_id":"m","module_version":"1","payload":[]}},"parameters_digest":{zero32},"record_hash":{zero32},"worker_record":{{"worker_id":"w","action":{{"operation_id":"op-1","amount_cents":1,"module_id":"m","module_version":"1","payload":[]}},"intent_digest":{zero32},"signature":{zero64}}},"signed_intent":{{"intent":{{"principal_id":"a","audience":"aud","policy_digest":{zero32},"not_before":1,"expires_at":10,"action":{{"operation_id":"op-1","amount_cents":1,"module_id":"m","module_version":"1","payload":[]}}}},"signature":{zero64}}}}}"#
        );
        let valid_ctx = format!(
            r#"{{"policy":{{"policy_id":"p","max_amount_cents":10,"allowed":[["m","1"]]}},"principal_keys":{{"a":{zero32}}},"worker_keys":{{"w":{zero32}}},"audience":"aud","now":5}}"#
        );
        let dup_ctx = format!(
            r#"{{"policy":{{"policy_id":"p","max_amount_cents":10,"allowed":[["m","1"]]}},"principal_keys":{{"a":{zero32},"a":{one32}}},"worker_keys":{{"w":{zero32}}},"audience":"aud","now":5}}"#
        );
        assert_eq!(
            super::js_bindings::policy_check_bytes(policy_req.as_bytes(), valid_ctx.as_bytes()),
            0
        );
        assert_eq!(
            super::js_bindings::policy_check_bytes(policy_req.as_bytes(), dup_ctx.as_bytes()),
            -1
        );
    }

    #[test]
    fn wasm_rejects_duplicate_json_keys_in_solana_and_canonicalizers() {
        use super::js_bindings::{
            c2pa_claim_signing_payload_inner, canonicalize_c2pa_json_inner,
            canonicalize_gguf_json_inner, compile_solana_swap_inner, reconcile_solana_swap_inner,
        };
        use arkhe_verify_core::rfc9421::base64_encode;
        use arkhe_verify_core::solana_swap::base58_encode;

        // 1. Canonicalizador GGUF: baseline válido passa; chave duplicada falha fechado.
        let valid_gguf = r#"{"general.architecture":"llama"}"#;
        assert!(canonicalize_gguf_json_inner(valid_gguf).is_ok());
        let dup_gguf = r#"{"general.architecture":"llama","general.architecture":"qwen"}"#;
        let err = canonicalize_gguf_json_inner(dup_gguf)
            .expect_err("canonicalize_gguf_json deve rejeitar chave JSON duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em GGUF, obtido: {err}"
        );

        // 2. Canonicalizador C2PA e c2pa_claim_signing_payload: baseline válido passa; chave duplicada falha fechado.
        let valid_c2pa = r#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"sha256"}"#;
        assert!(canonicalize_c2pa_json_inner(valid_c2pa).is_ok());
        assert!(
            c2pa_claim_signing_payload_inner(valid_c2pa, "kid-1", "arkhe-test", "Ed25519").is_ok()
        );

        let dup_c2pa = r#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"Ed25519","alg":"sha256"}"#;
        let err = canonicalize_c2pa_json_inner(dup_c2pa)
            .expect_err("canonicalize_c2pa_json deve rejeitar chave JSON duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em C2PA, obtido: {err}"
        );

        let err = c2pa_claim_signing_payload_inner(dup_c2pa, "kid-1", "arkhe-test", "Ed25519")
            .expect_err("c2pa_claim_signing_payload deve rejeitar chave JSON duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em c2pa_claim_signing_payload, obtido: {err}"
        );

        // 3. compile_solana_swap_inner e reconcile_solana_swap_inner com chave duplicada.
        let key = |s: u8| {
            let mut b = [s; 32];
            b[0] = s.wrapping_add(1);
            base58_encode(&b)
        };
        let taker = key(11);
        let taker_in = key(12);
        let recipient = key(13);
        let dest_ata = key(14);
        let in_mint = key(21);
        let out_mint = key(22);
        let swap_prog = key(31);
        let pool_in = key(41);
        let pool_out = key(42);
        let blockhash = base58_encode(&[77u8; 32]);
        let disc = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
        let mut ix_data = Vec::new();
        ix_data.extend_from_slice(&disc);
        ix_data.extend_from_slice(&80_000_000u64.to_le_bytes());
        ix_data.extend_from_slice(&96_000_000u64.to_le_bytes());

        let valid_compile = serde_json::json!({
            "payer": taker,
            "recentBlockhash": blockhash,
            "swapInstructionsPayload": {
                "network": "solana-mainnet-beta",
                "instructions": [{
                    "programId": swap_prog,
                    "accounts": [
                        { "pubkey": taker, "isSigner": true, "isWritable": true },
                        { "pubkey": taker_in, "isSigner": false, "isWritable": true },
                        { "pubkey": dest_ata, "isSigner": false, "isWritable": true },
                        { "pubkey": in_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": out_mint, "isSigner": false, "isWritable": false },
                        { "pubkey": pool_in, "isSigner": false, "isWritable": true },
                        { "pubkey": pool_out, "isSigner": false, "isWritable": true },
                        { "pubkey": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "isSigner": false, "isWritable": false }
                    ],
                    "data": base64_encode(&ix_data)
                }]
            },
            "addressLookupTables": []
        })
        .to_string();
        let compiled_json = compile_solana_swap_inner(&valid_compile).unwrap();
        let compiled: serde_json::Value = serde_json::from_str(&compiled_json).unwrap();

        let dup_compile = format!(
            "{{\"payer\":\"{taker}\",{}",
            valid_compile.strip_prefix('{').unwrap()
        );
        let err = compile_solana_swap_inner(&dup_compile)
            .expect_err("compile_solana_swap_inner deve rejeitar chave JSON duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em compile_solana_swap_inner, obtido: {err}"
        );

        let valid_reconcile = serde_json::json!({
            "policy": {
                "policyId": "wasm-reconcile-dup-test",
                "network": "solana-mainnet-beta",
                "taker": taker,
                "takerInputTokenAccount": taker_in,
                "authorizedRecipient": recipient,
                "authorizedDestinationTokenAccount": dest_ata,
                "inputMint": in_mint,
                "outputMint": out_mint,
                "maxInputAssetDebit": "100000000",
                "maxSolAncillaryDebit": "3000000",
                "minOutputNetCredit": "95000000",
                "trustedAltAttesterKeys": {},
                "coveredSwapPrograms": {}
            },
            "authorizedSha256": compiled["sha256"],
            "authorizedBlake3": compiled["blake3"],
            "evidence": {
                "network": "solana-mainnet-beta",
                "signature": "5WasmReconcileTestSig1111111111111111111111111111111111111111111111",
                "slot": 310000050,
                "confirmationStatus": "finalized",
                "err": null,
                "compiledMessageBase64": compiled["compiledMessageBase64"],
                "accountKeys": [taker, taker_in, dest_ata],
                "feeLamports": 5000,
                "preBalances": [1000000000, 2039280, 2039280],
                "postBalances": [999995000, 2039280, 2039280],
                "preTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "200000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "0" }
                ],
                "postTokenBalances": [
                    { "accountIndex": 1, "mint": in_mint, "owner": taker, "amount": "120000000" },
                    { "accountIndex": 2, "mint": out_mint, "owner": recipient, "amount": "97000000" }
                ]
            }
        })
        .to_string();
        assert!(reconcile_solana_swap_inner(&valid_reconcile).is_ok());

        let dup_reconcile = format!(
            "{{\"authorizedSha256\":\"00\",{}",
            valid_reconcile.strip_prefix('{').unwrap()
        );
        let err = reconcile_solana_swap_inner(&dup_reconcile)
            .expect_err("reconcile_solana_swap_inner deve rejeitar chave JSON duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em reconcile_solana_swap_inner, obtido: {err}"
        );
    }

    #[test]
    fn wasm_entrypoints_reject_duplicate_json_keys_and_unknown_eval_context_fields() {
        use super::js_bindings::{
            absence_check, compile_solana_swap_inner, evaluate_solana_swap_message_v0_inner,
            mmr_root_hex, verify_gov_lifecycle_inner, verify_gov_synthetic_inner, verify_ml_dsa_65,
            verify_mmr_consistency, verify_mmr_consistency_v2,
            verify_mmr_consistency_v2_bytes_inner, verify_mmr_inclusion, verify_mmr_inclusion_v2,
            verify_mmr_inner,
        };
        use arkhe_verify_core::gov::{checkpoint_payload, credential_digest, evidence_leaf};
        use arkhe_verify_core::gov_lifecycle::{
            CredentialProfile, LifecycleContext, LifecycleReceipt, LifecycleTrust, Qualification,
            RevocationState,
        };
        use arkhe_verify_core::rfc9421::{base64_decode_strict, base64_encode};
        use arkhe_verify_core::solana_swap::base58_encode;
        use ed25519_dalek::{Signer, SigningKey};

        let inject_dup_extra = |json: &str| {
            format!(
                r#"{{"_dup_f01":1,"_dup_f01":2,{}"#,
                json.trim_start().strip_prefix('{').unwrap()
            )
        };

        // --- MMR fixtures (inclusion + consistency) ---
        let mut mmr_old = arkhe_verify_core::mmr::Mmr::new();
        let mut mmr_new = arkhe_verify_core::mmr::Mmr::new();
        let mut raw_leaves = Vec::new();
        for i in 1u8..=5 {
            let mut leaf = [0u8; 32];
            leaf[31] = i;
            raw_leaves.push(leaf);
            if i <= 3 {
                mmr_old.append(leaf);
            }
            mmr_new.append(leaf);
        }
        let old_root = mmr_old.root();
        let new_root = mmr_new.root();
        let old_root_hex = hex::encode(old_root);
        let new_root_hex = hex::encode(new_root);
        let leaf2_hex = hex::encode(raw_leaves[2]);

        let inc_proof = mmr_new.generate_proof(2).expect("inclusion proof");
        let inc_json = serde_json::to_string(&inc_proof).expect("serialize inclusion proof");
        let dup_inc_json = inject_dup_extra(&inc_json);

        let cons_proof = mmr_new
            .generate_consistency_proof(3)
            .expect("consistency proof");
        let cons_json = serde_json::to_string(&cons_proof).expect("serialize consistency proof");
        let dup_cons_json = inject_dup_extra(&cons_json);

        // 1. verify_mmr_inner
        assert_eq!(
            verify_mmr_inner(&raw_leaves[2], &inc_json, &new_root),
            Ok(true)
        );
        let err = verify_mmr_inner(&raw_leaves[2], &dup_inc_json, &new_root)
            .expect_err("verify_mmr_inner deve rejeitar chave duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_mmr_inner, obtido: {err}"
        );

        // 2. verify_mmr_consistency_v2_bytes_inner
        assert_eq!(
            verify_mmr_consistency_v2_bytes_inner(&old_root, &new_root, &cons_json),
            Ok(true)
        );
        let err = verify_mmr_consistency_v2_bytes_inner(&old_root, &new_root, &dup_cons_json)
            .expect_err("verify_mmr_consistency_v2_bytes deve rejeitar chave duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_mmr_consistency_v2_bytes, obtido: {err}"
        );

        // 3. verify_mmr_inclusion
        assert!(verify_mmr_inclusion(
            &raw_leaves[2],
            2,
            5,
            inc_json.as_bytes(),
            &new_root_hex,
        ));
        assert!(
            !verify_mmr_inclusion(&raw_leaves[2], 2, 5, dup_inc_json.as_bytes(), &new_root_hex,),
            "verify_mmr_inclusion deve rejeitar chave duplicada"
        );

        // 4. verify_mmr_consistency
        assert!(verify_mmr_consistency(
            3,
            5,
            &old_root_hex,
            &new_root_hex,
            &cons_json,
        ));
        assert!(
            !verify_mmr_consistency(3, 5, &old_root_hex, &new_root_hex, &dup_cons_json),
            "verify_mmr_consistency deve rejeitar chave duplicada"
        );

        // 5. verify_mmr_inclusion_v2
        assert!(verify_mmr_inclusion_v2(
            &leaf2_hex,
            &inc_json,
            &new_root_hex,
        ));
        assert!(
            !verify_mmr_inclusion_v2(&leaf2_hex, &dup_inc_json, &new_root_hex),
            "verify_mmr_inclusion_v2 deve rejeitar chave duplicada"
        );

        // 6. verify_mmr_consistency_v2
        assert!(verify_mmr_consistency_v2(
            &old_root_hex,
            &new_root_hex,
            &cons_json,
        ));
        assert!(
            !verify_mmr_consistency_v2(&old_root_hex, &new_root_hex, &dup_cons_json),
            "verify_mmr_consistency_v2 deve rejeitar chave duplicada"
        );

        // mmr_root_hex e verify_ml_dsa_65 rejeitam objetos maliciosos com chaves duplicadas.
        assert!(!mmr_root_hex(&serde_json::json!([leaf2_hex]).to_string()).is_empty());
        assert!(mmr_root_hex(r#"{"a":"00","a":"01"}"#).is_empty());
        assert!(!verify_ml_dsa_65(
            b"msg",
            &[0u8; 32],
            "00",
            r#"{"k":"00","k":"01"}"#
        ));

        // 7. verify_gov_synthetic_inner
        let cred = b"synthetic-cin-credential-payload";
        let gov_sk = SigningKey::from_bytes(&[7u8; 32]);
        let gov_vk_hex = hex::encode(gov_sk.verifying_key().to_bytes());
        let evidence = arkhe_verify_core::gov::Evidence {
            profile: "arkhe-gov-synthetic-v1".to_string(),
            jurisdiction: "BR".to_string(),
            credential_type: "CIN_SYNTHETIC".to_string(),
            credential_digest: credential_digest(cred),
            verifier: "fixture-only-not-vio".to_string(),
        };
        let ev_leaf = evidence_leaf(&evidence).expect("evidence leaf");
        let gov_mmr = arkhe_verify_core::mmr::Mmr::from_raw_leaves(&[
            ev_leaf.as_slice(),
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
        ]);
        let gov_root = gov_mmr.root();
        let gov_proof = gov_mmr.generate_proof(0).expect("gov proof");
        let gov_sig = gov_sk.sign(&checkpoint_payload(&gov_root, 4));
        let gov_bundle = arkhe_verify_core::gov::Bundle {
            evidence,
            leaf_index: 0,
            leaf_count: 4,
            proof: gov_proof,
            checkpoint_root: gov_root,
            checkpoint_signature_hex: hex::encode(gov_sig.to_bytes()),
        };
        let gov_bundle_json = serde_json::to_string(&gov_bundle).expect("serialize gov bundle");
        assert_eq!(
            verify_gov_synthetic_inner(cred, &gov_bundle_json, &gov_vk_hex),
            Ok(true)
        );
        let dup_gov_bundle = format!(
            r#"{{"leaf_index":0,{}"#,
            gov_bundle_json.strip_prefix('{').unwrap()
        );
        let err = verify_gov_synthetic_inner(cred, &dup_gov_bundle, &gov_vk_hex)
            .expect_err("verify_gov_synthetic deve rejeitar chave duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_gov_synthetic, obtido: {err}"
        );

        // 8. verify_gov_lifecycle_inner (all 3 JSON inputs)
        let lc_sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut receipt = LifecycleReceipt {
            version: 1,
            qualification: Qualification::SyntheticReceipt,
            credential_profile: CredentialProfile::CinVio,
            credential_digest: [0x11; 32],
            issuer_key_digest: [0x22; 32],
            policy_digest: [0x33; 32],
            validation_material_digest: [0x44; 32],
            audience: "arkhe-wasm-test".to_string(),
            challenge: [0x55; 32],
            valid_from: 1000,
            expires_at: 2000,
            verified_at: 1500,
            revocation: RevocationState::Good,
            status_this_update: 1450,
            status_next_update: 1800,
            signature_hex: String::new(),
        };
        let lc_sig = lc_sk.sign(&receipt.signing_bytes().expect("signing_bytes"));
        receipt.signature_hex = hex::encode(lc_sig.to_bytes());
        let trust = LifecycleTrust {
            verifier_key: lc_sk.verifying_key().to_bytes(),
            credential_profile: CredentialProfile::CinVio,
            issuer_key_digest: [0x22; 32],
            policy_digest: [0x33; 32],
            max_receipt_age: 600,
            max_status_age: 600,
        };
        let context = LifecycleContext {
            credential_digest: [0x11; 32],
            audience: "arkhe-wasm-test".to_string(),
            challenge: [0x55; 32],
            now: 1550,
        };
        let receipt_json = serde_json::to_string(&receipt).expect("serialize receipt");
        let trust_json = serde_json::to_string(&trust).expect("serialize trust");
        let context_json = serde_json::to_string(&context).expect("serialize context");
        assert_eq!(
            verify_gov_lifecycle_inner(&receipt_json, &trust_json, &context_json),
            Ok(true)
        );
        let dup_receipt = format!(
            r#"{{"version":1,{}"#,
            receipt_json.strip_prefix('{').unwrap()
        );
        let err = verify_gov_lifecycle_inner(&dup_receipt, &trust_json, &context_json)
            .expect_err("verify_gov_lifecycle deve rejeitar chave duplicada em receipt");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_gov_lifecycle(receipt), obtido: {err}"
        );
        let dup_trust = format!(
            r#"{{"max_receipt_age":600,{}"#,
            trust_json.strip_prefix('{').unwrap()
        );
        let err = verify_gov_lifecycle_inner(&receipt_json, &dup_trust, &context_json)
            .expect_err("verify_gov_lifecycle deve rejeitar chave duplicada em trust");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_gov_lifecycle(trust), obtido: {err}"
        );
        let dup_context = format!(
            r#"{{"now":1550,{}"#,
            context_json.strip_prefix('{').unwrap()
        );
        let err = verify_gov_lifecycle_inner(&receipt_json, &trust_json, &dup_context)
            .expect_err("verify_gov_lifecycle deve rejeitar chave duplicada em context");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em verify_gov_lifecycle(context), obtido: {err}"
        );

        // 9. absence_check
        let valid_hash = hash_for(2);
        let absence_now = 1_790_000_000 + 4 * 3600;
        assert!(absence_check(SPEC, 2, &valid_hash, absence_now).is_ok());
        let dup_spec = inject_dup_extra(SPEC);
        let err = absence_check(&dup_spec, 2, &valid_hash, absence_now)
            .expect_err("absence_check deve rejeitar chave duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em absence_check, obtido: {err}"
        );

        // 10. evaluate_solana_swap_message_v0_inner (duplicate keys + deny_unknown_fields)
        let key = |s: u8| {
            let mut b = [s; 32];
            b[0] = s.wrapping_add(1);
            base58_encode(&b)
        };
        let taker = key(11);
        let taker_in = key(12);
        let recipient = key(13);
        let dest_ata = key(14);
        let in_mint = key(21);
        let out_mint = key(22);
        let swap_prog = key(31);
        let pool_in = key(41);
        let pool_out = key(42);
        let blockhash = base58_encode(&[77u8; 32]);
        let disc = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08];
        let mut ix_data = Vec::new();
        ix_data.extend_from_slice(&disc);
        ix_data.extend_from_slice(&80_000_000u64.to_le_bytes());
        ix_data.extend_from_slice(&96_000_000u64.to_le_bytes());

        let swap_payload = serde_json::json!({
            "network": "solana-mainnet-beta",
            "instructions": [{
                "programId": swap_prog,
                "accounts": [
                    { "pubkey": taker, "isSigner": true, "isWritable": true },
                    { "pubkey": taker_in, "isSigner": false, "isWritable": true },
                    { "pubkey": dest_ata, "isSigner": false, "isWritable": true },
                    { "pubkey": in_mint, "isSigner": false, "isWritable": false },
                    { "pubkey": out_mint, "isSigner": false, "isWritable": false },
                    { "pubkey": pool_in, "isSigner": false, "isWritable": true },
                    { "pubkey": pool_out, "isSigner": false, "isWritable": true },
                    { "pubkey": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "isSigner": false, "isWritable": false }
                ],
                "data": base64_encode(&ix_data)
            }]
        });
        let compile_req = serde_json::json!({
            "payer": taker,
            "recentBlockhash": blockhash,
            "swapInstructionsPayload": swap_payload,
            "addressLookupTables": []
        })
        .to_string();
        let compiled_json = compile_solana_swap_inner(&compile_req).expect("compile swap");
        let compiled: serde_json::Value = serde_json::from_str(&compiled_json).unwrap();
        let msg_bytes =
            base64_decode_strict(compiled["compiledMessageBase64"].as_str().unwrap()).unwrap();

        let eval_ctx = serde_json::json!({
            "policy": {
                "policyId": "wasm-eval-f01-test",
                "network": "solana-mainnet-beta",
                "taker": taker,
                "takerInputTokenAccount": taker_in,
                "authorizedRecipient": recipient,
                "authorizedDestinationTokenAccount": dest_ata,
                "inputMint": in_mint,
                "outputMint": out_mint,
                "maxInputAssetDebit": "100000000",
                "maxSolAncillaryDebit": "3000000",
                "minOutputNetCredit": "95000000",
                "trustedAltAttesterKeys": {},
                "coveredSwapPrograms": {}
            },
            "addressLookupTables": [],
            "swapInstructionsPayload": swap_payload
        });
        let eval_ctx_json = eval_ctx.to_string();
        assert!(evaluate_solana_swap_message_v0_inner(&msg_bytes, &eval_ctx_json).is_ok());

        // Chave duplicada dentro de BTreeMap `trustedAltAttesterKeys` (silenciosamente aceita por serde_json::from_str).
        let dup_map_ctx = eval_ctx_json.replacen(
            r#""trustedAltAttesterKeys":{}"#,
            r#""trustedAltAttesterKeys":{"k1":"00","k1":"11"}"#,
            1,
        );
        let err = evaluate_solana_swap_message_v0_inner(&msg_bytes, &dup_map_ctx)
            .expect_err("evaluate_solana_swap_message_v0 deve rejeitar chave duplicada");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key em evaluate_solana_swap_message_v0, obtido: {err}"
        );

        // Campo desconhecido na raiz de EvaluationContext (`#[serde(deny_unknown_fields)]`).
        let mut unknown_ctx = eval_ctx.clone();
        unknown_ctx.as_object_mut().unwrap().insert(
            "unexpectedContextField".to_string(),
            serde_json::json!(true),
        );
        let err = evaluate_solana_swap_message_v0_inner(&msg_bytes, &unknown_ctx.to_string())
            .expect_err("evaluate_solana_swap_message_v0 deve rejeitar campo desconhecido");
        assert!(
            err.contains("unknown field"),
            "esperava unknown field em evaluate_solana_swap_message_v0, obtido: {err}"
        );
    }

    #[test]
    fn wasm_strict_json_rejects_nfc_collision_depth_over_32_and_trailing_data() {
        // 1. Colisão Unicode NFC ("é" U+00E9 vs "e\u{0301}" U+0065 U+0301) via consumidor WASM.
        let nfc_req = "{\"é\":1,\"e\u{0301}\":2}";
        let err = crate::compile_solana_swap_inner(nfc_req)
            .expect_err("compile_solana_swap_inner deve rejeitar colisão NFC");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava duplicate JSON object key para colisão NFC em WASM, obtido: {err}"
        );

        // 2. Profundidade 33 (> DEFAULT_MAX_JSON_DEPTH = 32) via consumidor WASM.
        let mut deep_json = String::new();
        for _ in 0..=arkhe_verify_core::DEFAULT_MAX_JSON_DEPTH {
            deep_json.push_str(r#"{"a":"#);
        }
        deep_json.push('1');
        for _ in 0..=arkhe_verify_core::DEFAULT_MAX_JSON_DEPTH {
            deep_json.push('}');
        }
        let err = crate::compile_solana_swap_inner(&deep_json)
            .expect_err("compile_solana_swap_inner deve rejeitar profundidade 33");
        assert!(
            err.contains("exceeds maximum of 32"),
            "esperava erro de profundidade máxima 32 em WASM, obtido: {err}"
        );

        // 3. Trailing data (`{"a":1}{"b":2}`) via consumidor WASM.
        let trailing_json = r#"{"a":1}{"b":2}"#;
        let err = crate::verify_gov_lifecycle_inner(trailing_json, "{}", "{}")
            .expect_err("verify_gov_lifecycle_inner deve rejeitar trailing data");
        assert!(
            err.contains("trailing data"),
            "esperava trailing data em WASM, obtido: {err}"
        );
    }
}
