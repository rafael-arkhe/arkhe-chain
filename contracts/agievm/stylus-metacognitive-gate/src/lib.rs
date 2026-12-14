//! Contrato Arbitrum Stylus unificado: verificação Ed25519 + MetacognitiveGate em ponto fixo.
//!
//! Executa em um único módulo WASM determinístico (zero `f64`, zero dependência de `arkhe-core`):
//! 1. Verificação criptográfica Ed25519 estrita (`ed25519-compact` sem `std`) antes de qualquer
//!    mutação de estado ou chamada externa a `ModelRegistry.sol`;
//! 2. Invariantes MG-1 a MG-7 em aritmética inteira escalada por `FIXED_SCALE = 1_000_000`;
//! 3. Ledger append-only on-chain com `proof_hash` SHA-256;
//! 4. Registro append-only de novas versões em `ModelRegistry.sol` via `registerVersion(bytes32,address)`.

#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(not(any(test, feature = "export-abi")), no_std)]
extern crate alloc;

pub mod fixed_point;

use alloc::vec;
use alloc::vec::Vec;
use alloy_primitives::{Address, FixedBytes, U64};
use stylus_sdk::abi::Bytes;
use stylus_sdk::prelude::*;

use crate::fixed_point::{
    compute_proof_hash_fp, compute_proposal_signing_digest, compute_scope_hash_bytes,
    compute_transition_key, compute_weights_hash_fp_packed, is_dual_dao_mandate_valid,
    is_forbidden_scope_bytes, recompute_l2_delta_fp_packed, verify_ed25519_strict,
    within_tolerance_fp, STATUS_AUTHORIZED_FOR_INTEGRATION, STATUS_REJECTED_APPROVAL_REPLAY,
    STATUS_REJECTED_AUTHORITY_VIOLATION, STATUS_REJECTED_BUDGET_EXHAUSTED,
    STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK, STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
    STATUS_REJECTED_DELTA_NORM_VIOLATION, STATUS_REJECTED_FALSIFIED_METRICS,
    STATUS_REJECTED_INVALID_METRICS, STATUS_REJECTED_INVALID_SIGNATURE,
    STATUS_REJECTED_NO_MANDATE, STATUS_REJECTED_STALE_PREDECESSOR,
    STATUS_REJECTED_UNAUTHORIZED_SIGNER,
};

const ERR_ALREADY_INITIALIZED: &[u8] = b"INIT";
const ERR_NOT_INITIALIZED: &[u8] = b"NINI";
const ERR_INVALID_INIT: &[u8] = b"INVI";
const ERR_REGISTRY_CALL: &[u8] = b"REGC";
const ERR_UNAUTHORIZED: &[u8] = b"UNAU";
const ERR_INVALID_MANDATE: &[u8] = b"IMND";

sol_interface! {
    /// Interface mínima do contrato Solidity `ModelRegistry.sol` (append-only).
    interface IModelRegistry {
        function registerVersion(bytes32 model_id, address model) external;
    }
}

sol_storage! {
    #[entrypoint]
    pub struct StylusMetacognitiveGate {
        bool initialized;
        address model_registry;
        bytes32 authorized_signer;

        // Política imutável em ponto fixo (MG-6)
        uint64 max_delta_norm_fp;
        uint64 max_budget_ratio_fp;
        uint64 max_forgetting_tolerance_fp;
        uint64 max_cumulative_delta_norm_fp;
        uint64 delta_tolerance_fp;
        mapping(bytes32 => bool) allowed_scopes;

        // Estado do gate
        bytes32 active_model_hash;
        bytes32 active_model_id;
        uint64 cumulative_delta_norm_fp;
        uint64 ledger_count;

        // Conjuntos anti-replay (MG-5)
        mapping(bytes32 => bool) consumed_proposals;
        mapping(bytes32 => bool) superseded_hashes;
        mapping(bytes32 => bool) approved_transitions;

        // Ledger append-only (MG-5 / MG-7):
        // ledger_meta empacota em bytes32: byte 0 = approved, byte 1 = status_code, bytes 2..10 = recomputed_delta_norm_fp (BE).
        mapping(uint64 => bytes32) ledger_proof_hashes;
        mapping(uint64 => bytes32) ledger_model_hash_after;
        mapping(uint64 => bytes32) ledger_meta;

        // Mandato conjunto DAODAO + Agents DAO (paridade com MetacognitiveGate.sol e CosmWasm)
        address governance;
        address dao_dao_authority;
        address agents_dao_authority;
        mapping(bytes32 => bytes32) mandate_model_id;
        mapping(bytes32 => bytes32) mandate_hash_after;
        mapping(bytes32 => uint64) mandate_expires_at;
        mapping(bytes32 => bool) mandate_daodao_approved;
        mapping(bytes32 => bool) mandate_agents_dao_approved;
        mapping(bytes32 => bool) mandate_revoked;
        mapping(bytes32 => bool) mandate_consumed;
    }
}

#[public]
impl StylusMetacognitiveGate {
    /// Inicializa o gate com política imutável (MG-6), endereço de `ModelRegistry` e chave pública Ed25519 autorizada.
    ///
    /// - `init_hashes = [authorized_signer, initial_model_hash, initial_model_id]`
    /// - `policy_fp = [max_delta_norm_fp, max_budget_ratio_fp, max_forgetting_tolerance_fp, max_cumulative_delta_norm_fp, delta_tolerance_fp]`
    pub fn initialize(
        &mut self,
        model_registry: Address,
        init_hashes: [FixedBytes<32>; 3],
        policy_fp: [u64; 5],
        allowed_scope_hashes_packed: Bytes,
    ) -> Result<(), Vec<u8>> {
        let authorized_signer = init_hashes[0];
        let initial_model_hash = init_hashes[1];
        let initial_model_id = init_hashes[2];
        if self.initialized.get() {
            return Err(ERR_ALREADY_INITIALIZED.to_vec());
        }
        let (scope_chunks, scope_rem) = allowed_scope_hashes_packed.0.as_chunks::<32>();
        if model_registry.is_zero()
            || authorized_signer.is_zero()
            || scope_chunks.is_empty()
            || !scope_rem.is_empty()
        {
            return Err(ERR_INVALID_INIT.to_vec());
        }

        self.model_registry.set(model_registry);
        self.authorized_signer.set(authorized_signer);
        self.active_model_hash.set(initial_model_hash);
        self.active_model_id.set(initial_model_id);
        self.max_delta_norm_fp.set(U64::from(policy_fp[0]));
        self.max_budget_ratio_fp.set(U64::from(policy_fp[1]));
        self.max_forgetting_tolerance_fp
            .set(U64::from(policy_fp[2]));
        self.max_cumulative_delta_norm_fp
            .set(U64::from(policy_fp[3]));
        self.delta_tolerance_fp.set(U64::from(policy_fp[4]));

        for chunk in scope_chunks {
            let scope_hash = FixedBytes::from(*chunk);
            if scope_hash.is_zero() {
                return Err(ERR_INVALID_INIT.to_vec());
            }
            self.allowed_scopes.setter(scope_hash).set(true);
        }

        self.governance.set(self.vm().msg_sender());
        self.initialized.set(true);
        Ok(())
    }

    /// Configura as autoridades conjuntas DAODAO e Agents DAO para mandatos de promoção.
    pub fn set_dao_authorities(
        &mut self,
        dao_dao: Address,
        agents_dao: Address,
    ) -> Result<(), Vec<u8>> {
        if !self.initialized.get() {
            return Err(ERR_NOT_INITIALIZED.to_vec());
        }
        if self.vm().msg_sender() != self.governance.get() {
            return Err(ERR_UNAUTHORIZED.to_vec());
        }
        if dao_dao.is_zero() || agents_dao.is_zero() || dao_dao == agents_dao {
            return Err(ERR_INVALID_MANDATE.to_vec());
        }
        self.dao_dao_authority.set(dao_dao);
        self.agents_dao_authority.set(agents_dao);
        Ok(())
    }

    /// Aprova um mandato de promoção pela autoridade DAODAO.
    pub fn approve_mandate_by_daodao(
        &mut self,
        proposal_id: FixedBytes<32>,
        model_id_after: FixedBytes<32>,
        model_hash_after: FixedBytes<32>,
        expires_at: u64,
    ) -> Result<(), Vec<u8>> {
        if self.vm().msg_sender() != self.dao_dao_authority.get()
            || self.dao_dao_authority.get().is_zero()
        {
            return Err(ERR_UNAUTHORIZED.to_vec());
        }
        self.record_dao_approval(proposal_id, model_id_after, model_hash_after, expires_at, true)
    }

    /// Aprova um mandato de promoção pela autoridade Agents DAO.
    pub fn approve_mandate_by_agents_dao(
        &mut self,
        proposal_id: FixedBytes<32>,
        model_id_after: FixedBytes<32>,
        model_hash_after: FixedBytes<32>,
        expires_at: u64,
    ) -> Result<(), Vec<u8>> {
        if self.vm().msg_sender() != self.agents_dao_authority.get()
            || self.agents_dao_authority.get().is_zero()
        {
            return Err(ERR_UNAUTHORIZED.to_vec());
        }
        self.record_dao_approval(proposal_id, model_id_after, model_hash_after, expires_at, false)
    }

    /// Revoga um mandato de promoção (acionável por DAODAO, Agents DAO ou governança).
    pub fn revoke_mandate(&mut self, proposal_id: FixedBytes<32>) -> Result<(), Vec<u8>> {
        let sender = self.vm().msg_sender();
        if sender != self.governance.get()
            && sender != self.dao_dao_authority.get()
            && sender != self.agents_dao_authority.get()
        {
            return Err(ERR_UNAUTHORIZED.to_vec());
        }
        self.mandate_revoked.setter(proposal_id).set(true);
        Ok(())
    }

    /// Interface compatível com `ISignatureVerifier.verify(...)` do `ActionGate.sol` para o esquema `ED25519`.
    pub fn verify(
        &self,
        message_hash: FixedBytes<32>,
        signature: Bytes,
        pubkey: Bytes,
        signature_scheme: FixedBytes<32>,
    ) -> (bool, FixedBytes<32>) {
        if signature_scheme != self.vm().native_keccak256(b"ED25519") {
            return (
                false,
                self.vm()
                    .native_keccak256(b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"),
            );
        }
        if verify_ed25519_strict(&pubkey.0, message_hash.as_slice(), &signature.0) {
            (true, self.vm().native_keccak256(b"APPROVED"))
        } else {
            (
                false,
                self.vm().native_keccak256(b"REJECTED_INVALID_SIGNATURE"),
            )
        }
    }

    /// Avalia e aplica uma proposta de transição assinada via Ed25519 em aritmética inteira de ponto fixo.
    ///
    /// - `ids_and_predecessor = [proposal_id, model_id_after, model_hash_before]`
    /// - `metrics_fp = [declared_delta_norm_fp, budget_ratio_fp, forgetting_estimate_fp, nonce]`
    #[allow(clippy::too_many_arguments)]
    pub fn submit_transition(
        &mut self,
        ids_and_predecessor: [FixedBytes<32>; 3],
        target_model_address: Address,
        target_scope: Bytes,
        metrics_fp: [u64; 4],
        weights_before_packed: Bytes,
        weights_after_packed: Bytes,
        signer_pubkey: FixedBytes<32>,
        signature: Bytes,
    ) -> Result<(bool, u8, u64, FixedBytes<32>, FixedBytes<32>), Vec<u8>> {
        if !self.initialized.get() {
            return Err(ERR_NOT_INITIALIZED.to_vec());
        }

        let proposal_id = ids_and_predecessor[0];
        let model_id_after = ids_and_predecessor[1];
        let model_hash_before = ids_and_predecessor[2];
        let declared_delta_norm_fp = metrics_fp[0];
        let budget_ratio_fp = metrics_fp[1];
        let forgetting_estimate_fp = metrics_fp[2];
        let nonce = metrics_fp[3];

        // Requisito 3: verificar signatário e assinatura Ed25519 antes de qualquer mutação de estado.
        let authorized = self.authorized_signer.get();
        if signer_pubkey != authorized {
            return Ok((
                false,
                STATUS_REJECTED_UNAUTHORIZED_SIGNER,
                0,
                self.active_model_hash.get(),
                FixedBytes::ZERO,
            ));
        }

        let scope_hash = compute_scope_hash_bytes(&target_scope.0);
        let opt_hash_after = compute_weights_hash_fp_packed(&weights_after_packed.0);
        let hash_after_bytes = opt_hash_after.unwrap_or([0u8; 32]);
        let signing_digest = compute_proposal_signing_digest(
            &proposal_id.0,
            &model_id_after.0,
            &target_model_address.0 .0,
            &model_hash_before.0,
            &hash_after_bytes,
            &scope_hash,
            declared_delta_norm_fp,
            budget_ratio_fp,
            forgetting_estimate_fp,
            nonce,
        );

        if !verify_ed25519_strict(&signer_pubkey.0, &signing_digest, &signature.0) {
            return Ok((
                false,
                STATUS_REJECTED_INVALID_SIGNATURE,
                0,
                self.active_model_hash.get(),
                FixedBytes::ZERO,
            ));
        }

        // Verificação fail-closed do mandato conjunto DAODAO + Agents DAO quando autoridades estiverem configuradas.
        if !self.dao_dao_authority.get().is_zero() || !self.agents_dao_authority.get().is_zero() {
            let now_ts = self.vm().block_timestamp();
            let valid_mandate = is_dual_dao_mandate_valid(
                self.mandate_daodao_approved.get(proposal_id),
                self.mandate_agents_dao_approved.get(proposal_id),
                self.mandate_revoked.get(proposal_id),
                self.mandate_consumed.get(proposal_id),
                self.mandate_expires_at.get(proposal_id).to(),
                now_ts,
            ) && self.mandate_model_id.get(proposal_id) == model_id_after
                && self.mandate_hash_after.get(proposal_id) == FixedBytes::from(hash_after_bytes);
            if !valid_mandate {
                return Ok((
                    false,
                    STATUS_REJECTED_NO_MANDATE,
                    0,
                    self.active_model_hash.get(),
                    FixedBytes::ZERO,
                ));
            }
        }

        // Avaliação consolidada dos invariantes MG-1 a MG-7 em ponto fixo.
        let (approved, status_code, recomputed_delta_fp, hash_after_fb) = self.evaluate_invariants(
            proposal_id,
            model_id_after,
            target_model_address,
            &target_scope.0,
            scope_hash,
            model_hash_before,
            declared_delta_norm_fp,
            budget_ratio_fp,
            forgetting_estimate_fp,
            &weights_before_packed.0,
            &weights_after_packed.0,
            opt_hash_after,
        );

        let decision = self.finalize_entry(
            proposal_id,
            scope_hash,
            model_hash_before,
            hash_after_fb,
            recomputed_delta_fp,
            approved,
            status_code,
            approved,
        );

        if approved {
            if !self.dao_dao_authority.get().is_zero() || !self.agents_dao_authority.get().is_zero()
            {
                self.mandate_consumed.setter(proposal_id).set(true);
            }
            self.active_model_id.set(model_id_after);
            let registry = IModelRegistry::new(self.model_registry.get());
            let call_ctx = Call::new_mutating(self);
            registry
                .register_version(self.vm(), call_ctx, model_id_after, target_model_address)
                .map_err(|_| ERR_REGISTRY_CALL.to_vec())?;
        }

        Ok(decision)
    }

    /// Retorna o estado consolidado do gate:
    /// `([activeModelHash, activeModelId, authorizedSigner], [cumulativeDeltaNormFp, ledgerLength], modelRegistry)`.
    pub fn get_state(&self) -> ([FixedBytes<32>; 3], [u64; 2], Address) {
        (
            [
                self.active_model_hash.get(),
                self.active_model_id.get(),
                self.authorized_signer.get(),
            ],
            [
                self.cumulative_delta_norm_fp.get().to(),
                self.ledger_count.get().to(),
            ],
            self.model_registry.get(),
        )
    }

    pub fn get_ledger_entry(
        &self,
        sequence: u64,
    ) -> (bool, u8, u64, FixedBytes<32>, FixedBytes<32>) {
        let idx = U64::from(sequence);
        let meta = self.ledger_meta.get(idx).0;
        let approved = meta[0] != 0;
        let status_code = meta[1];
        let recomputed_delta = u64::from_be_bytes([
            meta[2], meta[3], meta[4], meta[5], meta[6], meta[7], meta[8], meta[9],
        ]);
        (
            approved,
            status_code,
            recomputed_delta,
            self.ledger_model_hash_after.get(idx),
            self.ledger_proof_hashes.get(idx),
        )
    }
}

impl StylusMetacognitiveGate {
    fn record_dao_approval(
        &mut self,
        proposal_id: FixedBytes<32>,
        model_id_after: FixedBytes<32>,
        model_hash_after: FixedBytes<32>,
        expires_at: u64,
        is_daodao: bool,
    ) -> Result<(), Vec<u8>> {
        if proposal_id.is_zero()
            || model_id_after.is_zero()
            || model_hash_after.is_zero()
            || expires_at <= self.vm().block_timestamp()
        {
            return Err(ERR_INVALID_MANDATE.to_vec());
        }
        if self.mandate_revoked.get(proposal_id) || self.mandate_consumed.get(proposal_id) {
            return Err(ERR_INVALID_MANDATE.to_vec());
        }
        let existing_model = self.mandate_model_id.get(proposal_id);
        let existing_hash = self.mandate_hash_after.get(proposal_id);
        if !existing_model.is_zero()
            && (existing_model != model_id_after || existing_hash != model_hash_after)
        {
            return Err(ERR_INVALID_MANDATE.to_vec());
        }
        self.mandate_model_id.setter(proposal_id).set(model_id_after);
        self.mandate_hash_after
            .setter(proposal_id)
            .set(model_hash_after);
        let prev_exp: u64 = self.mandate_expires_at.get(proposal_id).to();
        let next_exp = if prev_exp == 0 || expires_at < prev_exp {
            expires_at
        } else {
            prev_exp
        };
        self.mandate_expires_at
            .setter(proposal_id)
            .set(U64::from(next_exp));
        if is_daodao {
            self.mandate_daodao_approved.setter(proposal_id).set(true);
        } else {
            self.mandate_agents_dao_approved
                .setter(proposal_id)
                .set(true);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_invariants(
        &self,
        proposal_id: FixedBytes<32>,
        model_id_after: FixedBytes<32>,
        target_model_address: Address,
        target_scope: &[u8],
        scope_hash: [u8; 32],
        model_hash_before: FixedBytes<32>,
        declared_delta_norm_fp: u64,
        budget_ratio_fp: u64,
        forgetting_estimate_fp: u64,
        weights_before_raw: &[u8],
        weights_after_raw: &[u8],
        opt_hash_after: Option<[u8; 32]>,
    ) -> (bool, u8, u64, FixedBytes<32>) {
        if proposal_id.is_zero() || model_id_after.is_zero() || target_model_address.is_zero() {
            return (false, STATUS_REJECTED_INVALID_METRICS, 0, FixedBytes::ZERO);
        }
        if is_forbidden_scope_bytes(target_scope)
            || !self.allowed_scopes.get(FixedBytes::from(scope_hash))
        {
            return (
                false,
                STATUS_REJECTED_AUTHORITY_VIOLATION,
                0,
                FixedBytes::ZERO,
            );
        }
        if self.consumed_proposals.get(proposal_id) {
            return (false, STATUS_REJECTED_APPROVAL_REPLAY, 0, FixedBytes::ZERO);
        }
        if weights_before_raw.is_empty()
            || weights_after_raw.is_empty()
            || !weights_before_raw.len().is_multiple_of(8)
            || weights_before_raw.len() != weights_after_raw.len()
        {
            return (
                false,
                STATUS_REJECTED_FALSIFIED_METRICS,
                0,
                FixedBytes::ZERO,
            );
        }
        let Some(recomputed_delta_fp) =
            recompute_l2_delta_fp_packed(weights_before_raw, weights_after_raw)
        else {
            return (false, STATUS_REJECTED_INVALID_METRICS, 0, FixedBytes::ZERO);
        };
        let delta_tol: u64 = self.delta_tolerance_fp.get().to();
        if !within_tolerance_fp(recomputed_delta_fp, declared_delta_norm_fp, delta_tol) {
            return (
                false,
                STATUS_REJECTED_FALSIFIED_METRICS,
                recomputed_delta_fp,
                FixedBytes::ZERO,
            );
        }
        let (Some(computed_hash_before), Some(computed_hash_after)) = (
            compute_weights_hash_fp_packed(weights_before_raw),
            opt_hash_after,
        ) else {
            return (
                false,
                STATUS_REJECTED_INVALID_METRICS,
                recomputed_delta_fp,
                FixedBytes::ZERO,
            );
        };
        let hash_after_fb = FixedBytes::from(computed_hash_after);
        if model_hash_before.is_zero() {
            return (
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        if self.superseded_hashes.get(model_hash_before) {
            return (
                false,
                STATUS_REJECTED_APPROVAL_REPLAY,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let transition_key = FixedBytes::from(compute_transition_key(
            &computed_hash_before,
            &computed_hash_after,
        ));
        if computed_hash_before != computed_hash_after
            && self.approved_transitions.get(transition_key)
        {
            return (
                false,
                STATUS_REJECTED_APPROVAL_REPLAY,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        if model_hash_before.0 != computed_hash_before {
            return (
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let active_hash = self.active_model_hash.get();
        if !active_hash.is_zero() && active_hash != model_hash_before {
            return (
                false,
                STATUS_REJECTED_STALE_PREDECESSOR,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let max_delta: u64 = self.max_delta_norm_fp.get().to();
        if recomputed_delta_fp > max_delta {
            return (
                false,
                STATUS_REJECTED_DELTA_NORM_VIOLATION,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let max_budget: u64 = self.max_budget_ratio_fp.get().to();
        if budget_ratio_fp > max_budget {
            return (
                false,
                STATUS_REJECTED_BUDGET_EXHAUSTED,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let max_forgetting: u64 = self.max_forgetting_tolerance_fp.get().to();
        if forgetting_estimate_fp > max_forgetting {
            return (
                false,
                STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        let current_cum: u64 = self.cumulative_delta_norm_fp.get().to();
        let max_cum: u64 = self.max_cumulative_delta_norm_fp.get().to();
        let Some(next_cum) = current_cum.checked_add(recomputed_delta_fp) else {
            return (
                false,
                STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                recomputed_delta_fp,
                hash_after_fb,
            );
        };
        if next_cum > max_cum {
            return (
                false,
                STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                recomputed_delta_fp,
                hash_after_fb,
            );
        }
        (
            true,
            STATUS_AUTHORIZED_FOR_INTEGRATION,
            recomputed_delta_fp,
            hash_after_fb,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_entry(
        &mut self,
        proposal_id: FixedBytes<32>,
        scope_hash: [u8; 32],
        model_hash_before: FixedBytes<32>,
        model_hash_after: FixedBytes<32>,
        recomputed_delta_norm_fp: u64,
        approved: bool,
        status_code: u8,
        record_proposal_id: bool,
    ) -> (bool, u8, u64, FixedBytes<32>, FixedBytes<32>) {
        let seq: u64 = self.ledger_count.get().to();
        let current_cum: u64 = self.cumulative_delta_norm_fp.get().to();
        let cumulative_after = if approved {
            current_cum.saturating_add(recomputed_delta_norm_fp)
        } else {
            current_cum
        };

        let active_before = self.active_model_hash.get();
        let proof_hash = FixedBytes::from(compute_proof_hash_fp(
            seq,
            &proposal_id.0,
            &scope_hash,
            &active_before.0,
            &model_hash_after.0,
            recomputed_delta_norm_fp,
            cumulative_after,
            approved,
            status_code,
        ));

        if approved {
            self.cumulative_delta_norm_fp
                .set(U64::from(cumulative_after));
            if model_hash_before != model_hash_after {
                self.superseded_hashes.setter(model_hash_before).set(true);
                let tk = FixedBytes::from(compute_transition_key(
                    &model_hash_before.0,
                    &model_hash_after.0,
                ));
                self.approved_transitions.setter(tk).set(true);
            }
            self.active_model_hash.set(model_hash_after);
        }

        if record_proposal_id {
            self.consumed_proposals.setter(proposal_id).set(true);
        }

        let seq_idx = U64::from(seq);
        let mut meta = [0u8; 32];
        meta[0] = u8::from(approved);
        meta[1] = status_code;
        meta[2..10].copy_from_slice(&recomputed_delta_norm_fp.to_be_bytes());
        self.ledger_meta.setter(seq_idx).set(FixedBytes::from(meta));
        self.ledger_model_hash_after
            .setter(seq_idx)
            .set(model_hash_after);
        self.ledger_proof_hashes.setter(seq_idx).set(proof_hash);
        self.ledger_count.set(U64::from(seq.saturating_add(1)));

        let decision_hash_after = if approved {
            model_hash_after
        } else {
            self.active_model_hash.get()
        };

        (
            approved,
            status_code,
            recomputed_delta_norm_fp,
            decision_hash_after,
            proof_hash,
        )
    }
}
