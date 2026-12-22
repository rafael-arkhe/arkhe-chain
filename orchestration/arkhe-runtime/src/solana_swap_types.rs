//! Tipos de domínio, constantes de schema, DTOs HTTP e contratos de fronteira de assinatura
//! para o gateway Arkhe x 0x Solana Swap.

use arkhe_verify_core::hash::blake3_256;
use arkhe_verify_core::rbb::mmr::{self, Proof};
use arkhe_verify_core::rfc9421::{
    base64_decode_strict, HttpRequestEvidence, HttpResponseEvidence, Rfc9421VerificationResult,
};
use arkhe_verify_core::solana_swap::{
    base58_decode_32, AddressLookupTableSnapshot, OnChainReconciliationReport,
    SolanaSwapEvaluation, SolanaSwapPolicy, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
    VERDICT_ELIGIBLE,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const AUTH_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-AUTH:v1\0";
pub(crate) const RECEIPT_DOMAIN: &[u8] = b"ARKHE:ZEROX-DECISION-RECEIPT:v1\0";
pub(crate) const CHECKPOINT_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-CHECKPOINT:v1\0";
pub(crate) const CONFIRMATION_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-CONFIRMATION:v1\0";

pub const SWAP_AUTH_SCHEMA: &str = "arkhe-solana-swap-auth/v1";
pub const SWAP_RECEIPT_SCHEMA: &str = "arkhe-zerox-decision-receipt/v1";
pub const SWAP_CHECKPOINT_SCHEMA: &str = "arkhe-solana-swap-checkpoint/v1";
pub const SWAP_CONFIRMATION_SCHEMA: &str = "arkhe-solana-swap-confirmation/v1";
pub const RUST_SWAP_AUTHORITY: &str = "arkhe-verify-core/solana_swap/v1";
pub const SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT: &str = "SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT";

pub type ClockFn = dyn Fn() -> i64 + Send + Sync;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SwapTestAuthorizationPayload {
    pub schema: String,
    pub mode: String,
    pub authority: String,
    pub auth_id: String,
    pub network: String,
    pub verdict: String,
    pub policy_digest: String,
    pub request_body_sha256: String,
    pub response_body_sha256: String,
    pub compiled_message_sha256: String,
    pub compiled_message_blake3: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedSwapTestAuthorization {
    pub payload: SwapTestAuthorizationPayload,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SwapMmrCheckpointPayload {
    pub schema: String,
    pub profile: String,
    pub network: String,
    pub leaf_count: u64,
    pub root_hex: String,
    pub issued_at: i64,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedSwapMmrCheckpoint {
    pub payload: SwapMmrCheckpointPayload,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapDecisionReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub case_id: String,
    pub provenance: String,
    pub decision_authority: String,
    pub clock_unix_seconds: i64,
    pub policy_digest: String,
    pub policy_verdict: String,
    pub signing_boundary_outcome: String,
    pub final_outcome: String,
    pub reason_code: String,
    pub reason_detail: String,
    pub http_verification: Rfc9421VerificationResult,
    pub evaluation: Option<SolanaSwapEvaluation>,
    pub authorization: Option<SignedSwapTestAuthorization>,
    pub receipt_kid: String,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapOfflineBundle {
    pub schema: String,
    pub receipt_id: String,
    pub leaf_index: u64,
    pub leaf_json_base64: String,
    pub receipt: SolanaSwapDecisionReceipt,
    pub receipt_signature_hex: String,
    pub mmr_proof: Proof,
    pub checkpoint: SignedSwapMmrCheckpoint,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateSwapRequest {
    pub case_id: String,
    pub provenance: String,
    pub request: HttpRequestEvidence,
    pub response: HttpResponseEvidence,
    /// Bytes de `MessageV0` pré-compilados (base64). Opcional quando `recentBlockhash` é informado,
    /// caso em que o backend compila `MessageV0` nativamente em Rust.
    #[serde(default)]
    pub compiled_message_base64: Option<String>,
    /// Blockhash recente Solana (base58) usado para compilação nativa em Rust de `MessageV0`
    /// quando `compiledMessageBase64` é omitido.
    #[serde(default)]
    pub recent_blockhash: Option<String>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileMessageRequest {
    #[serde(default)]
    pub payer: Option<String>,
    pub recent_blockhash: String,
    #[serde(default)]
    pub response_body_base64: Option<String>,
    #[serde(default)]
    pub swap_instructions_payload: Option<Value>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SplTokenAccountSnapshot {
    pub pubkey: String,
    pub program_owner: String,
    pub data_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrapWithGuardRequest {
    pub guard_state_pda: String,
    pub recent_blockhash: String,
    #[serde(default)]
    pub response_body_base64: Option<String>,
    #[serde(default)]
    pub swap_instructions_payload: Option<Value>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
    #[serde(default)]
    pub spl_token_accounts: Vec<SplTokenAccountSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapConfirmationReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub auth_id: String,
    pub policy_digest: String,
    pub recorded_at: i64,
    pub receipt_kid: String,
    pub reconciliation: OnChainReconciliationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedConfirmationReceipt {
    pub receipt: SolanaSwapConfirmationReceipt,
    pub receipt_json_base64: String,
    pub signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateSwapResponse {
    pub receipt_id: String,
    pub provenance: String,
    pub decision_authority: String,
    pub policy_verdict: String,
    pub final_outcome: String,
    pub reason_code: String,
    pub reason_detail: String,
    pub http_signature_valid: bool,
    pub authorization: Option<SignedSwapTestAuthorization>,
    pub receipt: SolanaSwapDecisionReceipt,
    pub receipt_signature_hex: String,
    pub mmr_proof: Proof,
    pub checkpoint: SignedSwapMmrCheckpoint,
    pub test_signer_calls: u64,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningBoundaryRequest {
    pub compiled_message_base64: String,
    pub authorization: SignedSwapTestAuthorization,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeysDocument {
    pub schema: String,
    pub authority: String,
    pub network: String,
    pub policy_digest: String,
    pub auth_key_id: String,
    pub auth_public_key_hex: String,
    pub receipt_key_id: String,
    pub receipt_public_key_hex: String,
    pub checkpoint_key_id: String,
    pub checkpoint_public_key_hex: String,
    pub trusted_0x_key_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListReceiptsQuery {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBoundaryEventsQuery {
    pub auth_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBundleResponse {
    pub valid: bool,
    pub error: Option<String>,
    pub receipt_id: String,
    pub policy_verdict: String,
    pub provenance: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningBoundaryResponse {
    pub accepted: bool,
    pub signing_boundary_outcome: String,
    pub reject_code: Option<String>,
    pub reject_detail: Option<String>,
    pub received_message_sha256: String,
    pub received_message_blake3: String,
    pub authorized_message_sha256: String,
    pub exact_message_match: bool,
    pub test_signer_calls: u64,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShadowQuoteAndEvaluateRequest {
    pub case_id: String,
    pub amount_in: u64,
    #[serde(default)]
    pub token_in: Option<String>,
    #[serde(default)]
    pub token_out: Option<String>,
    #[serde(default)]
    pub taker: Option<String>,
    #[serde(default)]
    pub slippage_bps: Option<u32>,
    #[serde(default)]
    pub recent_blockhash: Option<String>,
    #[serde(default)]
    pub fetch_alts: Option<bool>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconcileRpcRequest {
    pub tx_signature: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackTransactionRequest {
    pub tx_signature: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationTickSummary {
    pub checked: usize,
    pub completed: usize,
    pub deferred: usize,
}

/// Contrato para uma fronteira de assinatura isolada downstream (HSM / KMS / enclave).
/// Implementações DEVEM verificar independentemente a assinatura Ed25519 de `authorization`
/// e os digests `compiled_message_sha256` / `compiled_message_blake3` dentro do enclave antes de assinar.
pub struct SigningSinkInvocation<'a> {
    pub auth_id: &'a str,
    pub compiled_message_bytes: &'a [u8],
    pub compiled_message_sha256: &'a str,
    pub compiled_message_blake3: &'a str,
    pub authorization: &'a SignedSwapTestAuthorization,
}

#[derive(Debug, Clone)]
pub struct SigningSinkOutcome {
    pub mode_label: String,
    pub real_signature_produced: bool,
}

pub trait IsolatedSigningSink: Send + Sync {
    fn name(&self) -> &'static str;
    fn accept_authorized_message(
        &self,
        invocation: &SigningSinkInvocation<'_>,
    ) -> Result<SigningSinkOutcome, String>;
}

/// Sink dry-run padrão fail-safe: NUNCA assina uma transação Solana real e NUNCA faz broadcast.
#[derive(Debug, Default)]
pub struct DryRunSigningSink;

impl IsolatedSigningSink for DryRunSigningSink {
    fn name(&self) -> &'static str {
        "dry-run-sink"
    }

    fn accept_authorized_message(
        &self,
        invocation: &SigningSinkInvocation<'_>,
    ) -> Result<SigningSinkOutcome, String> {
        if invocation.compiled_message_sha256
            != invocation.authorization.payload.compiled_message_sha256
            || invocation.compiled_message_blake3
                != invocation.authorization.payload.compiled_message_blake3
        {
            return Err("sink invariant failed: message digest mismatch".to_string());
        }
        Ok(SigningSinkOutcome {
            mode_label: "ACCEPTED_DRY_RUN".to_string(),
            real_signature_produced: false,
        })
    }
}

fn verify_ed25519_hex(domain: &[u8], payload: &[u8], sig_hex: &str, vk: &VerifyingKey) -> bool {
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let mut preimage = Vec::with_capacity(domain.len() + payload.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(payload);
    vk.verify_strict(&preimage, &sig).is_ok()
}

pub fn verify_signed_authorization(
    auth: &SignedSwapTestAuthorization,
    auth_vk: &VerifyingKey,
    now_unix_seconds: i64,
) -> Result<(), (&'static str, String)> {
    if auth.payload.schema != SWAP_AUTH_SCHEMA
        || auth.payload.verdict != VERDICT_ELIGIBLE
        || auth.payload.authority != RUST_SWAP_AUTHORITY
    {
        return Err((
            "NON_ELIGIBLE_AUTHORIZATION",
            "Authorization schema, verdict, or authority is invalid.".to_string(),
        ));
    }
    let payload_bytes = serde_json::to_vec(&auth.payload).map_err(|e| {
        (
            "MALFORMED_AUTHORIZATION",
            format!("serialization failed: {e}"),
        )
    })?;
    if !verify_ed25519_hex(AUTH_DOMAIN, &payload_bytes, &auth.signature_hex, auth_vk) {
        return Err((
            "INVALID_AUTHORIZATION_SIGNATURE",
            "Authorization Ed25519 signature verification failed.".to_string(),
        ));
    }
    if now_unix_seconds < auth.payload.issued_at || now_unix_seconds > auth.payload.expires_at {
        return Err((
            "AUTHORIZATION_EXPIRED_OR_NOT_YET_VALID",
            "Authorization timestamp is outside its validity window.".to_string(),
        ));
    }
    Ok(())
}

/// Verificação offline de um [`SolanaSwapOfflineBundle`] exportado contra chaves verificadoras fixadas.
/// Não requer acesso a banco de dados ou rede.
pub fn verify_solana_swap_receipt_bundle(
    bundle: &SolanaSwapOfflineBundle,
    auth_vk: &VerifyingKey,
    receipt_vk: &VerifyingKey,
    checkpoint_vk: &VerifyingKey,
) -> Result<(), String> {
    if bundle.schema != "arkhe-solana-swap-offline-bundle/v1" {
        return Err("unsupported offline bundle schema".to_string());
    }

    // 1. Verificar assinatura Ed25519 do checkpoint
    let cp_bytes = serde_json::to_vec(&bundle.checkpoint.payload).map_err(|e| e.to_string())?;
    if !verify_ed25519_hex(
        CHECKPOINT_DOMAIN,
        &cp_bytes,
        &bundle.checkpoint.signature_hex,
        checkpoint_vk,
    ) {
        return Err("checkpoint Ed25519 signature invalid".to_string());
    }

    // 2. Decodificar JSON bruto da folha e verificar assinatura Ed25519 do recibo
    let leaf_json = base64_decode_strict(&bundle.leaf_json_base64)?;
    if !verify_ed25519_hex(
        RECEIPT_DOMAIN,
        &leaf_json,
        &bundle.receipt_signature_hex,
        receipt_vk,
    ) {
        return Err("receipt Ed25519 signature invalid".to_string());
    }

    // 3. Verificar se o recibo decodificado corresponde exatamente ao leaf_json assinado
    let decoded_receipt: SolanaSwapDecisionReceipt =
        serde_json::from_slice(&leaf_json).map_err(|e| format!("leaf_json parse failed: {e}"))?;
    let provided_receipt_val = serde_json::to_value(&bundle.receipt).map_err(|e| e.to_string())?;
    let decoded_receipt_val = serde_json::to_value(&decoded_receipt).map_err(|e| e.to_string())?;
    if provided_receipt_val != decoded_receipt_val {
        return Err("bundle.receipt diverges from signed leaf_json_base64".to_string());
    }

    // 4. Verificar prova de inclusão rbb::mmr v3 contra a raiz assinada do checkpoint
    let leaf_digest = blake3_256(&leaf_json);
    let root_bytes = hex::decode(&bundle.checkpoint.payload.root_hex)
        .map_err(|_| "invalid checkpoint root_hex".to_string())?;
    let expected_root: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| "checkpoint root must be 32 bytes".to_string())?;
    mmr::verify(
        &leaf_digest,
        &bundle.mmr_proof,
        bundle.checkpoint.payload.leaf_count,
        &expected_root,
    )
    .map_err(|e| format!("rbb::mmr inclusion verification failed: {e:?}"))?;

    // 5. Verificar invariantes de zero assinaturas reais / zero broadcasts e elegibilidade da autorização
    if decoded_receipt.real_signatures_produced != 0 || decoded_receipt.broadcast_calls != 0 {
        return Err(
            "pilot invariant violated: real_signatures_produced or broadcast_calls non-zero"
                .to_string(),
        );
    }
    if decoded_receipt.policy_verdict == VERDICT_ELIGIBLE {
        let Some(auth) = &decoded_receipt.authorization else {
            return Err("ELEGÍVEL receipt missing authorization".to_string());
        };
        verify_signed_authorization(auth, auth_vk, decoded_receipt.clock_unix_seconds)
            .map_err(|(c, d)| format!("authorization check failed: {c}: {d}"))?;
        let Some(eval) = &decoded_receipt.evaluation else {
            return Err("ELEGÍVEL receipt missing evaluation".to_string());
        };
        if auth.payload.compiled_message_sha256 != eval.compiled_message.sha256
            || auth.payload.compiled_message_blake3 != eval.compiled_message.blake3
        {
            return Err("authorization message digest does not match evaluation".to_string());
        }
    } else if decoded_receipt.authorization.is_some() {
        return Err(format!(
            "non-eligible receipt ({}) illegally contains authorization",
            decoded_receipt.policy_verdict
        ));
    }

    Ok(())
}

/// Verificação offline da Evidência #3 (recibo de confirmação on-chain pós-execução).
pub fn verify_solana_swap_confirmation_receipt(
    signed: &SignedConfirmationReceipt,
    receipt_vk: &VerifyingKey,
) -> Result<(), String> {
    let raw_bytes = base64_decode_strict(&signed.receipt_json_base64)
        .map_err(|e| format!("invalid confirmation receiptJsonBase64: {e}"))?;
    let sig_bytes = hex::decode(&signed.signature_hex)
        .map_err(|e| format!("invalid confirmation signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "confirmation signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let mut msg = Vec::with_capacity(CONFIRMATION_DOMAIN.len() + raw_bytes.len());
    msg.extend_from_slice(CONFIRMATION_DOMAIN);
    msg.extend_from_slice(&raw_bytes);
    receipt_vk
        .verify_strict(&msg, &sig)
        .map_err(|_| "confirmation receipt Ed25519 signature invalid".to_string())?;

    let decoded: SolanaSwapConfirmationReceipt = serde_json::from_slice(&raw_bytes)
        .map_err(|e| format!("invalid confirmation receipt JSON: {e}"))?;
    if decoded.schema != SWAP_CONFIRMATION_SCHEMA {
        return Err(format!(
            "unexpected confirmation schema: {}",
            decoded.schema
        ));
    }
    let decoded_val = serde_json::to_value(&decoded).map_err(|e| e.to_string())?;
    let provided_val = serde_json::to_value(&signed.receipt).map_err(|e| e.to_string())?;
    if decoded_val != provided_val {
        return Err("confirmation receipt object does not match signed bytes".to_string());
    }
    Ok(())
}

/// Validação estrutural estrita de uma `SolanaSwapPolicy` fixada no servidor,
/// retornando seu `policyDigest` BLAKE3.
pub fn validate_solana_swap_policy(policy: &SolanaSwapPolicy) -> Result<String, String> {
    if policy.policy_id.trim().is_empty() {
        return Err("policyId must be non-empty".to_string());
    }
    if policy.network.trim().is_empty() {
        return Err("network must be non-empty".to_string());
    }
    if let Some(g) = &policy.genesis_hash {
        base58_decode_32(g).map_err(|e| format!("invalid genesisHash: {e}"))?;
    }
    for (field, val) in [
        ("taker", &policy.taker),
        ("takerInputTokenAccount", &policy.taker_input_token_account),
        ("authorizedRecipient", &policy.authorized_recipient),
        (
            "authorizedDestinationTokenAccount",
            &policy.authorized_destination_token_account,
        ),
        ("inputMint", &policy.input_mint),
        ("outputMint", &policy.output_mint),
    ] {
        base58_decode_32(val).map_err(|e| format!("invalid {field}: {e}"))?;
    }

    let parse_cap = |s: &str, name: &str| -> Result<u64, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{name} must be a non-negative integer string"));
        }
        s.parse::<u64>()
            .map_err(|_| format!("{name} overflows u64"))
    };
    let max_in = parse_cap(&policy.max_input_asset_debit, "maxInputAssetDebit")?;
    let _max_anc = parse_cap(&policy.max_sol_ancillary_debit, "maxSolAncillaryDebit")?;
    let _min_out = parse_cap(&policy.min_output_net_credit, "minOutputNetCredit")?;
    let max_total = match &policy.max_total_sol_debit {
        Some(v) => Some(parse_cap(v, "maxTotalSolDebit")?),
        None => None,
    };

    const NATIVE_WSOL_MINT: &str = "So11111111111111111111111111111111111111112";
    if policy.input_mint == NATIVE_WSOL_MINT {
        let Some(total) = max_total else {
            return Err(
                "maxTotalSolDebit is mandatory when inputMint is native SOL/wSOL".to_string(),
            );
        };
        if total < max_in {
            return Err(format!(
                "maxTotalSolDebit ({total}) must be >= maxInputAssetDebit ({max_in})"
            ));
        }
    }

    for (kid, hex_pk) in &policy.trusted_alt_attester_keys {
        if kid.trim().is_empty() {
            return Err("trustedAltAttesterKeys contains an empty key id".to_string());
        }
        let raw = hex::decode(hex_pk.trim())
            .map_err(|e| format!("trustedAltAttesterKeys[{kid}] invalid hex: {e}"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| format!("trustedAltAttesterKeys[{kid}] must be 32 bytes"))?;
        VerifyingKey::from_bytes(&arr)
            .map_err(|_| format!("trustedAltAttesterKeys[{kid}] invalid Ed25519 public key"))?;
    }

    for (prog_id, profile) in &policy.covered_swap_programs {
        base58_decode_32(prog_id)
            .map_err(|e| format!("coveredSwapPrograms key '{prog_id}' invalid base58: {e}"))?;
        if profile.name.trim().is_empty() {
            return Err(format!(
                "coveredSwapPrograms[{prog_id}].name must be non-empty"
            ));
        }
        let disc = hex::decode(profile.discriminator_hex.trim()).map_err(|e| {
            format!("coveredSwapPrograms[{prog_id}].discriminatorHex invalid hex: {e}")
        })?;
        if disc.len() != 8 {
            return Err(format!(
                "coveredSwapPrograms[{prog_id}].discriminatorHex must be 8 bytes (16 hex chars)"
            ));
        }
    }

    if let Some(guard) = &policy.trusted_swap_guard_program {
        base58_decode_32(&guard.program_id)
            .map_err(|e| format!("trustedSwapGuardProgram.programId invalid base58: {e}"))?;
        let pre = hex::decode(guard.pre_check_discriminator_hex.trim()).map_err(|e| {
            format!("trustedSwapGuardProgram.preCheckDiscriminatorHex invalid hex: {e}")
        })?;
        let post = hex::decode(guard.post_check_discriminator_hex.trim()).map_err(|e| {
            format!("trustedSwapGuardProgram.postCheckDiscriminatorHex invalid hex: {e}")
        })?;
        if pre.len() != 8 || post.len() != 8 {
            return Err(
                "trustedSwapGuardProgram preCheck/postCheck discriminators must each be 8 bytes (16 hex chars)"
                    .to_string(),
            );
        }
        if pre == post {
            return Err(
                "trustedSwapGuardProgram preCheck and postCheck discriminators must be distinct"
                    .to_string(),
            );
        }
        if guard.allowed_token_programs.is_empty() {
            return Err(
                "trustedSwapGuardProgram.allowedTokenPrograms must be non-empty".to_string(),
            );
        }
        for token_prog in &guard.allowed_token_programs {
            base58_decode_32(token_prog).map_err(|e| {
                format!(
                    "trustedSwapGuardProgram.allowedTokenPrograms '{token_prog}' invalid base58: {e}"
                )
            })?;
            if token_prog != TOKEN_PROGRAM_ID && token_prog != TOKEN_2022_PROGRAM_ID {
                return Err(format!(
                    "trustedSwapGuardProgram.allowedTokenPrograms contains untrusted program '{token_prog}'"
                ));
            }
        }
        if !guard.require_taker_authority
            || !guard.forbid_token_delegate
            || !guard.forbid_close_authority
        {
            return Err(
                "trustedSwapGuardProgram must enforce requireTakerAuthority, forbidTokenDelegate, and forbidCloseAuthority"
                    .to_string(),
            );
        }
    }

    let raw = serde_json::to_vec(policy).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(21 + raw.len());
    buf.extend_from_slice(b"ARKHE:SWAP-POLICY:v1\0");
    buf.extend_from_slice(&raw);
    Ok(hex::encode(blake3_256(&buf)))
}
