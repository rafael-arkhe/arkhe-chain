//! Tipos de domínio, constantes de schema, DTOs HTTP e contratos de fronteira de assinatura
//! para o gateway Arkhe x 0x Solana Swap.

use arkhe_verify_core::rbb::mmr::Proof;
use arkhe_verify_core::rfc9421::{
    HttpRequestEvidence, HttpResponseEvidence, Rfc9421VerificationResult,
};
use arkhe_verify_core::solana_swap::{
    AddressLookupTableSnapshot, OnChainReconciliationReport, SolanaSwapEvaluation,
};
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
