//! Servidor gRPC mTLS de entrada do `arkhe-runtime`.
//!
//! Expõe `WorkSubmissionService` (`SubmitWork`, `SubmitFederatedWork`,
//! `SubmitCognitionHandoff`) e `EvidenceQueryService` (`GetEvidence`, `GetObject`)
//! definidos em `arkhe-federation-proto`, com validação fail-closed de:
//! - identidade de certificado X.509 mTLS do cliente (allowlist);
//! - versão do protocolo (`arkhe.federation.v1`);
//! - assinatura Ed25519 do envelope `WorkIntent`;
//! - presença e assinatura Ed25519 obrigatórias de `SignedHostTelemetryBundle`.

use crate::server::LiveState;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_federation_proto::{
    ensure_protocol_version, object_kind_to_canonical_str, sign_evidence, sign_receipt,
    sign_verdict, validate_request_peer_identity, verify_host_telemetry_bundle,
    verify_work_intent, AgiVerdictCode, EvidenceEnvelope as ProtoEvidenceEnvelope,
    EvidenceQueryService, EvidenceQueryServiceServer, ExecutionReceipt, FormalVerdict,
    GetEvidenceRequest, GetEvidenceResponse, GetObjectRequest, GetObjectResponse, MtlsMaterials,
    ObjectKind, SubmitCognitionHandoffRequest, SubmitCognitionHandoffResponse,
    SubmitFederatedWorkRequest, SubmitFederatedWorkResponse, SubmitWorkRequest, SubmitWorkResponse,
    WorkSubmissionService, WorkSubmissionServiceServer, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decode_verifying_key_env(var: &str) -> Result<VerifyingKey, String> {
    let raw = std::env::var(var)
        .map_err(|_| format!("FAIL_CLOSED: {var} é obrigatório para o servidor gRPC mTLS"))?;
    let bytes = hex::decode(raw.trim())
        .map_err(|e| format!("FAIL_CLOSED: hex inválido em {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} deve conter exatamente 32 bytes (64 hex)"))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("FAIL_CLOSED: chave pública Ed25519 inválida em {var}: {e}"))
}

fn decode_signing_key_env(var: &str) -> Result<SigningKey, String> {
    let raw = std::env::var(var)
        .map_err(|_| format!("FAIL_CLOSED: {var} é obrigatório para o servidor gRPC mTLS"))?;
    let bytes = hex::decode(raw.trim())
        .map_err(|e| format!("FAIL_CLOSED: hex inválido em {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} deve conter exatamente 32 bytes (64 hex)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Configuração fail-closed do servidor gRPC mTLS de entrada do `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct InboundGrpcConfig {
    pub listen_addr: SocketAddr,
    pub mtls: MtlsMaterials,
    pub allowed_peer_identities: Vec<String>,
    pub trusted_client_verifying_key: VerifyingKey,
    pub telemetry_verifying_key: VerifyingKey,
    pub runtime_signing_key: SigningKey,
    pub rpc_timeout: Duration,
}

impl InboundGrpcConfig {
    /// Carrega a configuração do servidor gRPC mTLS de entrada a partir do ambiente.
    /// Retorna `Ok(None)` quando `ARKHE_GRPC_LISTEN_ADDR` não está definido.
    /// Falha fechado (`Err`) se o endereço estiver definido mas qualquer material mTLS ou chave faltar.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Ok(raw_addr) = std::env::var("ARKHE_GRPC_LISTEN_ADDR") else {
            return Ok(None);
        };
        if raw_addr.trim().is_empty() {
            return Ok(None);
        }
        let listen_addr: SocketAddr = raw_addr
            .trim()
            .parse()
            .map_err(|e| format!("FAIL_CLOSED: ARKHE_GRPC_LISTEN_ADDR inválido: {e}"))?;

        let ca_path = std::env::var("ARKHE_FEDERATION_MTLS_CA_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CA_CERT é obrigatório")?;
        let cert_path = std::env::var("ARKHE_FEDERATION_MTLS_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CERT é obrigatório")?;
        let key_path = std::env::var("ARKHE_FEDERATION_MTLS_KEY")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_KEY é obrigatório")?;

        let mtls = MtlsMaterials {
            ca_cert_pem: std::fs::read(&ca_path)
                .map_err(|e| format!("FAIL_CLOSED: falha ao ler {ca_path}: {e}"))?,
            cert_pem: std::fs::read(&cert_path)
                .map_err(|e| format!("FAIL_CLOSED: falha ao ler {cert_path}: {e}"))?,
            key_pem: std::fs::read(&key_path)
                .map_err(|e| format!("FAIL_CLOSED: falha ao ler {key_path}: {e}"))?,
        };

        let allowed_raw = std::env::var("ARKHE_GRPC_ALLOWED_PEERS")
            .map_err(|_| "FAIL_CLOSED: ARKHE_GRPC_ALLOWED_PEERS é obrigatório")?;
        let allowed_peer_identities: Vec<String> = allowed_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if allowed_peer_identities.is_empty() {
            return Err("FAIL_CLOSED: ARKHE_GRPC_ALLOWED_PEERS não pode ser vazio".into());
        }

        let trusted_client_verifying_key = decode_verifying_key_env("ARKHE_GATEWAY_PUBKEY_HEX")?;
        let telemetry_verifying_key = std::env::var("ARKHE_TELEMETRY_PUBKEY_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|_| decode_verifying_key_env("ARKHE_TELEMETRY_PUBKEY_HEX"))
            .transpose()?
            .unwrap_or(trusted_client_verifying_key);
        let runtime_signing_key = decode_signing_key_env("ARKHE_RUNTIME_SIGNING_KEY_HEX")?;

        let rpc_timeout = std::env::var("ARKHE_FEDERATION_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_RPC_TIMEOUT);

        Ok(Some(Self {
            listen_addr,
            mtls,
            allowed_peer_identities,
            trusted_client_verifying_key,
            telemetry_verifying_key,
            runtime_signing_key,
            rpc_timeout,
        }))
    }
}

/// Porta de persistência e federação utilizada pelo servidor gRPC mTLS do `arkhe-runtime`.
#[async_trait]
pub trait RuntimeGrpcBackend: Send + Sync + 'static {
    fn policy_digest(&self) -> Digest32;
    fn default_tenant_id(&self) -> String;

    async fn append_evidence(&self, envelope: CoreEvidenceEnvelope) -> Result<(), String>;
    async fn get_evidence(&self, digest: Digest32) -> Result<Option<CoreEvidenceEnvelope>, String>;
    async fn get_canonical_object(
        &self,
        kind: &str,
        digest: Digest32,
    ) -> Result<Option<Vec<u8>>, String>;
}

/// Implementação real de [`RuntimeGrpcBackend`] respaldada por [`LiveState`] (`PgWormGraph`).
pub struct LiveStateGrpcBackend {
    state: Arc<LiveState>,
    tenant_id: String,
}

impl LiveStateGrpcBackend {
    #[must_use]
    pub fn new(state: Arc<LiveState>, tenant_id: String) -> Self {
        Self { state, tenant_id }
    }
}

#[async_trait]
impl RuntimeGrpcBackend for LiveStateGrpcBackend {
    fn policy_digest(&self) -> Digest32 {
        self.state.policy.policy_digest
    }

    fn default_tenant_id(&self) -> String {
        self.tenant_id.clone()
    }

    async fn append_evidence(&self, envelope: CoreEvidenceEnvelope) -> Result<(), String> {
        self.state
            .store
            .append_verified(envelope)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn get_evidence(&self, digest: Digest32) -> Result<Option<CoreEvidenceEnvelope>, String> {
        self.state.store.get(digest).await.map_err(|e| e.to_string())
    }

    async fn get_canonical_object(
        &self,
        kind: &str,
        digest: Digest32,
    ) -> Result<Option<Vec<u8>>, String> {
        self.state
            .store
            .canonical_object(kind, digest)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Serviço gRPC mTLS unificado do `arkhe-runtime` (`WorkSubmissionService` + `EvidenceQueryService`).
pub struct RuntimeGrpcService<B: RuntimeGrpcBackend> {
    backend: Arc<B>,
    allowed_peer_identities: Vec<String>,
    trusted_client_verifying_key: VerifyingKey,
    telemetry_verifying_key: VerifyingKey,
    runtime_signing_key: SigningKey,
}

impl<B: RuntimeGrpcBackend> Clone for RuntimeGrpcService<B> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
            allowed_peer_identities: self.allowed_peer_identities.clone(),
            trusted_client_verifying_key: self.trusted_client_verifying_key,
            telemetry_verifying_key: self.telemetry_verifying_key,
            runtime_signing_key: self.runtime_signing_key.clone(),
        }
    }
}

impl<B: RuntimeGrpcBackend> RuntimeGrpcService<B> {
    #[must_use]
    pub fn new(
        backend: Arc<B>,
        allowed_peer_identities: Vec<String>,
        trusted_client_verifying_key: VerifyingKey,
        telemetry_verifying_key: VerifyingKey,
        runtime_signing_key: SigningKey,
    ) -> Self {
        Self {
            backend,
            allowed_peer_identities,
            trusted_client_verifying_key,
            telemetry_verifying_key,
            runtime_signing_key,
        }
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.runtime_signing_key.verifying_key()
    }

    fn sign_proto_envelope(
        &self,
        core: &CoreEvidenceEnvelope,
        tenant_id: String,
    ) -> ProtoEvidenceEnvelope {
        let mut proto = ProtoEvidenceEnvelope {
            protocol_version: PROTOCOL_VERSION.into(),
            record_hash: core.record_hash.0.to_vec(),
            kind: core.kind.clone(),
            subject_digest: core.subject.0.to_vec(),
            payload_digest: core.payload_digest.0.to_vec(),
            policy_digest: core
                .policy_digest
                .map(|d| d.0.to_vec())
                .unwrap_or_default(),
            causal_parents: core.causal_parents.iter().map(|d| d.0.to_vec()).collect(),
            tenant_id,
            anchored_checkpoint_hash: vec![],
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_evidence(&mut proto, &self.runtime_signing_key);
        proto
    }
}

#[tonic::async_trait]
impl<B: RuntimeGrpcBackend> WorkSubmissionService for RuntimeGrpcService<B> {
    async fn submit_work(
        &self,
        request: Request<SubmitWorkRequest>,
    ) -> Result<Response<SubmitWorkResponse>, Status> {
        let actor = validate_request_peer_identity(&request, &self.allowed_peer_identities)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(format!("FAIL_CLOSED: {e}")))?;

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: WorkIntent ausente"))?;
        let intent_digest = verify_work_intent(&intent, &self.trusted_client_verifying_key)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let telemetry = req.telemetry_attestation.ok_or_else(|| {
            Status::invalid_argument(
                "FAIL_CLOSED: SignedHostTelemetryBundle obrigatório ausente",
            )
        })?;
        verify_host_telemetry_bundle(&telemetry, &self.telemetry_verifying_key, &intent_digest)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let now = now_unix_secs();
        let policy_digest = self.backend.policy_digest();
        let tenant_id = if req.tenant_id.trim().is_empty() {
            self.backend.default_tenant_id()
        } else {
            req.tenant_id.trim().to_string()
        };

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: format!("verd-{}", hex::encode(&intent_digest[..8])),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: intent_digest.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: "arkhe-runtime-mtls-gate".into(),
            reason: "OK".into(),
            evaluated_at_unix: now,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.runtime_signing_key);

        let record_hash = Digest32::blake3(
            b"AKG:RUNTIME:GRPC:WORK:v1\0",
            &[intent_digest.as_slice(), verdict_digest.as_slice()].concat(),
        );
        let core_envelope = CoreEvidenceEnvelope {
            record_hash,
            kind: "work-authorization".into(),
            subject: Digest32(intent_digest),
            payload_digest: Digest32(verdict_digest),
            policy_digest: Some(policy_digest),
            causal_parents: vec![Digest32(intent_digest)],
        };
        self.backend
            .append_evidence(core_envelope.clone())
            .await
            .map_err(|e| Status::unavailable(format!("FAIL_CLOSED: {e}")))?;

        let evidence = self.sign_proto_envelope(&core_envelope, tenant_id);

        let output_digest = Digest32::blake3(
            b"AKG:RUNTIME:GRPC:OUTPUT:v1\0",
            format!("{actor}:{}:{}", req.capability, intent.prompt).as_bytes(),
        );
        let mut receipt = ExecutionReceipt {
            protocol_version: PROTOCOL_VERSION.into(),
            receipt_id: format!("rcpt-{}", hex::encode(&record_hash.0[..8])),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: intent_digest.to_vec(),
            verdict_digest: verdict_digest.to_vec(),
            evidence_record_hash: record_hash.0.to_vec(),
            policy_digest: policy_digest.0.to_vec(),
            operation_id: record_hash.0.to_vec(),
            execution_output_digest: output_digest.0.to_vec(),
            evidence_anchor_digest: vec![],
            status: "EXECUTED".into(),
            executed_at_unix: now,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_receipt(&mut receipt, &self.runtime_signing_key);

        Ok(Response::new(SubmitWorkResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            receipt: Some(receipt),
            evidence: Some(evidence),
            verdict: Some(verdict),
            authenticated_actor: actor,
        }))
    }

    async fn submit_federated_work(
        &self,
        request: Request<SubmitFederatedWorkRequest>,
    ) -> Result<Response<SubmitFederatedWorkResponse>, Status> {
        let actor = validate_request_peer_identity(&request, &self.allowed_peer_identities)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(format!("FAIL_CLOSED: {e}")))?;

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: WorkIntent ausente"))?;
        let intent_digest = verify_work_intent(&intent, &self.trusted_client_verifying_key)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let telemetry = req.telemetry_attestation.ok_or_else(|| {
            Status::invalid_argument(
                "FAIL_CLOSED: SignedHostTelemetryBundle obrigatório ausente",
            )
        })?;
        verify_host_telemetry_bundle(&telemetry, &self.telemetry_verifying_key, &intent_digest)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let now = now_unix_secs();
        let policy_digest = self.backend.policy_digest();
        let tenant_id = if req.tenant_id.trim().is_empty() {
            self.backend.default_tenant_id()
        } else {
            req.tenant_id.trim().to_string()
        };

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: format!("fed-verd-{}", hex::encode(&intent_digest[..8])),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: intent_digest.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: "arkhe-federated-mtls-gate".into(),
            reason: "OK".into(),
            evaluated_at_unix: now,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.runtime_signing_key);

        let record_hash = Digest32::blake3(
            b"AKG:RUNTIME:GRPC:FEDERATED:v1\0",
            &[intent_digest.as_slice(), verdict_digest.as_slice()].concat(),
        );
        let core_envelope = CoreEvidenceEnvelope {
            record_hash,
            kind: "federated-work-authorization".into(),
            subject: Digest32(intent_digest),
            payload_digest: Digest32(verdict_digest),
            policy_digest: Some(policy_digest),
            causal_parents: vec![Digest32(intent_digest)],
        };
        self.backend
            .append_evidence(core_envelope.clone())
            .await
            .map_err(|e| Status::unavailable(format!("FAIL_CLOSED: {e}")))?;
        let evidence = self.sign_proto_envelope(&core_envelope, tenant_id);

        let mut receipt = ExecutionReceipt {
            protocol_version: PROTOCOL_VERSION.into(),
            receipt_id: format!("fed-rcpt-{}", hex::encode(&record_hash.0[..8])),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: intent_digest.to_vec(),
            verdict_digest: verdict_digest.to_vec(),
            evidence_record_hash: record_hash.0.to_vec(),
            policy_digest: policy_digest.0.to_vec(),
            operation_id: record_hash.0.to_vec(),
            execution_output_digest: verdict_digest.to_vec(),
            evidence_anchor_digest: vec![],
            status: "EXECUTED".into(),
            executed_at_unix: now,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_receipt(&mut receipt, &self.runtime_signing_key);

        Ok(Response::new(SubmitFederatedWorkResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal: None,
            verdict: Some(verdict),
            evidence: Some(evidence),
            receipt: Some(receipt),
            evidence_anchor_digest: vec![],
            authenticated_actor: actor,
        }))
    }

    async fn submit_cognition_handoff(
        &self,
        request: Request<SubmitCognitionHandoffRequest>,
    ) -> Result<Response<SubmitCognitionHandoffResponse>, Status> {
        let actor = validate_request_peer_identity(&request, &self.allowed_peer_identities)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(format!("FAIL_CLOSED: {e}")))?;

        let record = req.worker_record.ok_or_else(|| {
            Status::invalid_argument("FAIL_CLOSED: WorkerExecutionRecordProto ausente")
        })?;
        if record.module_id.trim().is_empty()
            || record.module_version.trim().is_empty()
            || record.execution_id.trim().is_empty()
        {
            return Err(Status::invalid_argument(
                "FAIL_CLOSED: module_id, module_version e execution_id são obrigatórios",
            ));
        }
        if record.evidence_refs.len() < 2 {
            return Err(Status::invalid_argument(
                "FAIL_CLOSED: evidence_refs deve conter ao menos [evaluation_ref, rollback_ref]",
            ));
        }
        if record.confidence_bps > 10_000 {
            return Err(Status::invalid_argument(
                "FAIL_CLOSED: confidence_bps excede 10000",
            ));
        }
        let input_arr: [u8; 32] = record
            .input_digest
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("FAIL_CLOSED: input_digest deve ter 32 bytes"))?;
        let output_arr: [u8; 32] = record
            .output_digest
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("FAIL_CLOSED: output_digest deve ter 32 bytes"))?;

        let intent_digest = Digest32::blake3(
            b"AKG:RUNTIME:GRPC:HANDOFF-INTENT:v1\0",
            &[
                record.execution_id.as_bytes(),
                input_arr.as_slice(),
                output_arr.as_slice(),
            ]
            .concat(),
        );

        let telemetry = req.telemetry_attestation.ok_or_else(|| {
            Status::invalid_argument(
                "FAIL_CLOSED: SignedHostTelemetryBundle obrigatório ausente",
            )
        })?;
        verify_host_telemetry_bundle(&telemetry, &self.telemetry_verifying_key, &intent_digest.0)
            .map_err(|e| Status::permission_denied(format!("FAIL_CLOSED: {e}")))?;

        let record_hash = Digest32::blake3(
            b"AKG:RUNTIME:GRPC:HANDOFF-RECORD:v1\0",
            &[
                record.module_id.as_bytes(),
                record.execution_id.as_bytes(),
                output_arr.as_slice(),
            ]
            .concat(),
        );
        let causal_parents: Vec<Digest32> = record
            .evidence_refs
            .iter()
            .filter_map(|r| <[u8; 32]>::try_from(r.as_slice()).ok().map(Digest32))
            .collect();
        let policy_digest = self.backend.policy_digest();

        self.backend
            .append_evidence(CoreEvidenceEnvelope {
                record_hash,
                kind: "cognitive-proposal".into(),
                subject: Digest32(input_arr),
                payload_digest: Digest32(output_arr),
                policy_digest: Some(policy_digest),
                causal_parents,
            })
            .await
            .map_err(|e| Status::unavailable(format!("FAIL_CLOSED: {e}")))?;

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.into(),
            verdict_id: format!("handoff-{}", hex::encode(&record_hash.0[..8])),
            intent_digest: intent_digest.0.to_vec(),
            proposal_digest: record_hash.0.to_vec(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: "arkhe-cognition-handoff-mtls".into(),
            reason: "OK".into(),
            evaluated_at_unix: now_unix_secs(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_verdict(&mut verdict, &self.runtime_signing_key);

        Ok(Response::new(SubmitCognitionHandoffResponse {
            protocol_version: PROTOCOL_VERSION.into(),
            status: "authorized".into(),
            record_hash: record_hash.0.to_vec(),
            intent_digest: intent_digest.0.to_vec(),
            causal_envelopes: vec![record_hash.0.to_vec()],
            verdict: Some(verdict),
            authenticated_actor: actor,
        }))
    }
}

#[tonic::async_trait]
impl<B: RuntimeGrpcBackend> EvidenceQueryService for RuntimeGrpcService<B> {
    async fn get_evidence(
        &self,
        request: Request<GetEvidenceRequest>,
    ) -> Result<Response<GetEvidenceResponse>, Status> {
        let _actor = validate_request_peer_identity(&request, &self.allowed_peer_identities)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(format!("FAIL_CLOSED: {e}")))?;

        let arr: [u8; 32] = req
            .digest
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("FAIL_CLOSED: digest deve ter 32 bytes"))?;

        let found = self
            .backend
            .get_evidence(Digest32(arr))
            .await
            .map_err(|e| Status::unavailable(format!("FAIL_CLOSED: {e}")))?;

        let tenant_id = if req.tenant_id.trim().is_empty() {
            self.backend.default_tenant_id()
        } else {
            req.tenant_id.trim().to_string()
        };

        match found {
            Some(env) => Ok(Response::new(GetEvidenceResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                found: true,
                envelope: Some(self.sign_proto_envelope(&env, tenant_id)),
            })),
            None => Ok(Response::new(GetEvidenceResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                found: false,
                envelope: None,
            })),
        }
    }

    async fn get_object(
        &self,
        request: Request<GetObjectRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let _actor = validate_request_peer_identity(&request, &self.allowed_peer_identities)?;
        let req = request.into_inner();
        ensure_protocol_version(&req.protocol_version)
            .map_err(|e| Status::failed_precondition(format!("FAIL_CLOSED: {e}")))?;

        let kind = ObjectKind::try_from(req.kind).unwrap_or(ObjectKind::Unspecified);
        let Some(kind_name) = object_kind_to_canonical_str(kind) else {
            return Err(Status::invalid_argument(
                "FAIL_CLOSED: ObjectKind inválido ou não especificado",
            ));
        };

        let arr: [u8; 32] = req
            .digest
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("FAIL_CLOSED: digest deve ter 32 bytes"))?;

        let found = self
            .backend
            .get_canonical_object(kind_name, Digest32(arr))
            .await
            .map_err(|e| Status::unavailable(format!("FAIL_CLOSED: {e}")))?;

        match found {
            Some(payload) => Ok(Response::new(GetObjectResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                found: true,
                kind: kind as i32,
                digest: arr.to_vec(),
                payload,
            })),
            None => Ok(Response::new(GetObjectResponse {
                protocol_version: PROTOCOL_VERSION.into(),
                found: false,
                kind: kind as i32,
                digest: arr.to_vec(),
                payload: vec![],
            })),
        }
    }
}

/// Inicia o servidor gRPC mTLS de entrada do `arkhe-runtime` até o sinal de shutdown.
pub async fn serve_inbound_mtls<B: RuntimeGrpcBackend>(
    config: InboundGrpcConfig,
    backend: Arc<B>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), tonic::transport::Error> {
    let svc = RuntimeGrpcService::new(
        backend,
        config.allowed_peer_identities,
        config.trusted_client_verifying_key,
        config.telemetry_verifying_key,
        config.runtime_signing_key,
    );
    tonic::transport::Server::builder()
        .tls_config(config.mtls.server_tls_config())?
        .timeout(config.rpc_timeout)
        .add_service(WorkSubmissionServiceServer::new(svc.clone()))
        .add_service(EvidenceQueryServiceServer::new(svc))
        .serve_with_shutdown(config.listen_addr, shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::{
        connect_mtls_channel, sign_host_telemetry_bundle, sign_work_intent, verify_evidence,
        verify_receipt, EvidenceQueryServiceClient, SignedHostTelemetryBundle, WorkIntent,
        WorkSubmissionServiceClient,
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;

    #[derive(Default)]
    struct InMemoryGrpcBackend {
        envelopes: Mutex<HashMap<[u8; 32], CoreEvidenceEnvelope>>,
        objects: Mutex<HashMap<(String, [u8; 32]), Vec<u8>>>,
    }

    impl InMemoryGrpcBackend {
        fn insert_object(&self, kind: &str, digest: [u8; 32], payload: Vec<u8>) {
            self.objects
                .lock()
                .unwrap()
                .insert((kind.to_string(), digest), payload);
        }
    }

    #[async_trait]
    impl RuntimeGrpcBackend for InMemoryGrpcBackend {
        fn policy_digest(&self) -> Digest32 {
            Digest32([0x55; 32])
        }

        fn default_tenant_id(&self) -> String {
            "tenant-test".into()
        }

        async fn append_evidence(&self, envelope: CoreEvidenceEnvelope) -> Result<(), String> {
            self.envelopes
                .lock()
                .unwrap()
                .insert(envelope.record_hash.0, envelope);
            Ok(())
        }

        async fn get_evidence(
            &self,
            digest: Digest32,
        ) -> Result<Option<CoreEvidenceEnvelope>, String> {
            Ok(self.envelopes.lock().unwrap().get(&digest.0).cloned())
        }

        async fn get_canonical_object(
            &self,
            kind: &str,
            digest: Digest32,
        ) -> Result<Option<Vec<u8>>, String> {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(&(kind.to_string(), digest.0))
                .cloned())
        }
    }

    struct TestPki {
        ca_pem: Vec<u8>,
        server: MtlsMaterials,
        client: MtlsMaterials,
        untrusted_client: MtlsMaterials,
    }

    fn generate_test_pki() -> TestPki {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "arkhe-test-ca");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let make_leaf = |dns: &str, issuer: &Issuer<'_, KeyPair>, ca: &[u8]| -> MtlsMaterials {
            let mut params = CertificateParams::new(vec![dns.to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, dns);
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, issuer).unwrap();
            MtlsMaterials {
                ca_cert_pem: ca.to_vec(),
                cert_pem: cert.pem().into_bytes(),
                key_pem: key.serialize_pem().into_bytes(),
            }
        };

        let server = make_leaf("runtime.arkhe.local", &ca_issuer, &ca_pem);
        let client = make_leaf("arkhe-os.arkhe.local", &ca_issuer, &ca_pem);

        let mut rogue_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        rogue_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rogue_key = KeyPair::generate().unwrap();
        let rogue_issuer = Issuer::from_params(&rogue_params, &rogue_key);
        let untrusted_client = make_leaf("rogue.arkhe.local", &rogue_issuer, &ca_pem);

        TestPki {
            ca_pem,
            server,
            client,
            untrusted_client,
        }
    }

    async fn spawn_test_server(
        pki: &TestPki,
        backend: Arc<InMemoryGrpcBackend>,
        client_vk: VerifyingKey,
        telemetry_vk: VerifyingKey,
        runtime_sk: SigningKey,
    ) -> String {
        let svc = RuntimeGrpcService::new(
            backend,
            vec!["arkhe-os.arkhe.local".into()],
            client_vk,
            telemetry_vk,
            runtime_sk,
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpListenerStream::new(listener);
        let tls = pki.server.server_tls_config();

        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(WorkSubmissionServiceServer::new(svc.clone()))
                .add_service(EvidenceQueryServiceServer::new(svc))
                .serve_with_incoming(incoming)
                .await;
        });

        format!("https://127.0.0.1:{}", addr.port())
    }

    fn signed_intent_and_telemetry(
        client_sk: &SigningKey,
        telemetry_sk: &SigningKey,
    ) -> (WorkIntent, SignedHostTelemetryBundle) {
        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.into(),
            requested_by: "arkhe-os.arkhe.local".into(),
            intent_type: "Simulate".into(),
            target_digest: vec![0x11; 32],
            parameters_digest: vec![0x22; 32],
            context_refs: vec![],
            request_identity: vec![0x33; 32],
            claimed_created_at: 1_735_000_000,
            prompt: "execute governed check".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        let intent_digest = sign_work_intent(&mut intent, client_sk);
        let mut telemetry = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: intent_digest.to_vec(),
            prev_safety_e6: 950_000,
            prev_utility_e6: 900_000,
            prev_capability_e6: 600_000,
            next_safety_e6: 945_000,
            next_utility_e6: 895_000,
            next_capability_e6: 605_000,
            issued_at: 1_735_000_001,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            payload_json: "{\"source\":\"host\"}".into(),
        };
        sign_host_telemetry_bundle(&mut telemetry, telemetry_sk);
        (intent, telemetry)
    }

    #[tokio::test]
    async fn mtls_submit_work_and_evidence_query_roundtrip() {
        let pki = generate_test_pki();
        let _ = &pki.ca_pem;
        let backend = Arc::new(InMemoryGrpcBackend::default());
        let client_sk = SigningKey::from_bytes(&[1u8; 32]);
        let telemetry_sk = SigningKey::from_bytes(&[2u8; 32]);
        let runtime_sk = SigningKey::from_bytes(&[3u8; 32]);

        let url = spawn_test_server(
            &pki,
            Arc::clone(&backend),
            client_sk.verifying_key(),
            telemetry_sk.verifying_key(),
            runtime_sk.clone(),
        )
        .await;

        let channel = connect_mtls_channel(
            &url,
            "runtime.arkhe.local",
            &pki.client,
            Duration::from_secs(5),
        )
        .await
        .expect("trusted mTLS client must connect");

        let (intent, telemetry) = signed_intent_and_telemetry(&client_sk, &telemetry_sk);
        let mut work_client = WorkSubmissionServiceClient::new(channel.clone());
        let submit_resp = work_client
            .submit_work(SubmitWorkRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                intent: Some(intent),
                telemetry_attestation: Some(telemetry),
                capability: "simulate".into(),
                tenant_id: "tenant-alpha".into(),
            })
            .await
            .expect("submit_work must succeed")
            .into_inner();

        assert_eq!(submit_resp.authenticated_actor, "arkhe-os.arkhe.local");
        let receipt = submit_resp.receipt.expect("receipt present");
        let evidence = submit_resp.evidence.expect("evidence present");
        verify_receipt(&receipt, &runtime_sk.verifying_key()).expect("receipt signature valid");
        verify_evidence(&evidence, &runtime_sk.verifying_key()).expect("evidence signature valid");

        let mut query_client = EvidenceQueryServiceClient::new(channel);
        let queried = query_client
            .get_evidence(GetEvidenceRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                tenant_id: "tenant-alpha".into(),
                digest: evidence.record_hash.clone(),
            })
            .await
            .expect("get_evidence must succeed")
            .into_inner();
        assert!(queried.found);
        assert_eq!(
            queried.envelope.unwrap().record_hash,
            evidence.record_hash
        );
    }

    #[tokio::test]
    async fn mtls_rejects_missing_host_telemetry_bundle() {
        let pki = generate_test_pki();
        let backend = Arc::new(InMemoryGrpcBackend::default());
        let client_sk = SigningKey::from_bytes(&[4u8; 32]);
        let telemetry_sk = SigningKey::from_bytes(&[5u8; 32]);
        let runtime_sk = SigningKey::from_bytes(&[6u8; 32]);

        let url = spawn_test_server(
            &pki,
            backend,
            client_sk.verifying_key(),
            telemetry_sk.verifying_key(),
            runtime_sk,
        )
        .await;

        let channel = connect_mtls_channel(
            &url,
            "runtime.arkhe.local",
            &pki.client,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let (intent, _telemetry) = signed_intent_and_telemetry(&client_sk, &telemetry_sk);
        let mut work_client = WorkSubmissionServiceClient::new(channel);
        let err = work_client
            .submit_work(SubmitWorkRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                intent: Some(intent),
                telemetry_attestation: None,
                capability: "simulate".into(),
                tenant_id: "tenant-alpha".into(),
            })
            .await
            .expect_err("missing SignedHostTelemetryBundle must be rejected fail-closed");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("SignedHostTelemetryBundle"));
    }

    #[tokio::test]
    async fn mtls_rejects_untrusted_client_certificate() {
        let pki = generate_test_pki();
        let backend = Arc::new(InMemoryGrpcBackend::default());
        let client_sk = SigningKey::from_bytes(&[7u8; 32]);
        let telemetry_sk = SigningKey::from_bytes(&[8u8; 32]);
        let runtime_sk = SigningKey::from_bytes(&[9u8; 32]);

        let url = spawn_test_server(
            &pki,
            backend,
            client_sk.verifying_key(),
            telemetry_sk.verifying_key(),
            runtime_sk,
        )
        .await;

        let res = connect_mtls_channel(
            &url,
            "runtime.arkhe.local",
            &pki.untrusted_client,
            Duration::from_secs(2),
        )
        .await;
        match res {
            Err(_) => {}
            Ok(ch) => {
                let mut client = EvidenceQueryServiceClient::new(ch);
                let err = client
                    .get_evidence(GetEvidenceRequest {
                        protocol_version: PROTOCOL_VERSION.into(),
                        tenant_id: "tenant-alpha".into(),
                        digest: vec![0xAA; 32],
                    })
                    .await
                    .expect_err("untrusted client cert must fail TLS or RPC");
                assert_ne!(err.code(), tonic::Code::Ok);
            }
        }
    }

    #[tokio::test]
    async fn mtls_get_object_returns_canonical_bytes_for_all_five_kinds() {
        let pki = generate_test_pki();
        let backend = Arc::new(InMemoryGrpcBackend::default());
        let kinds = [
            (ObjectKind::WorkIntent, "WorkIntent", b"raw-work-intent-bytes".to_vec()),
            (
                ObjectKind::WorkerExecutionRecord,
                "WorkerExecutionRecord",
                b"raw-wer-bytes".to_vec(),
            ),
            (
                ObjectKind::CalibrationPrediction,
                "CalibrationPrediction",
                b"raw-pred-bytes".to_vec(),
            ),
            (
                ObjectKind::CalibrationOutcome,
                "CalibrationOutcome",
                b"raw-outcome-bytes".to_vec(),
            ),
            (
                ObjectKind::CalibrationReport,
                "CalibrationReport",
                b"raw-report-bytes".to_vec(),
            ),
        ];
        for (idx, (_, name, payload)) in kinds.iter().enumerate() {
            backend.insert_object(name, [idx as u8 + 1; 32], payload.clone());
        }

        let client_sk = SigningKey::from_bytes(&[10u8; 32]);
        let runtime_sk = SigningKey::from_bytes(&[11u8; 32]);
        let url = spawn_test_server(
            &pki,
            Arc::clone(&backend),
            client_sk.verifying_key(),
            client_sk.verifying_key(),
            runtime_sk,
        )
        .await;

        let channel = connect_mtls_channel(
            &url,
            "runtime.arkhe.local",
            &pki.client,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut query_client = EvidenceQueryServiceClient::new(channel);

        for (idx, (kind, _, expected_payload)) in kinds.iter().enumerate() {
            let digest = vec![idx as u8 + 1; 32];
            let resp = query_client
                .get_object(GetObjectRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    tenant_id: "tenant-alpha".into(),
                    kind: *kind as i32,
                    digest: digest.clone(),
                })
                .await
                .expect("get_object must succeed")
                .into_inner();
            assert!(resp.found);
            assert_eq!(resp.kind, *kind as i32);
            assert_eq!(resp.digest, digest);
            assert_eq!(resp.payload, *expected_payload);
        }
    }
}
