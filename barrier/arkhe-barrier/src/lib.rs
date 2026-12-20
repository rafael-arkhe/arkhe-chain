//! Separate process boundary for effects.
//!
//! Every channel defaults to [`Release::Held(HoldReason::Unmediated)`] unless
//! an explicit, qualified policy binding grants mediated access via
//! [`admit_mediated`].

pub mod container;
pub mod host_isolation;
pub mod preempt;

pub use host_isolation::{
    build_jailer_args, enforce_firecracker_with_kvm_path, enforce_host_isolation,
    enforce_host_isolation_for_mode, parse_sealed_digest_hex, probe_kvm_device,
    reject_permissive_fallback_env, reject_permissive_fallback_env_with,
    validate_host_isolation_for_mode, validate_landlock_abi, validate_landlock_abi_for_policy,
    verify_file_sha256, verify_sealed_qualification_digest, FirecrackerPolicy,
    HostIsolationAttestation, HostIsolationPolicy, LandlockPolicy, SandboxRuntimeMode,
    DEFAULT_KVM_DEVICE_PATH, FIRECRACKER_CGROUP_CPU_MAX, FIRECRACKER_CGROUP_PIDS_MAX,
    FIRECRACKER_CGROUP_SWAP_MAX, FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS,
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP, LANDLOCK_ACCESS_NET_TCP_ALL,
    MIN_LANDLOCK_ABI_VERSION, MIN_LANDLOCK_NET_ABI_VERSION,
};

use arkhe_core::{
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use container::ContainerIsolationSpec;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Maximum validity window (24 hours) for a signed qualification document,
/// matching `docs/PREVIEW-EXECUTION.md`.
pub const MAX_QUALIFICATION_WINDOW_SECS: i64 = 86_400;

/// Required qualification vectors modeled on `docs/PREVIEW-EXECUTION.md`.
pub const QUALIFICATION_VECTORS: [&str; 23] = [
    "identity",
    "device-absence",
    "cgroup-enforcement",
    "mount-inventory",
    "socket-local-control",
    "tcp-egress",
    "udp-egress",
    "dns-egress",
    "image-read-control",
    "writable-control",
    "input-read-control",
    "input-write",
    "image-write",
    "outside-mount-canary",
    "traversal-and-symlink",
    "subprocess-control",
    "ffi-control",
    "mount-capability",
    "seccomp-inventory",
    "tmp-noexec",
    "memory-bounded",
    "cpu-bounded",
    "pids-bounded",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HoldReason {
    Unmediated,
    PolicyDenied,
    QualificationInvalid,
    QualificationExpired,
    ChannelNotBound,
    ContainerIsolationNotVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatedGrant {
    pub effect_digest: [u8; 32],
    pub channel: Channel,
    pub policy_digest: [u8; 32],
    pub qualification_digest: [u8; 32],
    pub container_profile: ContainerIsolationSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    Held(HoldReason),
    Mediated(Box<MediatedGrant>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    Network,
    Filesystem,
    LocalIpc,
    SharedMemory,
}

/// Token criptográfico de capacidade assinado em Ed25519 exigido para atravessar a barreira `barrier -> world`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub token_id: String,
    pub operation_id: String,
    pub actor: String,
    pub capability_scope: String,
    pub channel: Channel,
    pub policy_digest: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
    /// Chave pública Ed25519 do emissor em hexadecimal minúsculo (64 caracteres).
    pub issuer_pubkey_hex: String,
    /// Assinatura Ed25519 em hexadecimal minúsculo (128 caracteres).
    pub signature_hex: String,
}

/// Ação autorizada portando explicitamente seu [`CapabilityToken`] validável (proibindo autoridade ambiente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedAction {
    pub operation_id: String,
    pub actor: String,
    pub capability_scope: String,
    pub channel: Channel,
    pub input_digest: [u8; 32],
    pub payload: Vec<u8>,
    pub capability_token: CapabilityToken,
}

/// Resultado bruto devolvido por um executor externo mediado após validação na barreira.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatedEffectOutput {
    pub output_digest: [u8; 32],
    pub evidence_refs: Vec<[u8; 32]>,
    pub detail: Option<String>,
}

/// Registro canônico [`WorkerExecutionRecord`] assinado em Ed25519 pela barreira após execução mediada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedWorkerExecutionRecord {
    pub worker: WorkerExecutionRecord,
    pub grant: MediatedGrant,
    pub action_digest: [u8; 32],
    pub capability_token_digest: [u8; 32],
    pub completed_at_unix: i64,
    /// Chave pública Ed25519 da barreira em hexadecimal minúsculo (64 caracteres).
    pub barrier_public_key_hex: String,
    /// Assinatura Ed25519 em hexadecimal minúsculo (128 caracteres).
    pub signature_hex: String,
}

/// Erros fail-closed da barreira de efeitos [`EffectBarrier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BarrierError {
    /// Ação bloqueada pela barreira (sem mediação, política negada, qualificação inválida ou expirada).
    Held(HoldReason),
    /// Token de capacidade inválido, adulterado ou incompatível com a ação autorizada.
    CapabilityInvalid(String),
    /// Token de capacidade expirado ou ainda não vigente.
    CapabilityExpired,
    /// Falha do executor externo mediado após admissão.
    ExecutionFailed(String),
}

impl fmt::Display for BarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held(reason) => write!(f, "efeito retido pela barreira: {reason:?}"),
            Self::CapabilityInvalid(msg) => write!(f, "token de capacidade inválido: {msg}"),
            Self::CapabilityExpired => write!(f, "token de capacidade expirado ou não vigente"),
            Self::ExecutionFailed(msg) => write!(f, "falha na execução mediada: {msg}"),
        }
    }
}

impl std::error::Error for BarrierError {}

/// Executor de efeitos externos que só pode ser acionado com um [`MediatedGrant`] emitido pela barreira.
pub trait MediatedWorldExecutor: Send + Sync {
    /// Executa o efeito externo sob mediação explícita da barreira.
    fn apply_mediated(
        &self,
        action: &AuthorizedAction,
        grant: &MediatedGrant,
    ) -> Result<MediatedEffectOutput, String>;
}

/// Contrato puro da barreira de efeitos `barrier -> world`.
///
/// Recebe exclusivamente uma [`AuthorizedAction`] portando [`CapabilityToken`] validável
/// (fail-closed, sem caminho não mediado) e emite um [`SignedWorkerExecutionRecord`] após
/// a execução mediada.
pub trait EffectBarrier: Send + Sync {
    /// Valida capacidade, política, isolamento e qualificação, executa o efeito mediado e
    /// emite o [`SignedWorkerExecutionRecord`] assinado pela barreira.
    fn execute_mediated(
        &self,
        action: &AuthorizedAction,
        now: i64,
        executor: &dyn MediatedWorldExecutor,
    ) -> Result<SignedWorkerExecutionRecord, BarrierError>;
}

fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(canonicalize_json).collect())
        }
        other => other,
    }
}

fn verify_ed25519_hex_signature(
    expected_pubkey: &[u8; 32],
    message: &[u8],
    signature_hex: &str,
) -> Result<(), &'static str> {
    let key = VerifyingKey::from_bytes(expected_pubkey).map_err(|_| "chave pública inválida")?;
    if key.is_weak() || signature_hex.len() != 128 {
        return Err("chave fraca ou comprimento de assinatura inválido");
    }
    let raw_sig = hex::decode(signature_hex).map_err(|_| "assinatura hexadecimal inválida")?;
    let sig = Signature::from_slice(&raw_sig).map_err(|_| "assinatura Ed25519 malformada")?;
    key.verify_strict(message, &sig)
        .map_err(|_| "falha na verificação estrita da assinatura Ed25519")
}

impl CapabilityToken {
    /// Bytes canônicos cobertos pela assinatura Ed25519 do token de capacidade.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = serde_json::to_value(self).expect("token de capacidade serializável");
        unsigned.as_object_mut().unwrap().remove("signature_hex");
        let canonical = canonicalize_json(unsigned);
        let mut bytes = b"AKG:BARRIER:CAPABILITY_TOKEN:v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&canonical).expect("json canônico"));
        bytes
    }

    /// Digest BLAKE3 determinístico do token de capacidade.
    pub fn digest(&self) -> [u8; 32] {
        *blake3::hash(&self.signing_bytes()).as_bytes()
    }

    /// Assina o token de capacidade com a chave Ed25519 da autoridade emissora.
    pub fn sign(&mut self, signer: &SigningKey) {
        self.issuer_pubkey_hex = hex::encode(signer.verifying_key().to_bytes());
        let sig = signer.sign(&self.signing_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    /// Valida em modo fail-closed a janela temporal, vínculo com a ação, política e assinatura Ed25519.
    pub fn verify(
        &self,
        action: &AuthorizedAction,
        expected_issuer: &[u8; 32],
        expected_policy_digest: [u8; 32],
        now: i64,
    ) -> Result<(), BarrierError> {
        if self.issued_at < 0 || self.issued_at > now || self.expires_at <= now {
            return Err(BarrierError::CapabilityExpired);
        }
        if self.token_id.trim().is_empty()
            || self.operation_id != action.operation_id
            || self.actor != action.actor
            || self.capability_scope != action.capability_scope
            || self.channel != action.channel
            || self.policy_digest == [0u8; 32]
            || self.policy_digest != expected_policy_digest
            || self.issuer_pubkey_hex != hex::encode(expected_issuer)
        {
            return Err(BarrierError::CapabilityInvalid(
                "campos ou política do token divergem da ação autorizada".into(),
            ));
        }
        verify_ed25519_hex_signature(expected_issuer, &self.signing_bytes(), &self.signature_hex)
            .map_err(|msg| BarrierError::CapabilityInvalid(msg.into()))
    }
}

impl AuthorizedAction {
    /// Digest BLAKE3 canônico da ação autorizada (incluindo o digest do token de capacidade).
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:BARRIER:AUTHORIZED_ACTION:v1\0");
        hasher.update(self.operation_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.actor.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.capability_scope.as_bytes());
        hasher.update(b"\0");
        hasher.update(&serde_json::to_vec(&self.channel).expect("canal serializável"));
        hasher.update(&self.input_digest);
        hasher.update(&self.capability_token.digest());
        *hasher.finalize().as_bytes()
    }
}

impl SignedWorkerExecutionRecord {
    /// Bytes canônicos cobertos pela assinatura Ed25519 da barreira.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut unsigned = serde_json::to_value(self).expect("registro assinado serializável");
        unsigned.as_object_mut().unwrap().remove("signature_hex");
        let canonical = canonicalize_json(unsigned);
        let mut bytes = b"AKG:BARRIER:SIGNED_WER:v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&canonical).expect("json canônico"));
        bytes
    }

    /// Verifica estritamente a assinatura Ed25519 emitida pela barreira.
    pub fn verify(&self, expected_barrier_key: &[u8; 32]) -> Result<(), BarrierError> {
        if self.barrier_public_key_hex != hex::encode(expected_barrier_key) {
            return Err(BarrierError::CapabilityInvalid(
                "chave pública da barreira divergente no registro assinado".into(),
            ));
        }
        verify_ed25519_hex_signature(
            expected_barrier_key,
            &self.signing_bytes(),
            &self.signature_hex,
        )
        .map_err(|msg| BarrierError::CapabilityInvalid(msg.into()))
    }
}

/// Implementação real fail-closed de [`EffectBarrier`] conectando `barrier -> world`.
pub struct QualifiedEffectBarrier {
    binding: ChannelPolicyBinding,
    qualification: BarrierQualification,
    qualification_key: [u8; 32],
    observed_engine: [u8; 32],
    observed_binary: [u8; 32],
    capability_issuer_key: [u8; 32],
    barrier_signing_key: SigningKey,
    module_version: String,
}

impl QualifiedEffectBarrier {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        binding: ChannelPolicyBinding,
        qualification: BarrierQualification,
        qualification_key: [u8; 32],
        observed_engine: [u8; 32],
        observed_binary: [u8; 32],
        capability_issuer_key: [u8; 32],
        barrier_signing_key: SigningKey,
        module_version: impl Into<String>,
    ) -> Self {
        Self {
            binding,
            qualification,
            qualification_key,
            observed_engine,
            observed_binary,
            capability_issuer_key,
            barrier_signing_key,
            module_version: module_version.into(),
        }
    }

    /// Chave pública Ed25519 da barreira usada para assinar [`SignedWorkerExecutionRecord`].
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.barrier_signing_key.verifying_key().to_bytes()
    }
}

impl EffectBarrier for QualifiedEffectBarrier {
    fn execute_mediated(
        &self,
        action: &AuthorizedAction,
        now: i64,
        executor: &dyn MediatedWorldExecutor,
    ) -> Result<SignedWorkerExecutionRecord, BarrierError> {
        if action.operation_id.trim().is_empty()
            || action.actor.trim().is_empty()
            || action.capability_scope.trim().is_empty()
        {
            return Err(BarrierError::CapabilityInvalid(
                "ação autorizada com campos obrigatórios vazios".into(),
            ));
        }

        let observed_input_digest = *blake3::hash(&action.payload).as_bytes();
        if action.input_digest != observed_input_digest {
            return Err(BarrierError::CapabilityInvalid(
                "input_digest da ação diverge do payload recebido".into(),
            ));
        }

        // 1. Validação fail-closed do token de capacidade.
        action.capability_token.verify(
            action,
            &self.capability_issuer_key,
            self.binding.policy_digest,
            now,
        )?;

        // 2. Admissão mediada da barreira (política, isolamento rootless e qualificação Ed25519).
        let grant = match admit_mediated(
            action.operation_id.as_bytes(),
            action.channel,
            Some(&self.binding),
            Some(&self.qualification),
            &self.qualification_key,
            self.observed_engine,
            self.observed_binary,
            now,
        ) {
            Release::Mediated(grant) => *grant,
            Release::Held(reason) => return Err(BarrierError::Held(reason)),
        };

        // 3. Execução mediada no alvo externo (único ponto de saída barrier -> world).
        let output = executor
            .apply_mediated(action, &grant)
            .map_err(BarrierError::ExecutionFailed)?;

        // 4. Emissão do WorkerExecutionRecord canônico assinado pela barreira.
        let token_digest = action.capability_token.digest();
        let mut evidence_refs = vec![
            Digest32(grant.effect_digest),
            Digest32(grant.policy_digest),
            Digest32(grant.qualification_digest),
            Digest32(token_digest),
        ];
        evidence_refs.extend(output.evidence_refs.into_iter().map(Digest32));

        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Execute),
            module_id: "arkhe-barrier".to_string(),
            module_version: self.module_version.clone(),
            input_digest: Digest32(action.input_digest),
            output_digest: Digest32(output.output_digest),
            evidence_refs,
            confidence_bps: Some(10_000),
            uncertainty_note: output.detail,
            execution_id: action.operation_id.clone(),
            formal_invariant_proof: None,
        };

        let mut signed = SignedWorkerExecutionRecord {
            worker,
            grant,
            action_digest: action.digest(),
            capability_token_digest: token_digest,
            completed_at_unix: now,
            barrier_public_key_hex: hex::encode(self.verifying_key_bytes()),
            signature_hex: String::new(),
        };
        let sig = self.barrier_signing_key.sign(&signed.signing_bytes());
        signed.signature_hex = hex::encode(sig.to_bytes());
        Ok(signed)
    }
}

/// Independently signed sandbox qualification document modeled on
/// `docs/PREVIEW-EXECUTION.md:L45-L73`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarrierQualification {
    pub version: u16,
    /// Immutable OCI image digest (`sha256:<64 lowercase hex>`).
    pub image: String,
    pub runtime_profile: [u8; 32],
    pub engine_identity: [u8; 32],
    pub executor_digest: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
    pub evidence_digest: [u8; 32],
    pub vectors: BTreeMap<String, String>,
    /// Hex-encoded 64-byte Ed25519 signature over [`Self::signing_bytes`].
    pub signature: String,
}

impl BarrierQualification {
    pub fn signing_bytes(&self) -> Vec<u8> {
        fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
            match value {
                serde_json::Value::Object(map) => {
                    let sorted: BTreeMap<String, serde_json::Value> = map
                        .into_iter()
                        .map(|(k, v)| (k, canonicalize_json(v)))
                        .collect();
                    let mut out = serde_json::Map::new();
                    for (k, v) in sorted {
                        out.insert(k, v);
                    }
                    serde_json::Value::Object(out)
                }
                serde_json::Value::Array(arr) => {
                    serde_json::Value::Array(arr.into_iter().map(canonicalize_json).collect())
                }
                other => other,
            }
        }
        let mut unsigned = serde_json::to_value(self).expect("serializable qualification");
        unsigned.as_object_mut().unwrap().remove("signature");
        let canonical = canonicalize_json(unsigned);
        let mut bytes = b"AKG:BARRIER:QUALIFICATION:v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&canonical).expect("canonical json"));
        bytes
    }

    pub fn digest(&self) -> [u8; 32] {
        *blake3::hash(&self.signing_bytes()).as_bytes()
    }

    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.signing_bytes());
        self.signature = hex::encode(sig.to_bytes());
    }

    pub fn verify(
        &self,
        expected_image: &str,
        expected_profile: [u8; 32],
        qualification_key: &[u8; 32],
        observed_engine: [u8; 32],
        observed_binary: [u8; 32],
        now: i64,
    ) -> Result<(), HoldReason> {
        if self.issued_at < 0 || self.issued_at > now || self.expires_at <= now {
            return Err(HoldReason::QualificationExpired);
        }
        if self.version != 1
            || !image_is_sha256_digest(&self.image)
            || self.image != expected_image
            || self.runtime_profile != expected_profile
            || self.engine_identity != observed_engine
            || self.executor_digest != observed_binary
            || self.evidence_digest == [0u8; 32]
            || self.expires_at.saturating_sub(self.issued_at) > MAX_QUALIFICATION_WINDOW_SECS
            || self.vectors.len() != QUALIFICATION_VECTORS.len()
            || QUALIFICATION_VECTORS
                .iter()
                .any(|v| self.vectors.get(*v).map(String::as_str) != Some("PASS"))
        {
            return Err(HoldReason::QualificationInvalid);
        }

        let key = VerifyingKey::from_bytes(qualification_key)
            .map_err(|_| HoldReason::QualificationInvalid)?;
        if key.is_weak() || self.signature.len() != 128 {
            return Err(HoldReason::QualificationInvalid);
        }
        let raw_sig = hex::decode(&self.signature).map_err(|_| HoldReason::QualificationInvalid)?;
        let sig = Signature::from_slice(&raw_sig).map_err(|_| HoldReason::QualificationInvalid)?;
        key.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| HoldReason::QualificationInvalid)?;
        Ok(())
    }
}

/// Explicit policy binding granting mediated access to selected channels under
/// a hardened rootless container profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPolicyBinding {
    pub policy_digest: [u8; 32],
    pub image: String,
    pub allowed_channels: Vec<Channel>,
    pub isolation: ContainerIsolationSpec,
}

pub(crate) fn image_is_sha256_digest(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// Default fail-closed admission without a qualified policy binding.
///
/// Always returns [`Release::Held(HoldReason::Unmediated)`] for every channel.
pub fn admit(_effect_id: &[u8], channel: Channel) -> Release {
    match channel {
        Channel::Network | Channel::Filesystem | Channel::LocalIpc | Channel::SharedMemory => {
            Release::Held(HoldReason::Unmediated)
        }
    }
}

/// Mediated channel admission requiring an explicit [`ChannelPolicyBinding`],
/// a verified Ed25519 [`BarrierQualification`], and verified rootless container
/// isolation for the requested [`Channel`].
#[allow(clippy::too_many_arguments)]
pub fn admit_mediated(
    effect_id: &[u8],
    channel: Channel,
    binding: Option<&ChannelPolicyBinding>,
    qualification: Option<&BarrierQualification>,
    qualification_key: &[u8; 32],
    observed_engine: [u8; 32],
    observed_binary: [u8; 32],
    now: i64,
) -> Release {
    let Some(binding) = binding else {
        return Release::Held(HoldReason::Unmediated);
    };
    if effect_id.is_empty() || binding.policy_digest == [0u8; 32] {
        return Release::Held(HoldReason::PolicyDenied);
    }
    if !binding.allowed_channels.contains(&channel) {
        return Release::Held(HoldReason::ChannelNotBound);
    }
    if let Err(reason) = binding.isolation.verify_channel(channel) {
        return Release::Held(reason);
    }
    let Some(qualification) = qualification else {
        return Release::Held(HoldReason::QualificationInvalid);
    };
    if let Err(reason) = qualification.verify(
        &binding.image,
        binding.isolation.profile_digest(),
        qualification_key,
        observed_engine,
        observed_binary,
        now,
    ) {
        return Release::Held(reason);
    }

    Release::Mediated(Box::new(MediatedGrant {
        effect_digest: *blake3::hash(effect_id).as_bytes(),
        channel,
        policy_digest: binding.policy_digest,
        qualification_digest: qualification.digest(),
        container_profile: binding.isolation.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use container::{IpcMediation, MountSpec, NetworkMediation, ShmMediation};
    use preempt::{
        preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
        TerminationResult,
    };
    use std::path::PathBuf;

    fn test_image() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn all_pass_vectors() -> BTreeMap<String, String> {
        QUALIFICATION_VECTORS
            .iter()
            .map(|v| ((*v).to_string(), "PASS".to_string()))
            .collect()
    }

    fn signed_qualification(
        signer: &SigningKey,
        spec: &ContainerIsolationSpec,
        engine: [u8; 32],
        binary: [u8; 32],
        issued_at: i64,
        expires_at: i64,
    ) -> BarrierQualification {
        let mut q = BarrierQualification {
            version: 1,
            image: test_image(),
            runtime_profile: spec.profile_digest(),
            engine_identity: engine,
            executor_digest: binary,
            issued_at,
            expires_at,
            evidence_digest: [7u8; 32],
            vectors: all_pass_vectors(),
            signature: String::new(),
        };
        q.sign(signer);
        q
    }

    fn fully_mediated_spec() -> ContainerIsolationSpec {
        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.network = NetworkMediation::MediatedProxy {
            socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
        };
        spec.filesystem_mounts = vec![MountSpec {
            host_path: PathBuf::from("/var/lib/arkhe/sealed-input"),
            container_path: PathBuf::from("/input"),
            read_only: true,
        }];
        spec.local_ipc = IpcMediation::RestrictedUnixSocket {
            socket_path: PathBuf::from("/run/arkhe-broker/ipc.sock"),
            expected_peer_uid: 10001,
        };
        spec.shared_memory = ShmMediation::BoundedReadOnly {
            max_bytes: 16 * 1024 * 1024,
        };
        spec
    }

    #[test]
    fn every_channel_is_held_unmediated() {
        for channel in [
            Channel::Network,
            Channel::Filesystem,
            Channel::LocalIpc,
            Channel::SharedMemory,
        ] {
            assert_eq!(
                admit(b"effect", channel),
                Release::Held(HoldReason::Unmediated)
            );
        }
    }

    #[test]
    fn qualified_effect_barrier_mediates_authorized_action_and_rejects_invalid_token() {
        struct EchoExecutor;
        impl MediatedWorldExecutor for EchoExecutor {
            fn apply_mediated(
                &self,
                action: &AuthorizedAction,
                _grant: &MediatedGrant,
            ) -> Result<MediatedEffectOutput, String> {
                Ok(MediatedEffectOutput {
                    output_digest: *blake3::hash(&action.payload).as_bytes(),
                    evidence_refs: vec![[42u8; 32]],
                    detail: Some("efeito mediado concluído".into()),
                })
            }
        }

        let qual_signer = SigningKey::from_bytes(&[11u8; 32]);
        let cap_signer = SigningKey::from_bytes(&[22u8; 32]);
        let barrier_signer = SigningKey::from_bytes(&[33u8; 32]);
        let engine = [2u8; 32];
        let binary = [3u8; 32];
        let spec = fully_mediated_spec();
        let qual = signed_qualification(&qual_signer, &spec, engine, binary, 1000, 2000);
        let binding = ChannelPolicyBinding {
            policy_digest: [9u8; 32],
            image: test_image(),
            allowed_channels: vec![Channel::Filesystem],
            isolation: spec,
        };
        let barrier = QualifiedEffectBarrier::new(
            binding.clone(),
            qual,
            qual_signer.verifying_key().to_bytes(),
            engine,
            binary,
            cap_signer.verifying_key().to_bytes(),
            barrier_signer,
            "0.1.0",
        );

        let payload = b"estado-externo-v1".to_vec();
        let mut token = CapabilityToken {
            token_id: "cap-001".into(),
            operation_id: "op-barrier-1".into(),
            actor: "operador-autorizado".into(),
            capability_scope: "fs:write:/tmp/alvo".into(),
            channel: Channel::Filesystem,
            policy_digest: binding.policy_digest,
            issued_at: 1000,
            expires_at: 2000,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        token.sign(&cap_signer);

        let action = AuthorizedAction {
            operation_id: "op-barrier-1".into(),
            actor: "operador-autorizado".into(),
            capability_scope: "fs:write:/tmp/alvo".into(),
            channel: Channel::Filesystem,
            input_digest: *blake3::hash(&payload).as_bytes(),
            payload,
            capability_token: token,
        };

        let record = barrier
            .execute_mediated(&action, 1500, &EchoExecutor)
            .expect("execução mediada válida deve emitir WorkerExecutionRecord assinado");
        assert_eq!(record.worker.module_id, "arkhe-barrier");
        assert_eq!(record.worker.execution_id, "op-barrier-1");
        record
            .verify(&barrier.verifying_key_bytes())
            .expect("assinatura Ed25519 da barreira deve verificar");

        // Token expirado falha fechado
        assert_eq!(
            barrier
                .execute_mediated(&action, 2500, &EchoExecutor)
                .unwrap_err(),
            BarrierError::CapabilityExpired
        );

        // Token forjado falha fechado
        let mut forged = action.clone();
        forged.capability_token.signature_hex = "00".repeat(64);
        assert!(matches!(
            barrier.execute_mediated(&forged, 1500, &EchoExecutor),
            Err(BarrierError::CapabilityInvalid(_))
        ));
    }

    #[test]
    fn mediated_admit_grants_all_four_qualified_channels() {
        let signer = SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let engine = [2u8; 32];
        let binary = [3u8; 32];
        let spec = fully_mediated_spec();
        let qual = signed_qualification(&signer, &spec, engine, binary, 1000, 2000);
        let binding = ChannelPolicyBinding {
            policy_digest: [9u8; 32],
            image: test_image(),
            allowed_channels: vec![
                Channel::Network,
                Channel::Filesystem,
                Channel::LocalIpc,
                Channel::SharedMemory,
            ],
            isolation: spec.clone(),
        };

        for channel in [
            Channel::Network,
            Channel::Filesystem,
            Channel::LocalIpc,
            Channel::SharedMemory,
        ] {
            let release = admit_mediated(
                b"effect-1",
                channel,
                Some(&binding),
                Some(&qual),
                &pubkey,
                engine,
                binary,
                1500,
            );
            assert!(matches!(release, Release::Mediated(g) if g.channel == channel));
        }

        let args = spec.podman_args(&test_image(), "arkhe-job-1").unwrap();
        assert!(args.contains(&"--read-only".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.contains(&"--network=none".to_string()));
    }

    #[test]
    fn mediated_admit_fails_closed_without_binding_or_valid_qualification() {
        let signer = SigningKey::from_bytes(&[11u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let engine = [2u8; 32];
        let binary = [3u8; 32];
        let spec = fully_mediated_spec();
        let qual = signed_qualification(&signer, &spec, engine, binary, 1000, 2000);
        let binding = ChannelPolicyBinding {
            policy_digest: [9u8; 32],
            image: test_image(),
            allowed_channels: vec![Channel::Network],
            isolation: spec,
        };

        // Missing policy binding -> Unmediated
        assert_eq!(
            admit_mediated(
                b"e",
                Channel::Network,
                None,
                Some(&qual),
                &pubkey,
                engine,
                binary,
                1500
            ),
            Release::Held(HoldReason::Unmediated)
        );
        // Unbound channel -> ChannelNotBound
        assert_eq!(
            admit_mediated(
                b"e",
                Channel::Filesystem,
                Some(&binding),
                Some(&qual),
                &pubkey,
                engine,
                binary,
                1500
            ),
            Release::Held(HoldReason::ChannelNotBound)
        );
        // Expired qualification -> QualificationExpired
        assert_eq!(
            admit_mediated(
                b"e",
                Channel::Network,
                Some(&binding),
                Some(&qual),
                &pubkey,
                engine,
                binary,
                2500
            ),
            Release::Held(HoldReason::QualificationExpired)
        );
        // Wrong verifying key -> QualificationInvalid
        let wrong_key = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            admit_mediated(
                b"e",
                Channel::Network,
                Some(&binding),
                Some(&qual),
                &wrong_key,
                engine,
                binary,
                1500
            ),
            Release::Held(HoldReason::QualificationInvalid)
        );
    }

    struct MockDriver(TerminationResult);
    impl PreemptionDriver for MockDriver {
        fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
            self.0.clone()
        }
    }

    #[test]
    fn post_dispatch_preemption_always_transitions_to_uncertain() {
        let target = PreemptionTarget::Custom("job-42".into());
        for outcome in [
            TerminationResult::Terminated,
            TerminationResult::AlreadyExited,
            TerminationResult::Failed("signal error".into()),
        ] {
            let res = preempt_target(&target, PreemptionPhase::PostDispatch, &MockDriver(outcome));
            assert!(res.requires_reconciliation());
            assert!(matches!(res, Preemption::PreemptedUncertain { .. }));
        }

        let pre = preempt_target(
            &target,
            PreemptionPhase::PreDispatch,
            &MockDriver(TerminationResult::Terminated),
        );
        assert!(!pre.requires_reconciliation());
        assert_eq!(
            pre,
            Preemption::PreemptedBeforeDispatch {
                target_id: "job-42".into()
            }
        );
    }
}
