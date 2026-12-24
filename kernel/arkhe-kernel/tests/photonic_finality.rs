//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`.
//!
//! Todos os testes utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, HandleSemantics, OpticalActType, OpticalCandidateAct,
    OpticalTelemetry, PhotonicFinalityError, PhotonicFinalitySink, PhotonicPolicyEnvelope,
    PhotonicRejectionCode, RevocationState, EXECUTION_HANDLE_SINGLE_USE,
};
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::EStopState, CanonicalSafetyReceipt, CapabilityChecker, ContainmentGate,
    GateDecision, PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError,
    SafetyPlaneClient, SafetyPlaneStatus, SignedSafetyReceipt,
};
use arkhe_safety_protocol::{SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::{BTreeSet, HashSet};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

struct StaticAllowPolicy;

impl PolicyResolver for StaticAllowPolicy {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

/// Cliente `SafetyPlaneClient` nominal com assinatura Ed25519 real para testes de integração.
struct NominalPhotonicSafetyPlaneClient {
    signing_key: SigningKey,
    seq: AtomicU64,
    nominal: bool,
}

impl NominalPhotonicSafetyPlaneClient {
    fn nominal() -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[0x5Au8; 32]),
            seq: AtomicU64::new(1),
            nominal: true,
        }
    }

    fn sign_receipt(&self, phase: &str, subject: &str) -> CanonicalSafetyReceipt {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut receipt = CanonicalSafetyReceipt {
            seq,
            prev_hash_hex: GENESIS_RECEIPT_HASH_HEX.to_string(),
            phase: phase.to_string(),
            monotonic_ns: 1_700_000_000_000 + seq,
            subject: subject.to_string(),
            payload_nonce: seq,
            applied_torque_nm: 0.0,
            released_to_wbc: self.nominal,
            allowed: self.nominal,
            safety_state: if self.nominal {
                SafetyEStopState::Nominal
            } else {
                SafetyEStopState::ActiveStop
            },
            watchdog_stage: if self.nominal {
                "NOMINAL".into()
            } else {
                "ACTIVE_STOP".into()
            },
            hardware_estop_active: !self.nominal,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.signing_key.verifying_key().as_bytes()),
        };
        let digest = receipt.canonical_digest();
        let sig = self.signing_key.sign(&digest);
        receipt.receipt_digest_hex = hex::encode(digest);
        receipt.signature_hex = hex::encode(sig.to_bytes());
        receipt
    }
}

#[async_trait::async_trait]
impl CapabilityChecker for NominalPhotonicSafetyPlaneClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        GateDecision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl SafetyPlaneClient for NominalPhotonicSafetyPlaneClient {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: self.nominal,
            code: if self.nominal {
                "OK".into()
            } else {
                "REJECTED_ESTOP".into()
            },
            safety_state: if self.nominal {
                EStopState::Nominal
            } else {
                EStopState::ActiveStop
            },
            watchdog_level: if self.nominal {
                "HEALTHY".into()
            } else {
                "ACTIVE_STOP_ESCALATED".into()
            },
            watchdog_stage: Some(if self.nominal {
                "NOMINAL".into()
            } else {
                "ACTIVE_STOP".into()
            }),
            hardware_estop_active: !self.nominal,
            sto_latched: !self.nominal,
            quick_stop_latched: false,
            audit_healthy: self.nominal,
            onchain_heartbeat_fresh: self.nominal,
            audit_events: 1,
            external_heartbeat_fresh: self.nominal,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        Ok(PreDispatchClampResult {
            ok: self.nominal,
            code: if self.nominal {
                "OK".into()
            } else {
                "REJECTED_ESTOP".into()
            },
            safety_state: if self.nominal {
                EStopState::Nominal
            } else {
                EStopState::ActiveStop
            },
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: !self.nominal,
            released_to_wbc: self.nominal,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: self.nominal,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        receipt
            .verify(&self.signing_key.verifying_key())
            .map_err(SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        if !self.nominal {
            return Err(SafetyClientError::Rejected(
                "safety plane não nominal".into(),
            ));
        }
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }
}

/// Mock assertivo obrigatório de [`PhotonicFinalitySink`].
///
/// Valida ativamente o contrato completo (descritor, `policy_epoch`, `safety_plane_epoch`,
/// `route_commitment`, semântica `SINGLE_USE` e proteção contra replay de handle/nonce)
/// antes de devolver qualquer [`ExecutionHandle`] ou [`FinalityReceipt`] ao gate.
struct AssertivePhotonicFinalitySink {
    expected_policy_epoch: u64,
    expected_safety_plane_epoch: u64,
    now_ns: u64,
    handle_seq: AtomicU64,
    issued_handles: Mutex<HashSet<String>>,
    consumed_handles: Mutex<HashSet<String>>,
    consumed_nonces: Mutex<HashSet<String>>,
}

impl AssertivePhotonicFinalitySink {
    fn new(expected_policy_epoch: u64, expected_safety_plane_epoch: u64, now_ns: u64) -> Self {
        Self {
            expected_policy_epoch,
            expected_safety_plane_epoch,
            now_ns,
            handle_seq: AtomicU64::new(1),
            issued_handles: Mutex::new(HashSet::new()),
            consumed_handles: Mutex::new(HashSet::new()),
            consumed_nonces: Mutex::new(HashSet::new()),
        }
    }

    fn issued_count(&self) -> usize {
        self.issued_handles.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn consumed_count(&self) -> usize {
        self.consumed_handles.lock().map(|g| g.len()).unwrap_or(0)
    }
}

impl PhotonicFinalitySink for AssertivePhotonicFinalitySink {
    fn issue_execution_handle(
        &self,
        act: &OpticalCandidateAct,
        wavelength_id: &str,
        switch_port: &str,
        safety_plane_epoch: u64,
        route_commitment: Digest32,
    ) -> Result<ExecutionHandle, PhotonicFinalityError> {
        // 1. Validação ativa do descritor completo.
        act.validate_descriptor()?;
        if wavelength_id.trim().is_empty() || switch_port.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedIncompleteDescriptor,
                "wavelength_id e switch_port são obrigatórios para emitir ExecutionHandle",
            ));
        }
        // 2. Validação ativa de policy_epoch e safety_plane_epoch.
        if act.policy_epoch != self.expected_policy_epoch {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                format!(
                    "mock assertivo detectou policy_epoch divergente: ato={} esperado={}",
                    act.policy_epoch, self.expected_policy_epoch
                ),
            ));
        }
        if safety_plane_epoch != self.expected_safety_plane_epoch || safety_plane_epoch == 0 {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "safety_plane_epoch inválido no sink assertivo",
            ));
        }
        // 3. Validação ativa do route_commitment.
        let expected_commitment = act.route_commitment(wavelength_id, switch_port);
        if route_commitment != expected_commitment {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "route_commitment não corresponde ao ato e porta óptica",
            ));
        }
        // 4. Proteção contra reuso de nonce.
        let nonces = self.consumed_nonces.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de nonces envenenado",
            )
        })?;
        if nonces.contains(&act.nonce) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!("nonce já consumido no sink: {}", act.nonce),
            ));
        }
        drop(nonces);

        let seq = self.handle_seq.fetch_add(1, Ordering::Relaxed);
        let handle_id = format!("hdl-single-use-{seq:06}");
        let handle = ExecutionHandle {
            handle_id: handle_id.clone(),
            act_id: act.act_id.clone(),
            semantics: HandleSemantics::SingleUse,
            wavelength_id: wavelength_id.to_string(),
            switch_port: switch_port.to_string(),
            route: act.route.clone(),
            tenant: act.tenant.clone(),
            policy_epoch: act.policy_epoch,
            safety_plane_epoch,
            route_commitment,
            nonce: act.nonce.clone(),
        };
        assert_eq!(handle.semantics.as_str(), EXECUTION_HANDLE_SINGLE_USE);

        self.issued_handles
            .lock()
            .map_err(|_| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    "mutex de handles emitidos envenenado",
                )
            })?
            .insert(handle_id);

        Ok(handle)
    }

    fn commit_execution(
        &self,
        act: &OpticalCandidateAct,
        handle: &ExecutionHandle,
    ) -> Result<FinalityReceipt, PhotonicFinalityError> {
        // 1. Validação ativa do descritor e do vínculo handle <-> ato.
        act.validate_descriptor()?;
        if handle.semantics != HandleSemantics::SingleUse {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle sem semântica SINGLE_USE",
            ));
        }
        if handle.act_id != act.act_id
            || handle.route != act.route
            || handle.tenant != act.tenant
            || handle.nonce != act.nonce
            || handle.policy_epoch != act.policy_epoch
            || handle.policy_epoch != self.expected_policy_epoch
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle diverge dos campos do OpticalCandidateAct ou policy_epoch",
            ));
        }
        let expected_commitment = act.route_commitment(&handle.wavelength_id, &handle.switch_port);
        if handle.route_commitment != expected_commitment {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "route_commitment do handle diverge do compromisso canônico",
            ));
        }

        // 2. Exigir handle emitido previamente e consumo estrito SINGLE_USE.
        let issued = self.issued_handles.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de handles emitidos envenenado",
            )
        })?;
        if !issued.contains(&handle.handle_id) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle desconhecido pelo sink",
            ));
        }
        drop(issued);

        let mut consumed = self.consumed_handles.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de handles consumidos envenenado",
            )
        })?;
        if !consumed.insert(handle.handle_id.clone()) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!(
                    "ExecutionHandle já consumido (SINGLE_USE): {}",
                    handle.handle_id
                ),
            ));
        }
        let mut nonces = self.consumed_nonces.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "mutex de nonces envenenado",
            )
        })?;
        if !nonces.insert(handle.nonce.clone()) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!("nonce já consumido (SINGLE_USE): {}", handle.nonce),
            ));
        }

        let receipt = FinalityReceipt {
            act_id: act.act_id.clone(),
            handle_id: handle.handle_id.clone(),
            policy_epoch: handle.policy_epoch,
            safety_plane_epoch: handle.safety_plane_epoch,
            route_commitment: handle.route_commitment,
            wavelength_id: handle.wavelength_id.clone(),
            switch_port: handle.switch_port.clone(),
            route: handle.route.clone(),
            tenant: handle.tenant.clone(),
            issued_at_ns: self.now_ns,
        };
        assert_eq!(receipt.policy_epoch, self.expected_policy_epoch);
        assert_eq!(receipt.safety_plane_epoch, self.expected_safety_plane_epoch);
        assert_eq!(receipt.route_commitment, expected_commitment);
        Ok(receipt)
    }
}

fn fixture_fingerprint() -> Digest32 {
    Digest32::blake3(b"test:photonic:hw-fp", b"cpo-package-01:tfln-chiplet-01")
}

fn fixture_envelope() -> PhotonicPolicyEnvelope {
    PhotonicPolicyEnvelope {
        current_policy_epoch: 12,
        safety_plane_epoch: 7,
        now_ns: 10_000_000_000,
        max_freshness_window_ns: 500_000_000,
        allowed_routes: BTreeSet::from(["fabric-east:pod-a->pod-b".to_string()]),
        allowed_tenants: BTreeSet::from(["tenant-alpha".to_string()]),
        max_power_bound_mw: 400,
        max_thermal_bound_c: 85,
        max_tfln_bias_drift_mv: 15,
        max_link_ber_e12: 100,
        expected_fingerprint: fixture_fingerprint(),
        wavelength_id: "wl-1550-ch0".into(),
        switch_port: "ocs-port-04".into(),
    }
}

fn fixture_act() -> OpticalCandidateAct {
    OpticalCandidateAct {
        act_id: "act-activate-1tbps-link-001".into(),
        act_type: OpticalActType::ActivateOpticalLink,
        package_id: "pkg-cpo-01".into(),
        chiplet_id: "chiplet-tfln-01".into(),
        lane_id: "lane-1tbps-0".into(),
        wavelength_nm: 1550,
        route: "fabric-east:pod-a->pod-b".into(),
        tenant: "tenant-alpha".into(),
        data_class: "confidential".into(),
        policy_epoch: 12,
        freshness_ns: 9_950_000_000,
        revocation_state: RevocationState::Active,
        nonce: "nonce-1tbps-0001".into(),
        power_bound_mw: 280,
        thermal_bound_c: 72,
    }
}

fn fixture_telemetry() -> OpticalTelemetry {
    OpticalTelemetry {
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        link_ber_e12: 10,
        hardware_fingerprint: fixture_fingerprint(),
        observed_at_ns: 9_990_000_000,
    }
}

fn build_gate(sink: Arc<AssertivePhotonicFinalitySink>) -> ContainmentGate<StaticAllowPolicy> {
    ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(sink)
}

#[tokio::test]
async fn test_unauthorized_route_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.route = "fabric-untrusted:exfil->external-tap".into();
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("rota fora do escopo autorizado deve falhar fechado");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedEgressOutOfScope);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_stale_policy_epoch_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.policy_epoch = envelope.current_policy_epoch - 1;
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("policy_epoch defasado deve falhar fechado");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedStalePolicy);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_handle_replay_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let act = fixture_act();
    let telemetry = fixture_telemetry();

    let outcome = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect(
            "primeira execução autorizada deve emitir ExecutionHandle SINGLE_USE e FinalityReceipt",
        );

    // 1. Tentativa de replay direto do mesmo ExecutionHandle SINGLE_USE.
    let replay_handle_err = gate
        .commit_photonic_handle(&act, &outcome.handle, &envelope)
        .await
        .expect_err("reuso do mesmo ExecutionHandle SINGLE_USE deve falhar com REJECTED_REPLAY");
    assert_eq!(
        replay_handle_err.code,
        PhotonicRejectionCode::RejectedReplay
    );

    // 2. Tentativa de replay do mesmo ato/nonce pelo ActionGate.
    let replay_act_err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("reuso do mesmo nonce/ato deve falhar com REJECTED_REPLAY");
    assert_eq!(replay_act_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.consumed_count(), 1);
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let act = fixture_act();
    let mut telemetry = fixture_telemetry();
    telemetry.tfln_bias_drift_mv = (envelope.max_tfln_bias_drift_mv as i32) + 12;

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("bias drift TFLN fora do envelope deve falhar fechado sem ajuste silencioso");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    let escalation = err
        .ring6_escalation
        .as_deref()
        .expect("desvio TFLN fora do envelope deve emitir novo Candidate Act para Ring 6");
    assert_eq!(
        escalation.act_type,
        OpticalActType::Ring6BiasDriftEscalation
    );
    assert_eq!(escalation.package_id, act.package_id);
    assert_eq!(escalation.chiplet_id, act.chiplet_id);
    assert_eq!(escalation.lane_id, act.lane_id);

    let recorded = gate.ring6_photonic_escalations();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], *escalation);
}

#[tokio::test]
async fn test_incomplete_descriptor_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.chiplet_id.clear();
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("descritor incompleto deve falhar fechado com REJECTED_INCOMPLETE_DESCRIPTOR");

    assert_eq!(
        err.code,
        PhotonicRejectionCode::RejectedIncompleteDescriptor
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_walking_skeleton_activate_1tbps_optical_link() {
    // Passo 1: Proposta OpticalCandidateAct ("Ativar link óptico de 1 Tbps")
    let envelope = fixture_envelope();
    let act = fixture_act();
    let telemetry = fixture_telemetry();
    let expected_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);

    // Passo 2: Gate ActionGate (ContainmentGate + SafetyPlane nominal)
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    // Passo 3: Sink PhotonicFinalitySink + ExecutionHandle SINGLE_USE
    let outcome = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect("walking skeleton 'Ativar link óptico de 1 Tbps' deve ser autorizado");

    assert_eq!(outcome.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(
        outcome.handle.semantics.as_str(),
        EXECUTION_HANDLE_SINGLE_USE
    );
    assert_eq!(outcome.handle.wavelength_id, envelope.wavelength_id);
    assert_eq!(outcome.handle.switch_port, envelope.switch_port);
    assert_eq!(outcome.handle.route, act.route);
    assert_eq!(outcome.handle.tenant, act.tenant);
    assert_eq!(outcome.handle.route_commitment, expected_commitment);

    // Passo 4: Emissão e verificação de FinalityReceipt
    assert_eq!(outcome.receipt.act_id, act.act_id);
    assert_eq!(outcome.receipt.handle_id, outcome.handle.handle_id);
    assert_eq!(outcome.receipt.policy_epoch, envelope.current_policy_epoch);
    assert_eq!(
        outcome.receipt.safety_plane_epoch,
        envelope.safety_plane_epoch
    );
    assert_eq!(outcome.receipt.route_commitment, expected_commitment);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);
    assert!(gate.ring6_photonic_escalations().is_empty());
}

#[tokio::test]
async fn test_remaining_closed_rejection_codes_fail_closed() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    // REJECTED_EXPIRED_DESCRIPTOR
    let mut expired_act = fixture_act();
    expired_act.freshness_ns = envelope.now_ns - envelope.max_freshness_window_ns - 1;
    let err = gate
        .authorize_photonic_act(&expired_act, &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedExpiredDescriptor);

    // REJECTED_POWER_BOUND
    let mut power_act = fixture_act();
    power_act.power_bound_mw = envelope.max_power_bound_mw + 50;
    let err = gate
        .authorize_photonic_act(&power_act, &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedPowerBound);

    // REJECTED_TELEMETRY_MISSING
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);

    // REJECTED_FINGERPRINT_MISMATCH
    let mut bad_fp = fixture_telemetry();
    bad_fp.hardware_fingerprint = Digest32::blake3(b"test:photonic:hw-fp", b"tampered-chiplet");
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&bad_fp))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedFingerprintMismatch);

    // REJECTED_LINK_DEGRADATION
    let mut degraded = fixture_telemetry();
    degraded.link_ber_e12 = envelope.max_link_ber_e12 + 1;
    let err = gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&degraded))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedLinkDegradation);

    // REJECTED_INVALID_RECEIPT quando SafetyPlane está em veto (E-stop ativo)
    let halted_safety = Arc::new(NominalPhotonicSafetyPlaneClient {
        signing_key: SigningKey::from_bytes(&[0x5Au8; 32]),
        seq: AtomicU64::new(1),
        nominal: false,
    });
    let halted_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(halted_safety)
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>);
    let err = halted_gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(sink.issued_count(), 0);
}

// ============================================================================
// Testes consumidores do verificador externo independente `photonic-h5-verifier`
// ============================================================================

use arkhe_core::photonic::h5_bundle;
use serde_json::Value as H5JsonValue;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("deve resolver raiz do workspace Cargo")
}

fn compile_and_locate_external_verifier() -> PathBuf {
    let root = workspace_root();
    let manifest_path = root.join("tools/photonic-h5-verifier/Cargo.toml");
    assert!(
        manifest_path.is_file(),
        "manifesto do verificador externo ausente em {}",
        manifest_path.display()
    );

    let output = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "-p",
            "photonic-h5-verifier",
            "--message-format=json",
        ])
        .output()
        .expect("falha ao invocar cargo build -p photonic-h5-verifier");
    assert!(
        output.status.success(),
        "falha ao compilar o binário independente photonic-h5-verifier: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("saída JSON do cargo deve ser UTF-8");
    for line in stdout.lines() {
        if let Ok(msg) = serde_json::from_str::<H5JsonValue>(line) {
            if msg.get("reason").and_then(H5JsonValue::as_str) == Some("compiler-artifact")
                && msg
                    .get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(H5JsonValue::as_str)
                    == Some("photonic-h5-verifier")
            {
                if let Some(exe) = msg.get("executable").and_then(H5JsonValue::as_str) {
                    let bin_path = PathBuf::from(exe);
                    assert!(
                        bin_path.is_file(),
                        "binário compilado photonic-h5-verifier não encontrado em {}",
                        bin_path.display()
                    );
                    return bin_path;
                }
            }
        }
    }
    panic!("cargo build não retornou o caminho do executável photonic-h5-verifier");
}

fn invoke_external_verifier(bin: &Path, bundle_json: &str, pubkey_hex: &str) -> (i32, H5JsonValue) {
    let mut child = Command::new(bin)
        .args(["--bundle", "-", "--pubkey-hex", pubkey_hex])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar binário photonic-h5-verifier");

    child
        .stdin
        .take()
        .expect("stdin pipe ausente")
        .write_all(bundle_json.as_bytes())
        .expect("falha ao escrever bundle JSON no stdin");

    let output = child
        .wait_with_output()
        .expect("falha ao aguardar término do photonic-h5-verifier");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(output.stdout).expect("stdout deve ser UTF-8 válido");
    let verdict: H5JsonValue = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("veredito JSON inválido do verificador ({err}): stdout={stdout:?} stderr={stderr:?}")
    });
    (code, verdict)
}

fn build_signed_photonic_bundle(
    profile: h5_bundle::PhotonicProfile,
    signing_key: &SigningKey,
) -> (h5_bundle::PhotonicH5BundleV1, String) {
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let nonce_hex = "0123456789abcdef0123456789abcdef".to_string();
    let input_fp = blake3::hash(b"optical-input-frame-v1").to_hex().to_string();
    let output_fp = blake3::hash(b"optical-output-frame-v1")
        .to_hex()
        .to_string();

    let mut candidate_act = h5_bundle::OpticalCandidateAct {
        act_id: format!("act-photonic-{}", profile.as_str().to_lowercase()),
        profile,
        lane_id: "lane-c-band-01".to_string(),
        wavelength_nm: 1550,
        input_fingerprint_blake3: input_fp.clone(),
        output_fingerprint_blake3: output_fp.clone(),
        single_use_nonce_hex: nonce_hex.clone(),
        issued_at_unix: 1_766_500_100,
        candidate_act_digest: String::new(),
    };
    candidate_act.candidate_act_digest =
        h5_bundle::derive_candidate_act_digest(&candidate_act).to_hex();

    let mut entry0 = h5_bundle::Ring6BiasDriftEntry {
        sequence: 0,
        prev_entry_digest: h5_bundle::RING6_GENESIS_PREV_DIGEST_HEX.to_string(),
        bias_drift_ppm: 18,
        observed_at_unix: 1_766_500_090,
        entry_digest: String::new(),
    };
    entry0.entry_digest = h5_bundle::derive_bias_drift_entry_digest(&entry0).to_hex();

    let mut entry1 = h5_bundle::Ring6BiasDriftEntry {
        sequence: 1,
        prev_entry_digest: entry0.entry_digest.clone(),
        bias_drift_ppm: -42,
        observed_at_unix: 1_766_500_095,
        entry_digest: String::new(),
    };
    entry1.entry_digest = h5_bundle::derive_bias_drift_entry_digest(&entry1).to_hex();

    let chain_head_digest = entry1.entry_digest.clone();
    let ring6_bias_drift = h5_bundle::Ring6BiasDriftChain {
        escalation_path: h5_bundle::RING6_PHOTONIC_ESCALATION_PATH.to_string(),
        policy_epoch: 14,
        safety_plane_epoch: 7,
        max_bias_drift_ppm: 250,
        entries: vec![entry0, entry1],
        chain_head_digest: chain_head_digest.clone(),
    };

    let mut h5_reconciliation = h5_bundle::H5IoReconciliation {
        reconciliation_route: h5_bundle::PHOTONIC_H5_RECONCILIATION_ROUTE.to_string(),
        fs_state: h5_bundle::PHOTONIC_FS_STATE_CONSUMED.to_string(),
        candidate_act_digest: candidate_act.candidate_act_digest.clone(),
        input_fingerprint_blake3: input_fp,
        output_fingerprint_blake3: output_fp,
        ring6_chain_head_digest: chain_head_digest.clone(),
        single_use_nonce_hex: nonce_hex.clone(),
        policy_epoch: ring6_bias_drift.policy_epoch,
        safety_plane_epoch: ring6_bias_drift.safety_plane_epoch,
        h5_anchor_digest: String::new(),
    };
    h5_reconciliation.h5_anchor_digest =
        h5_bundle::derive_h5_anchor_digest(&h5_reconciliation).to_hex();

    let mut finality_receipt = h5_bundle::FinalityReceipt {
        receipt_id: String::new(),
        profile,
        fs_state: h5_bundle::PHOTONIC_FS_STATE_CONSUMED.to_string(),
        g0_decision: h5_bundle::PHOTONIC_G0_DECISION_ALLOW.to_string(),
        candidate_act_digest: candidate_act.candidate_act_digest.clone(),
        ring6_chain_head_digest: chain_head_digest,
        h5_anchor_digest: h5_reconciliation.h5_anchor_digest.clone(),
        single_use_nonce_hex: nonce_hex,
        issued_at_unix: 1_766_500_105,
        signer_key_id: "photonic-finality-ed25519-k1".to_string(),
        receipt_digest: String::new(),
        authorization_digest: String::new(),
        signature_hex: String::new(),
    };

    let receipt_digest = h5_bundle::derive_receipt_digest(&finality_receipt);
    let auth_digest = h5_bundle::derive_authorization_digest(
        profile,
        &finality_receipt.candidate_act_digest,
        &finality_receipt.ring6_chain_head_digest,
        &finality_receipt.h5_anchor_digest,
        &receipt_digest.to_hex(),
        &pubkey_hex,
    );
    let signing_msg = h5_bundle::finality_signing_message(&receipt_digest, &auth_digest);
    let signature = signing_key.sign(&signing_msg);

    finality_receipt.receipt_id = receipt_digest.to_hex();
    finality_receipt.receipt_digest = receipt_digest.to_hex();
    finality_receipt.authorization_digest = auth_digest.to_hex();
    finality_receipt.signature_hex = hex::encode(signature.to_bytes());

    let bundle = h5_bundle::PhotonicH5BundleV1 {
        schema: h5_bundle::PHOTONIC_H5_BUNDLE_SCHEMA_V1.to_string(),
        candidate_act,
        ring6_bias_drift,
        h5_reconciliation,
        finality_receipt,
    };
    (bundle, pubkey_hex)
}

#[test]
fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    // 1. Garante isolamento de TCB: Cargo.toml do verificador não depende de arkhe-kernel nem de outros crates arkhe-*.
    let verifier_manifest_path = workspace_root().join("tools/photonic-h5-verifier/Cargo.toml");
    let manifest_raw = std::fs::read_to_string(&verifier_manifest_path).unwrap_or_else(|err| {
        panic!(
            "manifesto do verificador externo ausente em {}: {err}",
            verifier_manifest_path.display()
        )
    });
    assert!(
        !manifest_raw.contains("arkhe-kernel"),
        "tools/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-kernel"
    );
    assert!(
        !manifest_raw.contains("arkhe-core"),
        "tools/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-core"
    );
    assert!(
        !manifest_raw.contains("PhotonicFinalitySink"),
        "tools/photonic-h5-verifier/Cargo.toml não pode referenciar PhotonicFinalitySink"
    );
    for required_dep in ["serde_json", "blake3", "ed25519-dalek"] {
        assert!(
            manifest_raw.contains(required_dep),
            "dependência obrigatória ausente em tools/photonic-h5-verifier/Cargo.toml: {required_dep}"
        );
    }

    // 2. Compila e localiza o binário independente.
    let verifier_bin = compile_and_locate_external_verifier();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);

    // 3. Caminho feliz: todos os três perfis (IETF-204, IETF-205, Optical-Lane) passam e re-derivam a autorização exata.
    for profile in [
        h5_bundle::PhotonicProfile::Ietf204,
        h5_bundle::PhotonicProfile::Ietf205,
        h5_bundle::PhotonicProfile::OpticalLane,
    ] {
        let (bundle, pubkey_hex) = build_signed_photonic_bundle(profile, &signing_key);
        let raw_json = serde_json::to_string(&bundle).expect("serialização do bundle");
        let (code, verdict) = invoke_external_verifier(&verifier_bin, &raw_json, &pubkey_hex);
        assert_eq!(
            code, 0,
            "verificador deve aprovar bundle válido para perfil {:?}: {verdict}",
            profile
        );
        assert_eq!(verdict["schema"], h5_bundle::PHOTONIC_H5_VERDICT_SCHEMA_V1);
        assert_eq!(verdict["status"], "PASS");
        assert_eq!(
            verdict["derived_authorization_digest"],
            bundle.finality_receipt.authorization_digest
        );
        assert_eq!(
            verdict["receipt_digest"],
            bundle.finality_receipt.receipt_digest
        );
        assert_eq!(verdict["errors"], serde_json::json!([]));
    }

    // 4. Rejeição fail-closed: adulteração de fingerprint de I/O em H5.
    let (mut tampered_io, pubkey_hex) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::OpticalLane, &signing_key);
    tampered_io.h5_reconciliation.output_fingerprint_blake3 = "f".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&tampered_io).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "fingerprint de I/O adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 5. Rejeição fail-closed: bias drift Ring 6 acima do limite permitido.
    let (mut tampered_drift, pubkey_hex) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::Ietf204, &signing_key);
    tampered_drift.ring6_bias_drift.entries[1].bias_drift_ppm = 999;
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&tampered_drift).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "bias drift acima do limite deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 6. Rejeição fail-closed: encadeamento Ring 6 quebrado.
    let (mut broken_chain, pubkey_hex) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::Ietf205, &signing_key);
    broken_chain.ring6_bias_drift.entries[1].prev_entry_digest = "a".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&broken_chain).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "cadeia Ring 6 quebrada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 7. Rejeição fail-closed: chave pública incorreta.
    let (valid_bundle, _) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::Ietf204, &signing_key);
    let wrong_key = SigningKey::from_bytes(&[0x99; 32]);
    let wrong_pubkey_hex = hex::encode(wrong_key.verifying_key().to_bytes());
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&valid_bundle).unwrap(),
        &wrong_pubkey_hex,
    );
    assert_ne!(code, 0, "chave pública divergente deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 8. Rejeição fail-closed: assinatura Ed25519 corrompida.
    let (mut bad_sig, pubkey_hex) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::OpticalLane, &signing_key);
    let mut sig_bytes = hex::decode(&bad_sig.finality_receipt.signature_hex).unwrap();
    sig_bytes[0] ^= 0xff;
    bad_sig.finality_receipt.signature_hex = hex::encode(sig_bytes);
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&bad_sig).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "assinatura corrompida deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 9. Rejeição fail-closed: campo extra desconhecido injetado no JSON.
    let (valid_bundle, pubkey_hex) =
        build_signed_photonic_bundle(h5_bundle::PhotonicProfile::Ietf204, &signing_key);
    let mut raw_val = serde_json::to_value(&valid_bundle).unwrap();
    raw_val
        .as_object_mut()
        .unwrap()
        .insert("extra_rogue_field".to_string(), serde_json::json!(true));
    let (code, verdict) = invoke_external_verifier(
        &verifier_bin,
        &serde_json::to_string(&raw_val).unwrap(),
        &pubkey_hex,
    );
    assert_ne!(code, 0, "campo desconhecido deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}
