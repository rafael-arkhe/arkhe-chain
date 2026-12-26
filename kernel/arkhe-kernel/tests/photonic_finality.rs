//! Testes de integração fail-closed da Arquitetura de Governança Fotônica
//! (AGF / IETF Execution Finality) acoplada ao `ContainmentGate` (`ActionGate`),
//! `SafetyPlane` e `Ring 6`, dos 8/8 gates de `arkhe.photonic.policy/1` via
//! `PhotonicPolicyBundleView`, da camada assíncrona de evidência fotônica fail-closed
//! (telemetria gNMI 100 ms, reconciliação de fingerprint óptico V1/H5 e tripwire
//! `pre-FEC BER` com escalonamento `L2`/`L3` em Ring 6) e dos testes consumidores ponta
//! a ponta do verificador externo independente `scripts/verify_photonic_receipt_v1_h5.py`.
//!
//! Todos os testes AGF utilizam [`AssertivePhotonicFinalitySink`], um mock assertivo
//! que valida ativamente o contrato (descritor completo, `policy_epoch`,
//! `safety_plane_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle)
//! antes de devolver qualquer recibo ao gate.

mod photonic_evidence_sink_tests {
    use arkhe_core::photonic::evidence_layer::{
        GnmiTelemetrySample, OpticalIoFingerprint, PhotonicEvidenceProvider, Ring6EscalationLevel,
    };
    use arkhe_core::photonic::{
        PHOTONIC_FINALITY_EVIDENCE_KIND, PHOTONIC_RING6_ESCALATION_KIND,
        REJECTED_FINGERPRINT_MISMATCH, REJECTED_LINK_DEGRADATION, REJECTED_TELEMETRY_MISSING,
    };
    use arkhe_core::Digest32;
    use arkhe_kernel::photonic_evidence::evidence_layer::{
        InMemoryRing6EscalationSink, MmrEvidenceCommitter, PhotonicFinalityRequest,
        PhotonicFinalitySink as PhotonicEvidenceFinalitySink,
    };
    use arkhe_verify_core::rbb::mmr;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    struct ControlledPhotonicProvider {
        gnmi: Mutex<Result<Option<GnmiTelemetrySample>, String>>,
        fingerprint: Mutex<Result<Option<OpticalIoFingerprint>, String>>,
    }

    impl ControlledPhotonicProvider {
        fn new(
            gnmi: Result<Option<GnmiTelemetrySample>, String>,
            fingerprint: Result<Option<OpticalIoFingerprint>, String>,
        ) -> Self {
            Self {
                gnmi: Mutex::new(gnmi),
                fingerprint: Mutex::new(fingerprint),
            }
        }

        fn set_gnmi(&self, gnmi: Result<Option<GnmiTelemetrySample>, String>) {
            *self.gnmi.lock().unwrap() = gnmi;
        }

        fn set_fingerprint(&self, fingerprint: Result<Option<OpticalIoFingerprint>, String>) {
            *self.fingerprint.lock().unwrap() = fingerprint;
        }
    }

    #[async_trait]
    impl PhotonicEvidenceProvider for ControlledPhotonicProvider {
        async fn latest_gnmi_sample(
            &self,
            _subject: Digest32,
        ) -> Result<Option<GnmiTelemetrySample>, String> {
            self.gnmi.lock().unwrap().clone()
        }

        async fn io_fingerprint(
            &self,
            _subject: Digest32,
            _receipt_digest: Digest32,
        ) -> Result<Option<OpticalIoFingerprint>, String> {
            self.fingerprint.lock().unwrap().clone()
        }
    }

    fn sample_request(now_ns: u64) -> PhotonicFinalityRequest {
        PhotonicFinalityRequest {
            subject: Digest32::blake3(b"test-subject", b"optical-link-01"),
            expected_egress_digest: Digest32::blake3(b"test-egress", b"frame-payload-01"),
            receipt_digest: Digest32::blake3(b"test-receipt", b"exec-receipt-01"),
            policy_digest: Some(Digest32::blake3(b"test-policy", b"phot-i12-v1")),
            causal_parents: vec![Digest32::blake3(b"test-parent", b"genesis-00")],
            now_ns,
        }
    }

    #[tokio::test]
    async fn test_missing_or_stale_gnmi_telemetry_rejected() {
        let now_ns = 2_000_000_000u64;
        let req = sample_request(now_ns);
        let valid_fp = OpticalIoFingerprint {
            tap_id: "tap-gru-01".to_string(),
            egress_digest: req.expected_egress_digest,
            receipt_digest: req.receipt_digest,
        };

        let provider = Arc::new(ControlledPhotonicProvider::new(
            Ok(None),
            Ok(Some(valid_fp.clone())),
        ));
        let committer = Arc::new(MmrEvidenceCommitter::new());
        let ring6 = Arc::new(InMemoryRing6EscalationSink::new());
        let sink =
            PhotonicEvidenceFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

        // Caso 1: telemetria gNMI ausente -> REJECTED_TELEMETRY_MISSING.
        let err = sink
            .commit_finality(req.clone())
            .await
            .expect_err("ausência de telemetria gNMI deve falhar fechado");
        assert_eq!(err.code, REJECTED_TELEMETRY_MISSING);
        assert_eq!(committer.leaf_count(), 0);

        // Caso 2: telemetria gNMI expirada (> 100 ms) -> REJECTED_TELEMETRY_MISSING.
        provider.set_gnmi(Ok(Some(GnmiTelemetrySample {
            window_ms: 50,
            pre_fec_ber: 1e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 100_000_001,
        })));
        let err = sink
            .commit_finality(req.clone())
            .await
            .expect_err("telemetria gNMI expirada (>100ms) deve falhar fechado");
        assert_eq!(err.code, REJECTED_TELEMETRY_MISSING);
        assert_eq!(committer.leaf_count(), 0);

        // Caso 3: janela gNMI acima do limite (> 100 ms) -> REJECTED_TELEMETRY_MISSING.
        provider.set_gnmi(Ok(Some(GnmiTelemetrySample {
            window_ms: 101,
            pre_fec_ber: 1e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 10_000_000,
        })));
        let err = sink
            .commit_finality(req.clone())
            .await
            .expect_err("janela gNMI >100ms deve falhar fechado");
        assert_eq!(err.code, REJECTED_TELEMETRY_MISSING);
        assert_eq!(committer.leaf_count(), 0);

        // Caso 4: erro de transporte do coletor gNMI -> REJECTED_TELEMETRY_MISSING.
        provider.set_gnmi(Err("timeout gNMI collector".to_string()));
        let err = sink
            .commit_finality(req)
            .await
            .expect_err("falha de transporte gNMI deve falhar fechado");
        assert_eq!(err.code, REJECTED_TELEMETRY_MISSING);
        assert_eq!(committer.leaf_count(), 0);
        assert!(ring6.events().is_empty());
    }

    #[tokio::test]
    async fn test_io_fingerprint_mismatch_rejected_and_valid_reconciled_in_h5() {
        let now_ns = 3_000_000_000u64;
        let req = sample_request(now_ns);
        let healthy_gnmi = GnmiTelemetrySample {
            window_ms: 50,
            pre_fec_ber: 2e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 20_000_000,
        };

        // Caso 1: divergência de egress_digest no network tap -> REJECTED_FINGERPRINT_MISMATCH.
        let mismatched_fp = OpticalIoFingerprint {
            tap_id: "tap-gru-02".to_string(),
            egress_digest: Digest32::blake3(b"test-egress", b"tampered-payload"),
            receipt_digest: req.receipt_digest,
        };
        let provider = Arc::new(ControlledPhotonicProvider::new(
            Ok(Some(healthy_gnmi.clone())),
            Ok(Some(mismatched_fp)),
        ));
        let committer = Arc::new(MmrEvidenceCommitter::new());
        let ring6 = Arc::new(InMemoryRing6EscalationSink::new());
        let sink =
            PhotonicEvidenceFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

        let err = sink
            .commit_finality(req.clone())
            .await
            .expect_err("divergência de fingerprint óptico deve falhar fechado");
        assert_eq!(err.code, REJECTED_FINGERPRINT_MISMATCH);
        assert_eq!(committer.leaf_count(), 0);

        // Caso 2: fingerprint válido -> reconciliado e gravado em EvidenceEnvelope encadeado no MMR V1/H5.
        let valid_fp = OpticalIoFingerprint {
            tap_id: "tap-gru-02".to_string(),
            egress_digest: req.expected_egress_digest,
            receipt_digest: req.receipt_digest,
        };
        provider.set_fingerprint(Ok(Some(valid_fp)));

        let receipt_1 = sink
            .commit_finality(req.clone())
            .await
            .expect("efetivação com telemetria gNMI válida e fingerprint reconciliado deve passar");
        assert_eq!(receipt_1.envelope.kind, PHOTONIC_FINALITY_EVIDENCE_KIND);
        assert_eq!(receipt_1.committed_hash, receipt_1.envelope.record_hash);
        assert_eq!(committer.leaf_count(), 1);

        let (leaf_idx_1, stored_1) = committer
            .get_envelope(receipt_1.committed_hash)
            .expect("envelope fotônico deve estar persistido no MMR V1/H5");
        assert_eq!(leaf_idx_1, 0);
        assert_eq!(stored_1, receipt_1.envelope);

        // Verifica prova criptográfica de inclusão no MMR V1/H5.
        let root_1 = committer.root().expect("raiz MMR válida");
        let proof_1 = committer.prove(leaf_idx_1).expect("prova MMR válida");
        mmr::verify(
            receipt_1.committed_hash.as_bytes(),
            &proof_1,
            committer.leaf_count(),
            &root_1,
        )
        .expect("prova MMR de inclusão em V1/H5 deve verificar");

        // Segunda efetivação deve encadear o hash da primeira em causal_parents.
        let mut req_2 = sample_request(now_ns + 10_000_000);
        req_2.expected_egress_digest = Digest32::blake3(b"test-egress", b"frame-payload-02");
        req_2.receipt_digest = Digest32::blake3(b"test-receipt", b"exec-receipt-02");
        provider.set_gnmi(Ok(Some(GnmiTelemetrySample {
            sampled_at_ns: now_ns + 5_000_000,
            ..healthy_gnmi
        })));
        provider.set_fingerprint(Ok(Some(OpticalIoFingerprint {
            tap_id: "tap-gru-02".to_string(),
            egress_digest: req_2.expected_egress_digest,
            receipt_digest: req_2.receipt_digest,
        })));

        let receipt_2 = sink
            .commit_finality(req_2)
            .await
            .expect("segunda efetivação válida deve encadear em H5");
        assert_eq!(committer.leaf_count(), 2);
        assert!(
            receipt_2
                .envelope
                .causal_parents
                .contains(&receipt_1.committed_hash),
            "segundo EvidenceEnvelope deve referenciar o hash do primeiro em causal_parents"
        );
        assert!(ring6.events().is_empty());
    }

    #[tokio::test]
    async fn test_prefec_ber_tripwire_escalates_to_l2_l3_ring6() {
        let now_ns = 4_000_000_000u64;
        let req = sample_request(now_ns);
        let valid_fp = OpticalIoFingerprint {
            tap_id: "tap-bsb-01".to_string(),
            egress_digest: req.expected_egress_digest,
            receipt_digest: req.receipt_digest,
        };

        // Caso 1: degradação > 1 década/dia (25x baseline) -> REJECTED_LINK_DEGRADATION + Ring 6 L2.
        let l2_gnmi = GnmiTelemetrySample {
            window_ms: 80,
            pre_fec_ber: 2.5e-5,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 15_000_000,
        };
        let provider = Arc::new(ControlledPhotonicProvider::new(
            Ok(Some(l2_gnmi)),
            Ok(Some(valid_fp.clone())),
        ));
        let committer = Arc::new(MmrEvidenceCommitter::new());
        let ring6 = Arc::new(InMemoryRing6EscalationSink::new());
        let sink =
            PhotonicEvidenceFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

        let err_l2 = sink
            .commit_finality(req.clone())
            .await
            .expect_err("degradação pre-FEC BER >1 década/dia deve rejeitar efetivação");
        assert_eq!(err_l2.code, REJECTED_LINK_DEGRADATION);
        let esc_l2 = err_l2
            .escalation
            .expect("rejeição deve carregar evento Ring 6 L2");
        assert_eq!(esc_l2.level, Ring6EscalationLevel::L2);
        assert!(esc_l2.degradation_decades > 1.0 && esc_l2.degradation_decades <= 2.0);

        // Caso 2: degradação severa > 2 décadas/dia (250x baseline) -> REJECTED_LINK_DEGRADATION + Ring 6 L3.
        let l3_gnmi = GnmiTelemetrySample {
            window_ms: 80,
            pre_fec_ber: 2.5e-4,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 10_000_000,
        };
        provider.set_gnmi(Ok(Some(l3_gnmi)));

        let err_l3 = sink
            .commit_finality(req)
            .await
            .expect_err("degradação severa pre-FEC BER >2 décadas/dia deve rejeitar efetivação");
        assert_eq!(err_l3.code, REJECTED_LINK_DEGRADATION);
        let esc_l3 = err_l3
            .escalation
            .expect("rejeição deve carregar evento Ring 6 L3");
        assert_eq!(esc_l3.level, Ring6EscalationLevel::L3);
        assert!(esc_l3.degradation_decades > 2.0);

        // Verifica que ambos os eventos foram emitidos no sink Ring 6 e ancorados como evidência de escalonamento em H5.
        let emitted = ring6.events();
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].level, Ring6EscalationLevel::L2);
        assert_eq!(emitted[1].level, Ring6EscalationLevel::L3);
        assert_eq!(committer.leaf_count(), 2);

        let last_hash = sink
            .last_evidence_hash()
            .expect("envelope de escalonamento Ring 6 deve ser ancorado no MMR V1/H5");
        let (_, stored) = committer
            .get_envelope(last_hash)
            .expect("envelope de escalonamento deve existir no MMR");
        assert_eq!(stored.kind, PHOTONIC_RING6_ESCALATION_KIND);
    }

    #[cfg(feature = "sqlite-activation")]
    #[tokio::test]
    async fn test_photonic_finality_commits_directly_into_governed_mmr_log() {
        use arkhe_kernel::governed_execution::{MmrLeafKind, MmrLog};
        use arkhe_kernel::photonic_evidence::MmrLogEvidenceCommitter;

        let now_ns = 5_000_000_000u64;
        let req = sample_request(now_ns);
        let gnmi = GnmiTelemetrySample {
            window_ms: 40,
            pre_fec_ber: 1.2e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 5_000_000,
        };
        let fp = OpticalIoFingerprint {
            tap_id: "tap-sp-core-01".to_string(),
            egress_digest: req.expected_egress_digest,
            receipt_digest: req.receipt_digest,
        };

        let provider = Arc::new(ControlledPhotonicProvider::new(
            Ok(Some(gnmi)),
            Ok(Some(fp)),
        ));
        let mmr_log = Arc::new(Mutex::new(MmrLog::new()));
        let committer = Arc::new(MmrLogEvidenceCommitter::new(mmr_log.clone()));
        let ring6 = Arc::new(InMemoryRing6EscalationSink::new());
        let sink = PhotonicEvidenceFinalitySink::new(provider, committer, ring6);

        let receipt = sink
            .commit_finality(req)
            .await
            .expect("efetivação fotônica válida deve ancorar diretamente no MmrLog V1/H5");

        let guard = mmr_log.lock().unwrap();
        assert_eq!(guard.leaf_count(), 1);
        assert_eq!(guard.count_kind(MmrLeafKind::PhotonicEvidence), 1);
        let (leaf_idx, stored) = guard
            .evidence_envelope(receipt.committed_hash)
            .expect("envelope fotônico deve existir no MmrLog");
        assert_eq!(leaf_idx, 0);
        assert_eq!(stored, &receipt.envelope);

        let root = guard.root().expect("raiz MmrLog válida");
        let proof = guard.prove(leaf_idx).expect("prova MmrLog válida");
        mmr::verify(
            receipt.committed_hash.as_bytes(),
            &proof,
            guard.leaf_count(),
            &root,
        )
        .expect("prova de inclusão no MmrLog deve verificar");
    }
}

use arkhe_core::photonic::{
    ExecutionHandle, FinalityReceipt, GnmiOpticalEvidence, GnmiTelemetrySample, HandleSemantics,
    IoFingerprintReconciliation, OpticalActType, OpticalCandidateAct, OpticalCandidateDescriptor,
    OpticalIoFingerprint, OpticalTelemetry, PhotonicDegradationTier, PhotonicEvidenceProvider,
    PhotonicFinalityError, PhotonicFinalityReceipt, PhotonicFinalitySink, PhotonicIetfProfile,
    PhotonicPolicyEnvelope, PhotonicPolicyRules, PhotonicProfile, PhotonicReceiptH5BundleV1,
    PhotonicRejectionCode, RevocationState, Ring6ChainLink, EXECUTION_HANDLE_SINGLE_USE,
    GNMI_MAX_AGE_NS, GNMI_TELEMETRY_CADENCE_MS, MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS,
    PHOTONIC_POLICY_SCHEMA, PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA,
};
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_governance::policy_bundle::{
    sign_policy_bundle, PolicyPayload, SignedPolicyBundle, TrustStore,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    kill_switch_model::EStopState, CanonicalSafetyReceipt, CapabilityChecker, ContainmentGate,
    GateDecision, PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError,
    SafetyPlaneClient, SafetyPlaneStatus, SignedSafetyReceipt, PHOTONIC_RING6_BIAS_DRIFT_EVENT,
};
use arkhe_safety_protocol::{SafetyEStopState, GENESIS_RECEIPT_HASH_HEX};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::process::Command;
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

#[async_trait]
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

#[async_trait]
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
        allowed_data_classes: vec!["confidential".to_string(), "tensor-egress".to_string()],
        allowed_ietf_profiles: vec![
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            PhotonicIetfProfile::OpticalLaneActivation,
        ],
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
        ietf_profile: PhotonicIetfProfile::OpticalLaneActivation,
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

const FIXTURE_NOW_SECS: i64 = 10;

fn fixture_policy_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

fn fixture_policy_trust_store(signer: &SigningKey) -> TrustStore {
    let mut store = TrustStore::new();
    store
        .insert_signing("photonic-policy-key-v1", signer)
        .expect("inserir chave de política fotônica");
    store
}

fn fixture_policy_rules() -> PhotonicPolicyRules {
    PhotonicPolicyRules::from_value(serde_json::json!({
        "schema": PHOTONIC_POLICY_SCHEMA,
        "policy_epoch": 12,
        "allowed_tenants": ["tenant-alpha"],
        "allowed_data_classes": ["confidential", "tensor-egress"],
        "power_bound_mw": 400,
        "thermal_bound_c": 85,
        "allowed_ietf_profiles": ["IETF-204", "IETF-205", "Optical-Lane-Activation"],
        "max_freshness_secs": 1,
        "revoked_device_ids": ["pkg-revoked-01"]
    }))
    .expect("regras padrão de política fotônica válidas")
}

fn build_signed_photonic_policy_bundle(
    signer: &SigningKey,
    rules: &PhotonicPolicyRules,
    version: u64,
    min_version: u64,
    issued_at: i64,
    expires_at: i64,
) -> SignedPolicyBundle {
    let payload = PolicyPayload {
        policy_id: "photonic-prod-policy".into(),
        statements: serde_json::to_value(rules).expect("serializar PhotonicPolicyRules"),
    };
    sign_policy_bundle(
        payload,
        version,
        min_version,
        "arkhe-governance-photonic",
        "photonic-policy-key-v1",
        issued_at,
        expires_at,
        signer,
    )
}

fn build_gate_with_policy_rules(
    sink: Arc<AssertivePhotonicFinalitySink>,
    rules: &PhotonicPolicyRules,
) -> ContainmentGate<StaticAllowPolicy> {
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let mut gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(sink);
    gate.with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle de política fotônica válido deve ser acoplado ao ContainmentGate");
    gate
}

fn build_gate(sink: Arc<AssertivePhotonicFinalitySink>) -> ContainmentGate<StaticAllowPolicy> {
    build_gate_with_policy_rules(sink, &fixture_policy_rules())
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
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let act = fixture_act();

    let outcome = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect(
            "primeira execução autorizada via authorize_photonic_act_with_evidence deve emitir ExecutionHandle SINGLE_USE e FinalityReceipt",
        );
    assert_eq!(outcome.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);

    // 1. Tentativa de replay do mesmo ato/nonce pelo único ponto de efetivação com evidência.
    let replay_act_err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("reuso do mesmo nonce/ato deve falhar com REJECTED_REPLAY");
    assert_eq!(replay_act_err.code, PhotonicRejectionCode::RejectedReplay);
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);

    // 2. Tentativa de replay de ExecutionHandle SINGLE_USE mesmo com nonce distinto
    //    (sink reemitindo handle_id já consumido) deve ser bloqueada antes de commit_execution.
    struct FixedHandleReplaySink {
        fixed_handle_id: String,
        now_ns: u64,
        commit_attempts: AtomicU64,
    }

    impl PhotonicFinalitySink for FixedHandleReplaySink {
        fn issue_execution_handle(
            &self,
            act: &OpticalCandidateAct,
            wavelength_id: &str,
            switch_port: &str,
            safety_plane_epoch: u64,
            route_commitment: Digest32,
        ) -> Result<ExecutionHandle, PhotonicFinalityError> {
            Ok(ExecutionHandle {
                handle_id: self.fixed_handle_id.clone(),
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
            })
        }

        fn commit_execution(
            &self,
            act: &OpticalCandidateAct,
            handle: &ExecutionHandle,
        ) -> Result<FinalityReceipt, PhotonicFinalityError> {
            self.commit_attempts.fetch_add(1, Ordering::SeqCst);
            Ok(FinalityReceipt {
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
            })
        }
    }

    let colliding_sink = Arc::new(FixedHandleReplaySink {
        fixed_handle_id: "hdl-single-use-fixed-000001".into(),
        now_ns: envelope.now_ns,
        commit_attempts: AtomicU64::new(0),
    });
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let mut colliding_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(Arc::clone(&colliding_sink) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    colliding_gate
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle de política fotônica válido deve ser acoplado");

    let mut first_act = fixture_act();
    first_act.nonce = "nonce-handle-replay-1".into();
    colliding_gate
        .authorize_photonic_act_with_evidence(&first_act, &envelope)
        .await
        .expect("primeira efetivação do handle SINGLE_USE deve suceder");
    assert_eq!(colliding_sink.commit_attempts.load(Ordering::SeqCst), 1);

    let mut second_act = fixture_act();
    second_act.nonce = "nonce-handle-replay-2".into();
    let replay_handle_err = colliding_gate
        .authorize_photonic_act_with_evidence(&second_act, &envelope)
        .await
        .expect_err("reuso de ExecutionHandle SINGLE_USE deve falhar com REJECTED_REPLAY");
    assert_eq!(
        replay_handle_err.code,
        PhotonicRejectionCode::RejectedReplay
    );
    assert_eq!(
        colliding_sink.commit_attempts.load(Ordering::SeqCst),
        1,
        "handle repetido deve ser rejeitado antes de sink.commit_execution"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_concurrent_single_use_handle_and_nonce_allow_exactly_one_commit() {
    use tokio::sync::Barrier;

    struct YieldingSafetyPlaneClient {
        inner: NominalPhotonicSafetyPlaneClient,
        pre_dispatch_calls: AtomicU64,
    }

    impl YieldingSafetyPlaneClient {
        fn new() -> Self {
            Self {
                inner: NominalPhotonicSafetyPlaneClient::nominal(),
                pre_dispatch_calls: AtomicU64::new(0),
            }
        }
    }

    #[async_trait]
    impl CapabilityChecker for YieldingSafetyPlaneClient {
        async fn check_capability(
            &self,
            principal: &str,
            action: &str,
            scope: &str,
            now: u64,
        ) -> GateDecision {
            self.inner
                .check_capability(principal, action, scope, now)
                .await
        }
    }

    #[async_trait]
    impl SafetyPlaneClient for YieldingSafetyPlaneClient {
        async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
            tokio::task::yield_now().await;
            self.inner.fetch_status().await
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &PreDispatchActuatorCommand,
        ) -> Result<PreDispatchClampResult, SafetyClientError> {
            self.inner.check_pre_dispatch_clamp(cmd).await
        }

        fn verify_signed_receipt(
            &self,
            receipt: &SignedSafetyReceipt,
        ) -> Result<(), SafetyClientError> {
            self.inner.verify_signed_receipt(receipt)
        }

        async fn pre_dispatch(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.pre_dispatch_calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            self.inner
                .pre_dispatch(intent_digest, action, principal)
                .await
        }

        async fn record_post_execution(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            tokio::task::yield_now().await;
            self.inner
                .record_post_execution(intent_digest, authorization_ref, outcome)
                .await
        }

        fn pre_dispatch_blocking(
            &self,
            intent_digest: &str,
            action: &str,
            principal: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .pre_dispatch_blocking(intent_digest, action, principal)
        }

        fn record_post_execution_blocking(
            &self,
            intent_digest: &str,
            authorization_ref: &str,
            outcome: &str,
        ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
            self.inner
                .record_post_execution_blocking(intent_digest, authorization_ref, outcome)
        }
    }

    struct CollidingHandleSink {
        fixed_handle_id: String,
        now_ns: u64,
        commit_attempts: AtomicU64,
    }

    impl PhotonicFinalitySink for CollidingHandleSink {
        fn issue_execution_handle(
            &self,
            act: &OpticalCandidateAct,
            wavelength_id: &str,
            switch_port: &str,
            safety_plane_epoch: u64,
            route_commitment: Digest32,
        ) -> Result<ExecutionHandle, PhotonicFinalityError> {
            Ok(ExecutionHandle {
                handle_id: self.fixed_handle_id.clone(),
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
            })
        }

        fn commit_execution(
            &self,
            act: &OpticalCandidateAct,
            handle: &ExecutionHandle,
        ) -> Result<FinalityReceipt, PhotonicFinalityError> {
            self.commit_attempts.fetch_add(1, Ordering::SeqCst);
            Ok(FinalityReceipt {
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
            })
        }
    }

    const CONCURRENCY: usize = 8;
    let envelope = fixture_envelope();
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );

    // Cenário A: N chamadas concorrentes com o mesmo nonce em authorize_photonic_act_with_evidence
    // devem permitir exatamente 1 efetivação e 1 pre_dispatch (sem TOCTOU antes de .await).
    let safety_a = Arc::new(YieldingSafetyPlaneClient::new());
    let sink_a = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let mut gate_a = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::clone(&safety_a) as Arc<dyn SafetyPlaneClient>)
        .with_photonic_finality_sink(Arc::clone(&sink_a) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    gate_a
        .with_photonic_policy_bundle(&bundle, trust.clone(), 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar em gate_a");
    let gate_a = Arc::new(gate_a);

    let act_a = fixture_act();
    let barrier_a = Arc::new(Barrier::new(CONCURRENCY));
    let mut handles_a = Vec::with_capacity(CONCURRENCY);
    for _ in 0..CONCURRENCY {
        let g = Arc::clone(&gate_a);
        let a = act_a.clone();
        let e = envelope.clone();
        let b = Arc::clone(&barrier_a);
        handles_a.push(tokio::spawn(async move {
            b.wait().await;
            g.authorize_photonic_act_with_evidence(&a, &e).await
        }));
    }
    let mut results_a = Vec::with_capacity(CONCURRENCY);
    for h in handles_a {
        results_a.push(
            h.await
                .expect("task concorrente A não deve entrar em pânico"),
        );
    }

    let ok_a = results_a.iter().filter(|r| r.is_ok()).count();
    let replay_a = results_a
        .iter()
        .filter(|r| {
            matches!(
                r,
                Err(err) if err.code == PhotonicRejectionCode::RejectedReplay
            )
        })
        .count();
    assert_eq!(
        ok_a, 1,
        "exatamente 1 chamada concorrente com mesmo nonce deve suceder"
    );
    assert_eq!(
        replay_a,
        CONCURRENCY - 1,
        "todas as demais chamadas concorrentes devem falhar com REJECTED_REPLAY"
    );
    assert_eq!(
        safety_a.pre_dispatch_calls.load(Ordering::SeqCst),
        1,
        "reserva atômica pré-commit deve impedir múltiplas chamadas concorrentes a SafetyPlane::pre_dispatch"
    );
    assert_eq!(sink_a.issued_count(), 1);
    assert_eq!(sink_a.consumed_count(), 1);

    // Cenário B: N chamadas concorrentes com nonces distintos, porém sink retornando o mesmo
    // handle_id SINGLE_USE, devem permitir exatamente 1 commit_execution.
    let safety_b = Arc::new(YieldingSafetyPlaneClient::new());
    let sink_b = Arc::new(CollidingHandleSink {
        fixed_handle_id: "hdl-single-use-concurrent-0001".into(),
        now_ns: envelope.now_ns,
        commit_attempts: AtomicU64::new(0),
    });
    let mut gate_b = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::clone(&safety_b) as Arc<dyn SafetyPlaneClient>)
        .with_photonic_finality_sink(Arc::clone(&sink_b) as Arc<dyn PhotonicFinalitySink>)
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));
    gate_b
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar em gate_b");
    let gate_b = Arc::new(gate_b);

    let barrier_b = Arc::new(Barrier::new(CONCURRENCY));
    let mut handles_b = Vec::with_capacity(CONCURRENCY);
    for idx in 0..CONCURRENCY {
        let g = Arc::clone(&gate_b);
        let mut a = fixture_act();
        a.nonce = format!("nonce-concurrent-handle-{idx:02}");
        let e = envelope.clone();
        let b = Arc::clone(&barrier_b);
        handles_b.push(tokio::spawn(async move {
            b.wait().await;
            g.authorize_photonic_act_with_evidence(&a, &e).await
        }));
    }
    let mut results_b = Vec::with_capacity(CONCURRENCY);
    for h in handles_b {
        results_b.push(
            h.await
                .expect("task concorrente B não deve entrar em pânico"),
        );
    }

    let ok_b = results_b.iter().filter(|r| r.is_ok()).count();
    let replay_b = results_b
        .iter()
        .filter(|r| {
            matches!(
                r,
                Err(err) if err.code == PhotonicRejectionCode::RejectedReplay
            )
        })
        .count();
    assert_eq!(
        ok_b, 1,
        "exatamente 1 chamada concorrente com mesmo handle_id SINGLE_USE deve suceder"
    );
    assert_eq!(
        replay_b,
        CONCURRENCY - 1,
        "todas as demais chamadas concorrentes com handle_id repetido devem falhar com REJECTED_REPLAY"
    );
    assert_eq!(
        sink_b.commit_attempts.load(Ordering::SeqCst),
        1,
        "reserva atômica pré-commit deve impedir múltiplas invocações a sink.commit_execution"
    );
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let act = fixture_act();
    let mut telemetry = fixture_telemetry();
    telemetry.tfln_bias_drift_mv = (envelope.max_tfln_bias_drift_mv as i32) + 12;

    let root_before = gate.photonic_mmr_root();
    assert!(
        root_before.is_none(),
        "raiz MMR V1/H5 deve iniciar vazia antes do escalonamento"
    );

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

    let records = gate.photonic_evidence_records();
    assert_eq!(
        records.len(),
        1,
        "escalonamento de bias drift em Ring 6 deve ancorar 1 registro no log V1/H5 MMR"
    );
    assert_eq!(records[0].envelope.kind, PHOTONIC_RING6_BIAS_DRIFT_EVENT);

    let root_after = gate.photonic_mmr_root();
    assert_ne!(
        root_after, root_before,
        "raiz do MMR V1/H5 deve mudar após escalonamento de bias drift em Ring 6"
    );
    assert_eq!(root_after, Some(records[0].mmr_root));

    let recorded = gate.ring6_photonic_escalations();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].act, *escalation);
    assert_eq!(
        recorded[0].evidence_hash,
        *records[0].envelope.record_hash.as_bytes()
    );
    assert_eq!(recorded[0].mmr_leaf_index, records[0].mmr_leaf_index);
}

#[tokio::test]
async fn test_bias_drift_outside_envelope_anchored_in_v1_h5_mmr() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let drifted_mv = (envelope.max_tfln_bias_drift_mv as i32) + 18;
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-bias-drift".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 15_000_000,
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: drifted_mv,
        measured_power_mw: 245,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x5Au8; 32]));

    let root_before = gate.photonic_mmr_root();
    assert!(root_before.is_none());

    let act = fixture_act();
    let err = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("bias drift TFLN fora do envelope via gNMI deve falhar fechado em Ring 6");

    assert_eq!(err.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(
        sink.issued_count(),
        0,
        "nenhum ExecutionHandle pode ser emitido sob bias drift fora do envelope"
    );
    assert_eq!(
        sink.consumed_count(),
        0,
        "atuador óptico não pode ser invocado sob bias drift fora do envelope"
    );

    let escalation = err
        .ring6_escalation
        .as_deref()
        .expect("bias drift TFLN fora do envelope deve emitir Candidate Act para Ring 6");
    assert_eq!(
        escalation.act_type,
        OpticalActType::Ring6BiasDriftEscalation
    );

    // (1) photonic_evidence_records() contém "photonic.ring6.bias_drift_escalation"
    let records = gate.photonic_evidence_records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].envelope.kind,
        "photonic.ring6.bias_drift_escalation"
    );
    assert_eq!(records[0].gnmi_sample.tfln_bias_drift_mv, drifted_mv);
    assert_eq!(
        records[0].gnmi_sample.stream_id,
        "gnmi-stream-cpo-bias-drift"
    );
    assert_eq!(
        Some(records[0].public_key_hex.as_str()),
        gate.photonic_verifying_key_hex().as_deref()
    );
    assert!(!records[0].signature_hex.is_empty());

    // (2) photonic_mmr_root() muda após o escalonamento
    let root_after_first = gate.photonic_mmr_root();
    assert_ne!(root_after_first, root_before);
    assert_eq!(root_after_first, Some(records[0].mmr_root));

    // (3) ring6_photonic_escalations()[0].evidence_hash coincide com o hash do registro V1/H5
    let escalations = gate.ring6_photonic_escalations();
    assert_eq!(escalations.len(), 1);
    assert_eq!(escalations[0].act, *escalation);
    assert_eq!(
        escalations[0].evidence_hash,
        *records[0].envelope.record_hash.as_bytes()
    );
    assert_eq!(escalations[0].mmr_leaf_index, records[0].mmr_leaf_index);
    assert_eq!(escalations[0].mmr_leaf_index, 0);

    // (4) Segundo escalonamento deve avançar a raiz do MMR e incrementar mmr_leaf_index
    let err2 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("segundo bias drift TFLN fora do envelope também deve falhar fechado");
    assert_eq!(err2.code, PhotonicRejectionCode::RejectedBiasDrift);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    let root_after_second = gate.photonic_mmr_root();
    assert_ne!(root_after_second, root_after_first);
    let escalations_after_second = gate.ring6_photonic_escalations();
    let records_after_second = gate.photonic_evidence_records();
    assert_eq!(escalations_after_second.len(), 2);
    assert_eq!(records_after_second.len(), 2);
    assert_eq!(escalations_after_second[1].mmr_leaf_index, 1);
    assert_eq!(
        escalations_after_second[1].evidence_hash,
        *records_after_second[1].envelope.record_hash.as_bytes()
    );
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
    let signer = fixture_policy_signer();
    let trust = fixture_policy_trust_store(&signer);
    let bundle = build_signed_photonic_policy_bundle(
        &signer,
        &fixture_policy_rules(),
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let mut halted_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(halted_safety)
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>);
    halted_gate
        .with_photonic_policy_bundle(&bundle, trust, 1, FIXTURE_NOW_SECS)
        .expect("bundle válido deve acoplar no halted_gate");
    let err = halted_gate
        .authorize_photonic_act(&fixture_act(), &envelope, Some(&fixture_telemetry()))
        .await
        .unwrap_err();
    assert_eq!(err.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(sink.issued_count(), 0);
}

// ---------------------------------------------------------------------------
// Teste consumidor ponta a ponta do verificador externo independente H5/Ed25519
// (esquema offline multi-perfil PhotonicReceiptH5BundleV1)
// ---------------------------------------------------------------------------

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn build_signed_photonic_receipt_h5_bundle(
    profile: PhotonicProfile,
    seed: [u8; 32],
    wavelength_nm: u64,
    policy_epoch: u64,
    nonce: &str,
) -> PhotonicReceiptH5BundleV1 {
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let issued_at_unix = 1_766_500_120u64;

    let mut descriptor = OpticalCandidateDescriptor {
        act_id: format!("act-photonic-{}-001", profile.as_str()),
        channel_id: "ch-cband-042".to_string(),
        wavelength_nm,
        modulation_format: match profile {
            PhotonicProfile::Ietf204 => "dp_16qam".to_string(),
            PhotonicProfile::Ietf205 => "dp_qpsk".to_string(),
            PhotonicProfile::OpticalLane => "pam4".to_string(),
        },
        tx_power_mdbm: 250,
        policy_epoch,
        nonce: nonce.to_string(),
        candidate_act_digest_blake3: String::new(),
    };
    descriptor.candidate_act_digest_blake3 = descriptor.compute_digest_blake3();

    let mut gnmi_evidence = GnmiOpticalEvidence {
        target_node: "roadm-sp-01.arkhe.net".to_string(),
        path: "/openconfig-optical-amplifier:optical-amplifier/state/actual-gain".to_string(),
        observed_wavelength_nm: wavelength_nm,
        osnr_mdbm: 24_500,
        bias_drift_pm: 12,
        observed_at_unix: issued_at_unix - 1,
        telemetry_digest_blake3: String::new(),
    };
    gnmi_evidence.telemetry_digest_blake3 = gnmi_evidence.compute_telemetry_digest_blake3();

    let reconciled_digest = IoFingerprintReconciliation::compute_reconciled_digest_blake3(
        profile,
        policy_epoch,
        nonce,
        &descriptor.candidate_act_digest_blake3,
        &gnmi_evidence.telemetry_digest_blake3,
    );
    let io_fingerprint = IoFingerprintReconciliation {
        input_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        output_digest_blake3: gnmi_evidence.telemetry_digest_blake3.clone(),
        reconciled_digest_blake3: reconciled_digest.clone(),
        reconciliation_status: "matched".to_string(),
    };

    let mut link0 = Ring6ChainLink {
        seq: 0,
        stage: "R5_POLICY_ADMIT".to_string(),
        prev_hash_blake3: Ring6ChainLink::genesis_prev_hash_blake3(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: 8,
        payload_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link0.link_hash_blake3 = link0.compute_link_hash_blake3();

    let mut link1 = Ring6ChainLink {
        seq: 1,
        stage: "R8_H5_RECONCILE".to_string(),
        prev_hash_blake3: link0.link_hash_blake3.clone(),
        policy_epoch,
        safety_plane_epoch: 9,
        bias_drift_pm: gnmi_evidence.bias_drift_pm,
        payload_digest_blake3: reconciled_digest,
        verdict: "admitted".to_string(),
        link_hash_blake3: String::new(),
    };
    link1.link_hash_blake3 = link1.compute_link_hash_blake3();

    let mut finality_receipt = PhotonicFinalityReceipt {
        receipt_id: String::new(),
        candidate_act_digest_blake3: descriptor.candidate_act_digest_blake3.clone(),
        nonce: nonce.to_string(),
        policy_epoch,
        fs_state: "consumed".to_string(),
        decision: "allow".to_string(),
        issued_at_unix,
        receipt_digest_sha256: String::new(),
        signature_hex: String::new(),
    };
    let receipt_digest = finality_receipt.compute_receipt_digest_sha256(profile);
    finality_receipt.receipt_id = receipt_digest.clone();
    finality_receipt.receipt_digest_sha256 = receipt_digest;

    let mut bundle = PhotonicReceiptH5BundleV1 {
        schema: PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA.to_string(),
        profile,
        descriptor,
        finality_receipt,
        gnmi_evidence,
        io_fingerprint,
        ring6_chain: vec![link0, link1],
        h5_root: String::new(),
        public_key_hex,
    };
    bundle.h5_root = bundle
        .compute_h5_root_sha256()
        .expect("ring6_chain não-vazia gera h5_root");

    // Verificação cruzada do SHA-256 interno de arkhe-core contra crate `sha2`.
    let sig_payload = bundle.signing_payload_bytes();
    let expected_sha256 = hex::encode(Sha256::digest(&sig_payload));
    let core_sha256 = hex::encode(arkhe_core::photonic::sha256_bytes(&sig_payload));
    assert_eq!(core_sha256, expected_sha256);

    let signature = signing_key.sign(&sig_payload);
    bundle.finality_receipt.signature_hex = hex::encode(signature.to_bytes());
    bundle
}

fn invoke_external_verifier(raw_json: &str, pinned_pubkey: Option<&str>) -> (i32, Value) {
    let script = repo_root().join("scripts/verify_photonic_receipt_v1_h5.py");
    assert!(
        script.is_file(),
        "verificador externo obrigatório ausente em {}",
        script.display()
    );

    let tmp_path = std::env::temp_dir().join(format!(
        "photonic_h5_bundle_{}_{}.json",
        std::process::id(),
        blake3::hash(raw_json.as_bytes()).to_hex()
    ));
    std::fs::write(&tmp_path, raw_json).expect("escrever bundle temporário");

    let mut cmd = Command::new("python3");
    cmd.arg(&script).arg(&tmp_path);
    if let Some(pk) = pinned_pubkey {
        cmd.arg("--trusted-pubkey-hex").arg(pk);
    }

    let output = cmd
        .output()
        .expect("executar python3 scripts/verify_photonic_receipt_v1_h5.py");
    let _ = std::fs::remove_file(&tmp_path);

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "saída JSON inválida do verificador externo (exit={code}): {err}\nstdout={stdout}\nstderr={stderr}"
        )
    });
    (code, parsed)
}

#[test]
fn test_external_h5_verifier_rederives_multi_profile_receipt_bundles_and_rejects_tampering() {
    // 1. Casos válidos para os três perfis canônicos (IETF 204, IETF 205 e OpticalLane).
    let profiles = [
        (
            PhotonicProfile::Ietf204,
            [0x11u8; 32],
            1550,
            7,
            "11111111111111111111111111111111",
        ),
        (
            PhotonicProfile::Ietf205,
            [0x22u8; 32],
            1532,
            12,
            "22222222222222222222222222222222",
        ),
        (
            PhotonicProfile::OpticalLane,
            [0x33u8; 32],
            1310,
            19,
            "33333333333333333333333333333333",
        ),
    ];

    for (profile, seed, wavelength_nm, policy_epoch, nonce) in profiles {
        let bundle = build_signed_photonic_receipt_h5_bundle(
            profile,
            seed,
            wavelength_nm,
            policy_epoch,
            nonce,
        );
        let raw = serde_json::to_string(&bundle).expect("serializar bundle válido");
        let (code, verdict) = invoke_external_verifier(&raw, Some(&bundle.public_key_hex));
        assert_eq!(
            code, 0,
            "perfil {:?} deveria passar no verificador externo: {verdict}",
            profile
        );
        assert_eq!(verdict["status"], "PASS", "verdict={verdict}");
        assert_eq!(verdict["h5_root"], bundle.h5_root);
        assert_eq!(verdict["errors"], serde_json::json!([]));
    }

    // Bundle base para mutações adversariais fail-closed.
    let base = build_signed_photonic_receipt_h5_bundle(
        PhotonicProfile::Ietf204,
        [0x44u8; 32],
        1550,
        21,
        "44444444444444444444444444444444",
    );

    // 2. Adulteração de wavelength_nm.
    let mut tampered_wavelength = base.clone();
    tampered_wavelength.descriptor.wavelength_nm = 1551;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_wavelength).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "wavelength_nm adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 3. Adulteração de policy_epoch.
    let mut tampered_epoch = base.clone();
    tampered_epoch.descriptor.policy_epoch = 22;
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_epoch).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "policy_epoch adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 4. Adulteração de nonce.
    let mut tampered_nonce = base.clone();
    tampered_nonce.descriptor.nonce = "55555555555555555555555555555555".to_string();
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_nonce).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "nonce adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 5. Adulteração de io_fingerprint.
    let mut tampered_io = base.clone();
    tampered_io.io_fingerprint.reconciled_digest_blake3 = "a".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_io).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "io_fingerprint adulterado deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 6. Adulteração de assinatura Ed25519 (flip de bit no último byte).
    let mut tampered_sig = base.clone();
    let mut sig_bytes = hex::decode(&tampered_sig.finality_receipt.signature_hex).unwrap();
    sig_bytes[63] ^= 0x01;
    tampered_sig.finality_receipt.signature_hex = hex::encode(sig_bytes);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_sig).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "assinatura Ed25519 adulterada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 7. Rejeição de digest zero (00..00).
    let mut zero_digest = base.clone();
    zero_digest.h5_root = "0".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&zero_digest).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "digest zero deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 8. Adulteração do encadeamento Ring 6.
    let mut tampered_ring6 = base.clone();
    tampered_ring6.ring6_chain[1].prev_hash_blake3 = "b".repeat(64);
    let (code, verdict) = invoke_external_verifier(
        &serde_json::to_string(&tampered_ring6).unwrap(),
        Some(&base.public_key_hex),
    );
    assert_ne!(code, 0, "quebra de cadeia Ring 6 deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    // 9. Rejeição de campo desconhecido e chave JSON duplicada.
    let valid_raw = serde_json::to_string(&base).unwrap();
    let with_unknown = format!("{{\"unknown_field\":1,{}", &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_unknown, Some(&base.public_key_hex));
    assert_ne!(code, 0, "campo desconhecido deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");

    let with_duplicate = format!("{{\"h5_root\":\"{}\",{}", "c".repeat(64), &valid_raw[1..]);
    let (code, verdict) = invoke_external_verifier(&with_duplicate, Some(&base.public_key_hex));
    assert_ne!(code, 0, "chave JSON duplicada deve falhar fechado");
    assert_eq!(verdict["status"], "FAIL_CLOSED");
}

#[tokio::test]
async fn test_containment_gate_rejects_unsigned_or_tampered_photonic_policy_bundle() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let rules = fixture_policy_rules();
    let signer = fixture_policy_signer();
    let act = fixture_act();
    let telemetry = fixture_telemetry();

    // 1. Gate sem policy bundle acoplado deve falhar fechado em authorize_photonic_act.
    let mut unconfigured_gate = ContainmentGate::new(StaticAllowPolicy)
        .with_safety_plane_client(Arc::new(NominalPhotonicSafetyPlaneClient::nominal()))
        .with_photonic_finality_sink(Arc::clone(&sink) as Arc<dyn PhotonicFinalitySink>);
    let err_missing = unconfigured_gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("ContainmentGate sem policy bundle deve falhar fechado");
    assert_eq!(
        err_missing.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 2. SignedPolicyBundle sem assinatura deve ser rejeitado (SignaturePolicy::Required).
    let mut unsigned_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    unsigned_bundle.signature = None;
    let err_unsigned = unconfigured_gate
        .with_photonic_policy_bundle(
            &unsigned_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle fotônico sem assinatura deve ser rejeitado");
    assert_eq!(
        err_unsigned.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 3. Assinatura adulterada (bit flip) deve ser rejeitada.
    let mut tampered_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    tampered_bundle.signature.as_mut().expect("assinado")[0] ^= 0xff;
    let err_tampered = unconfigured_gate
        .with_photonic_policy_bundle(
            &tampered_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle fotônico com assinatura adulterada deve ser rejeitado");
    assert_eq!(
        err_tampered.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 4. Assinante não confiável (rogue signer) deve ser rejeitado.
    let rogue_signer = SigningKey::from_bytes(&[0x99u8; 32]);
    let rogue_bundle = build_signed_photonic_policy_bundle(
        &rogue_signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let err_rogue = unconfigured_gate
        .with_photonic_policy_bundle(
            &rogue_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("bundle assinado por chave não confiável deve ser rejeitado");
    assert_eq!(
        err_rogue.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );

    // 5. Rollback de versão (`version < min_version`) deve ser rejeitado.
    let valid_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 3600,
    );
    let err_rollback = unconfigured_gate
        .with_photonic_policy_bundle(
            &valid_bundle,
            fixture_policy_trust_store(&signer),
            3,
            FIXTURE_NOW_SECS,
        )
        .err()
        .expect("rollback de versão do policy bundle deve ser rejeitado");
    assert_eq!(
        err_rollback.code,
        PhotonicRejectionCode::RejectedStalePolicy
    );

    // 6. Bundle que expira antes do instante de execução (`envelope.now_ns`) deve falhar fechado.
    let expiring_bundle = build_signed_photonic_policy_bundle(
        &signer,
        &rules,
        2,
        1,
        FIXTURE_NOW_SECS - 10,
        FIXTURE_NOW_SECS + 5,
    );
    unconfigured_gate
        .with_photonic_policy_bundle(
            &expiring_bundle,
            fixture_policy_trust_store(&signer),
            1,
            FIXTURE_NOW_SECS,
        )
        .expect("bundle ainda válido no momento da carga");
    let mut future_envelope = envelope.clone();
    future_envelope.now_ns = ((FIXTURE_NOW_SECS + 10) as u64) * 1_000_000_000;
    let mut future_act = act.clone();
    future_act.freshness_ns = future_envelope.now_ns - 50_000_000;
    let err_expired = unconfigured_gate
        .authorize_photonic_act(&future_act, &future_envelope, Some(&telemetry))
        .await
        .expect_err("bundle expirado no instante da autorização deve falhar fechado");
    assert_eq!(err_expired.code, PhotonicRejectionCode::RejectedStalePolicy);

    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_containment_gate_rejects_disallowed_data_class() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let gate = build_gate(Arc::clone(&sink));

    let mut act = fixture_act();
    act.data_class = "raw-unclassified-secrets".into();
    let telemetry = fixture_telemetry();

    let err = gate
        .authorize_photonic_act(&act, &envelope, Some(&telemetry))
        .await
        .expect_err("data_class fora da allowlist deve falhar fechado");
    assert_eq!(err.code, PhotonicRejectionCode::RejectedDataClassNotAllowed);
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_containment_gate_discriminates_ietf_204_205_and_optical_lane_profiles() {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));

    // 1. Policy bundle permitindo apenas IETF-204 e Optical-Lane-Activation rejeita IETF-205.
    let restricted_rules = PhotonicPolicyRules::from_value(serde_json::json!({
        "schema": PHOTONIC_POLICY_SCHEMA,
        "policy_epoch": 12,
        "allowed_tenants": ["tenant-alpha"],
        "allowed_data_classes": ["confidential", "tensor-egress"],
        "power_bound_mw": 400,
        "thermal_bound_c": 85,
        "allowed_ietf_profiles": ["IETF-204", "Optical-Lane-Activation"],
        "max_freshness_secs": 1,
        "revoked_device_ids": []
    }))
    .expect("regras restritas válidas");
    let restricted_gate = build_gate_with_policy_rules(Arc::clone(&sink), &restricted_rules);

    let mut act_205 = fixture_act();
    act_205.ietf_profile = PhotonicIetfProfile::Ietf205OpticalTensorEgress;
    act_205.data_class = "tensor-egress".into();
    let err_205 = restricted_gate
        .authorize_photonic_act(&act_205, &envelope, Some(&fixture_telemetry()))
        .await
        .expect_err("IETF-205 fora da allowlist do policy bundle deve falhar fechado");
    assert_eq!(
        err_205.code,
        PhotonicRejectionCode::RejectedIetfProfileNotAllowed
    );

    // 2. Profile IETF-204 (Wavelength Retune) rejeita wavelength fora da banda óptica padrão (1260..=1625 nm).
    let mut act_204_bad_wl = fixture_act();
    act_204_bad_wl.ietf_profile = PhotonicIetfProfile::Ietf204WavelengthRetune;
    act_204_bad_wl.act_type = OpticalActType::ReconfigureOpticalRoute;
    act_204_bad_wl.wavelength_nm = 532;
    let err_204_wl = restricted_gate
        .authorize_photonic_act(&act_204_bad_wl, &envelope, Some(&fixture_telemetry()))
        .await
        .expect_err("IETF-204 com comprimento de onda fora da banda óptica deve falhar fechado");
    assert_eq!(
        err_204_wl.code,
        PhotonicRejectionCode::RejectedIetfProfileNotAllowed
    );
    assert_eq!(sink.issued_count(), 0);

    // 3. Todos os 3 perfis válidos propagam o perfil real ao PhotonicH5BundleV1 (nunca string estática)
    //    e passam no verificador externo Python scripts/verify_photonic_receipt_v1_h5.py.
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let full_gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    let verifier_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/verify_photonic_receipt_v1_h5.py");

    let cases = [
        (
            PhotonicIetfProfile::Ietf204WavelengthRetune,
            OpticalActType::ReconfigureOpticalRoute,
            "confidential",
            "nonce-ietf-204-001",
            "IETF-204",
        ),
        (
            PhotonicIetfProfile::Ietf205OpticalTensorEgress,
            OpticalActType::ActivateOpticalLink,
            "tensor-egress",
            "nonce-ietf-205-001",
            "IETF-205",
        ),
        (
            PhotonicIetfProfile::OpticalLaneActivation,
            OpticalActType::ActivateOpticalLink,
            "confidential",
            "nonce-optical-lane-001",
            "Optical-Lane-Activation",
        ),
    ];

    for (profile, act_type, data_class, nonce, expected_profile_str) in cases {
        let mut act = fixture_act();
        act.ietf_profile = profile;
        act.act_type = act_type;
        act.data_class = data_class.into();
        act.nonce = nonce.into();

        let governed = full_gate
            .authorize_photonic_act_with_evidence(&act, &envelope)
            .await
            .unwrap_or_else(|e| panic!("perfil {expected_profile_str} válido deve passar: {e}"));
        let bundle = full_gate
            .export_photonic_h5_bundle(&act, &envelope, &governed)
            .expect("exportação de bundle H5 deve ter sucesso com assinador configurado");

        assert_eq!(bundle.profile, expected_profile_str);
        assert_eq!(bundle.descriptor.ietf_profile, profile);
        assert_ne!(bundle.profile, "IETF-204/205/Optical-Lane");

        let bundle_json = serde_json::to_string(&bundle).expect("serializar bundle H5");
        let mut child = Command::new("python3")
            .arg(&verifier_script)
            .arg("--trusted-pubkey-hex")
            .arg(&bundle.public_key_hex)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("invocar verificador H5");
        {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(bundle_json.as_bytes())
                .expect("escrever stdin");
        }
        let output = child.wait_with_output().expect("aguardar verificador H5");
        let verdict: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("veredito JSON válido");
        assert!(
            output.status.success() && verdict["status"] == "PASS",
            "verificador externo H5 deve aprovar perfil {expected_profile_str}: {verdict}"
        );
    }
    assert_eq!(sink.consumed_count(), 3);
}

// ============================================================================
// Testes consumidores do verificador externo independente `photonic-h5-verifier`
// ============================================================================

mod external_rust_h5_verifier_tests {
    use arkhe_core::photonic::h5_bundle;
    use ed25519_dalek::{Signer, SigningKey};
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
        let manifest_path = root.join("verification/crates/photonic-h5-verifier/Cargo.toml");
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

    fn invoke_external_verifier(
        bin: &Path,
        bundle_json: &str,
        pubkey_hex: &str,
    ) -> (i32, H5JsonValue) {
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
        let verifier_manifest_path =
            workspace_root().join("verification/crates/photonic-h5-verifier/Cargo.toml");
        let manifest_raw = std::fs::read_to_string(&verifier_manifest_path).unwrap_or_else(|err| {
            panic!(
                "manifesto do verificador externo ausente em {}: {err}",
                verifier_manifest_path.display()
            )
        });
        assert!(
            !manifest_raw.contains("arkhe-kernel"),
            "verification/crates/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-kernel"
        );
        assert!(
            !manifest_raw.contains("arkhe-core"),
            "verification/crates/photonic-h5-verifier/Cargo.toml não pode depender de arkhe-core"
        );
        assert!(
            !manifest_raw.contains("PhotonicFinalitySink"),
            "verification/crates/photonic-h5-verifier/Cargo.toml não pode referenciar PhotonicFinalitySink"
        );
        for required_dep in ["serde_json", "blake3", "ed25519-dalek"] {
            assert!(
            manifest_raw.contains(required_dep),
            "dependência obrigatória ausente em verification/crates/photonic-h5-verifier/Cargo.toml: {required_dep}"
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
}

/// Mock de streaming gNMI (100 ms) + network tap de I/O para testes fail-closed do Commit 3.
struct MockPhotonicEvidenceProvider {
    gnmi_sample: Mutex<Option<GnmiTelemetrySample>>,
    tamper_tap_route: Mutex<Option<String>>,
    omit_tap_fingerprint: Mutex<bool>,
}

impl MockPhotonicEvidenceProvider {
    fn nominal(envelope: &PhotonicPolicyEnvelope) -> Self {
        Self {
            gnmi_sample: Mutex::new(Some(GnmiTelemetrySample {
                stream_id: "gnmi-stream-cpo-01".into(),
                cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
                sampled_at_ns: envelope.now_ns - 25_000_000, // 25 ms atrás (<= 100 ms)
                pre_fec_ber_e12: 12,
                baseline_ber_e12: 10,
                observation_window_secs: 86_400,
                tfln_bias_drift_mv: 4,
                measured_power_mw: 250,
                measured_temp_c: 64,
                hardware_fingerprint: envelope.expected_fingerprint,
            })),
            tamper_tap_route: Mutex::new(None),
            omit_tap_fingerprint: Mutex::new(false),
        }
    }

    fn disconnect_gnmi(&self) {
        *self.gnmi_sample.lock().unwrap() = None;
    }

    fn set_gnmi_sample(&self, sample: GnmiTelemetrySample) {
        *self.gnmi_sample.lock().unwrap() = Some(sample);
    }

    fn tamper_io_tap_route(&self, rogue_route: impl Into<String>) {
        *self.tamper_tap_route.lock().unwrap() = Some(rogue_route.into());
    }
}

impl PhotonicEvidenceProvider for MockPhotonicEvidenceProvider {
    fn latest_gnmi_sample(
        &self,
        _act: &OpticalCandidateAct,
        _envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError> {
        Ok(self.gnmi_sample.lock().unwrap().clone())
    }

    fn capture_io_fingerprint(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError> {
        if *self.omit_tap_fingerprint.lock().unwrap() {
            return Ok(None);
        }
        let mut fp = OpticalIoFingerprint::reconciled(
            "optical-tap-east-04",
            act,
            envelope,
            receipt,
            envelope.now_ns,
        );
        if let Some(rogue_route) = self.tamper_tap_route.lock().unwrap().clone() {
            fp.route = rogue_route.clone();
            fp.egress_digest = OpticalIoFingerprint::expected_egress_digest(
                &rogue_route,
                &fp.tenant,
                &fp.wavelength_id,
                &fp.switch_port,
            );
        }
        Ok(Some(fp))
    }
}

#[tokio::test]
async fn test_missing_or_stale_gnmi_telemetry_rejected() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );

    // 1. Desligar/interromper o stream gNMI (100 ms) -> REJECTED_TELEMETRY_MISSING e zero handles.
    provider.disconnect_gnmi();
    let act = fixture_act();
    let err_off = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("stream gNMI desligado deve falhar fechado com REJECTED_TELEMETRY_MISSING");
    assert_eq!(
        err_off.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // 2. Amostra gNMI stale (>100 ms) -> REJECTED_TELEMETRY_MISSING e zero handles.
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - GNMI_MAX_AGE_NS - 1, // 100 ms + 1 ns
        pre_fec_ber_e12: 12,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 4,
        measured_power_mw: 250,
        measured_temp_c: 64,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let err_stale = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("amostra gNMI stale (>100 ms) deve falhar fechado");
    assert_eq!(
        err_stale.code,
        PhotonicRejectionCode::RejectedTelemetryMissing
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);
}

#[tokio::test]
async fn test_io_fingerprint_mismatch_rejected_and_valid_reconciled_in_h5() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // 1. Divergência no network tap -> REJECTED_FINGERPRINT_MISMATCH + auditoria gravada em V1/H5.
    provider.tamper_io_tap_route("fabric-rogue:mirror->external-tap");
    let mut act_mismatch = fixture_act();
    act_mismatch.nonce = "nonce-1tbps-tap-mismatch".into();
    let err = gate
        .authorize_photonic_act_with_evidence(&act_mismatch, &envelope)
        .await
        .expect_err("divergência de fingerprint de I/O deve falhar fechado");
    assert_eq!(err.code, PhotonicRejectionCode::RejectedFingerprintMismatch);
    assert_eq!(gate.photonic_evidence_records().len(), 1);
    assert_eq!(
        gate.photonic_evidence_records()[0].envelope.kind,
        "photonic.io_fingerprint.mismatch"
    );

    // 2. Network tap reconciliado -> autorização completa e evidência V1/H5 assinada no MmrLog.
    let clean_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let clean_gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(
            Arc::clone(&clean_provider) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let mut act_ok = fixture_act();
    act_ok.nonce = "nonce-1tbps-tap-reconciled".into();
    let governed = clean_gate
        .authorize_photonic_act_with_evidence(&act_ok, &envelope)
        .await
        .expect("fingerprint de I/O reconciliado deve ser aceito e ancorado em V1/H5");

    assert_eq!(governed.io_fingerprint.route, act_ok.route);
    assert_eq!(governed.io_fingerprint.tenant, act_ok.tenant);
    assert_eq!(
        governed.io_fingerprint.wavelength_id,
        envelope.wavelength_id
    );
    assert_eq!(governed.io_fingerprint.switch_port, envelope.switch_port);
    assert_eq!(
        governed.io_fingerprint.receipt_digest,
        governed.receipt.digest()
    );
    assert_eq!(governed.evidence.envelope.kind, "photonic.finality.v1_h5");
    assert_eq!(governed.evidence.envelope.subject, act_ok.digest());
    assert_ne!(governed.evidence.h5_root, Digest32::ZERO);
    assert_eq!(governed.evidence.public_key_hex.len(), 64);
    assert_eq!(governed.evidence.signature_hex.len(), 128);
    assert_eq!(
        clean_gate.photonic_mmr_root(),
        Some(governed.evidence.mmr_root)
    );
}

#[tokio::test]
async fn test_prefec_ber_tripwire_escalates_to_l2_l3_ring6() {
    let envelope = fixture_envelope();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // 1. Série temporal com pre-FEC BER subindo 12x em 24h (>1 década/dia) -> L2 + REJECTED_LINK_DEGRADATION.
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 120,
        baseline_ber_e12: 10,
        observation_window_secs: 86_400,
        tfln_bias_drift_mv: 3,
        measured_power_mw: 240,
        measured_temp_c: 65,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let act = fixture_act();
    let err_l2 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("PHOT-I12 (>1 década/dia) deve falhar fechado com REJECTED_LINK_DEGRADATION");
    assert_eq!(err_l2.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l2.degradation_tier,
        Some(PhotonicDegradationTier::L2ControlledDegradation)
    );
    let esc_l2 = err_l2
        .ring6_escalation
        .as_deref()
        .expect("PHOT-I12 deve registrar escalonamento L2 em Ring 6");
    assert_eq!(
        esc_l2.act_type,
        OpticalActType::Ring6LinkDegradationEscalation
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // 2. Tendência severa (>= 2 décadas/dia, ex.: 15x em 3h) -> L3 (quarentena do enlace).
    provider.set_gnmi_sample(GnmiTelemetrySample {
        stream_id: "gnmi-stream-cpo-01".into(),
        cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
        sampled_at_ns: envelope.now_ns - 10_000_000,
        pre_fec_ber_e12: 150,
        baseline_ber_e12: 10,
        observation_window_secs: 10_800, // 3 horas -> 14 * 86_400 = 1_209_600 >= 99 * 10_800
        tfln_bias_drift_mv: 3,
        measured_power_mw: 240,
        measured_temp_c: 65,
        hardware_fingerprint: envelope.expected_fingerprint,
    });
    let err_l3 = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err("PHOT-I12 severo deve escalar para L3 (quarentena)");
    assert_eq!(err_l3.code, PhotonicRejectionCode::RejectedLinkDegradation);
    assert_eq!(
        err_l3.degradation_tier,
        Some(PhotonicDegradationTier::L3LinkQuarantine)
    );
    assert_eq!(sink.issued_count(), 0);
    assert_eq!(sink.consumed_count(), 0);

    // Confirmar registro na fila Ring 6 e em V1/H5 (MmrLog) com marcação L2 e L3.
    let escalations = gate.ring6_photonic_escalations();
    assert_eq!(escalations.len(), 2);
    let records = gate.photonic_evidence_records();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].ring6_escalation_tier,
        Some(PhotonicDegradationTier::L2ControlledDegradation)
    );
    assert_eq!(
        records[1].ring6_escalation_tier,
        Some(PhotonicDegradationTier::L3LinkQuarantine)
    );
}

#[tokio::test]
async fn test_external_h5_verifier_rederives_authorization_and_rejects_tampering() {
    use std::process::Stdio;

    // Passo 1: Proposta OpticalCandidateAct ("Ativar link óptico de 1 Tbps")
    let envelope = fixture_envelope();
    let act = fixture_act();
    let expected_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);

    // Passo 2: Gate ActionGate (ContainmentGate + SafetyPlane nominal + stream gNMI 100 ms)
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let gate = build_gate(Arc::clone(&sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));

    // Passos 3..6: Sink PhotonicFinalitySink + ExecutionHandle SINGLE_USE -> FinalityReceipt ->
    // Evidência gNMI (100 ms) + Fingerprint de I/O (network tap) em V1/H5 + Reconciliação Ring 6 (PHOT-I12 e bias drift)
    let governed = gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("walking skeleton completo (passos 1..6) deve ser autorizado e reconciliado em H5");

    assert_eq!(governed.handle.semantics, HandleSemantics::SingleUse);
    assert_eq!(governed.receipt.route_commitment, expected_commitment);
    assert_eq!(governed.evidence.envelope.kind, "photonic.finality.v1_h5");
    assert_eq!(sink.issued_count(), 1);
    assert_eq!(sink.consumed_count(), 1);
    assert!(gate.ring6_photonic_escalations().is_empty());

    // Exportar pacote H5 canônico assinado com Ed25519
    let bundle = gate
        .export_photonic_h5_bundle(&act, &envelope, &governed)
        .expect("exportação do pacote H5 com assinador configurado deve ter sucesso");
    let bundle_json = serde_json::to_string_pretty(&bundle).expect("serializar PhotonicH5BundleV1");

    let verifier_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/verify_photonic_receipt_v1_h5.py");
    assert!(
        verifier_script.is_file(),
        "verificador externo ausente em {}",
        verifier_script.display()
    );

    let run_verifier_with_args =
        |payload: &str, extra_args: &[&str]| -> (bool, serde_json::Value) {
            let mut cmd = Command::new("python3");
            cmd.arg(&verifier_script).arg("-");
            for arg in extra_args {
                cmd.arg(arg);
            }
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("invocar python3 scripts/verify_photonic_receipt_v1_h5.py");
            {
                use std::io::Write as _;
                let stdin = child.stdin.as_mut().expect("stdin do verificador");
                stdin
                    .write_all(payload.as_bytes())
                    .expect("escrever bundle H5 no stdin");
            }
            let output = child.wait_with_output().expect("aguardar verificador H5");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let verdict: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
                panic!(
                    "saída JSON inválida do verificador ({e}): stdout={stdout} stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
            (output.status.success(), verdict)
        };
    let trusted_pubkey_hex = bundle.public_key_hex.clone();
    let run_verifier = |payload: &str| -> (bool, serde_json::Value) {
        run_verifier_with_args(payload, &["--trusted-pubkey-hex", &trusted_pubkey_hex])
    };

    // Passo 7a: Sem âncora externa (--trusted-pubkey-hex / --trusted-pubkey-file) deve falhar fechado
    let (ok_no_anchor, v_no_anchor) = run_verifier_with_args(&bundle_json, &[]);
    assert!(
        !ok_no_anchor && v_no_anchor["status"] == "FAIL_CLOSED",
        "verificador sem âncora externa obrigatória deve falhar fechado: {v_no_anchor}"
    );
    assert!(
        v_no_anchor["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "TRUSTED_PUBKEY_MISSING")),
        "esperado código TRUSTED_PUBKEY_MISSING: {v_no_anchor}"
    );

    // Passo 7a-bis: Invocação real do verificador externo com --trusted-pubkey-hex no caminho válido -> exit 0 + PASS
    let (ok, verdict) = run_verifier(&bundle_json);
    assert!(
        ok,
        "verificador externo deve aprovar o bundle H5 real: {verdict}"
    );
    assert_eq!(verdict["status"], "PASS");
    assert_eq!(verdict["act_digest_hex"], bundle.act_digest_hex);
    assert_eq!(
        verdict["route_commitment_hex"],
        bundle.finality_receipt.route_commitment_hex
    );
    assert_eq!(verdict["h5_root_hex"], bundle.h5_root_hex);

    // Passo 7a-ter: Bundle autoassinado com chave atacante (0x99 * 32) deve ser rejeitado com UNTRUSTED_SIGNER_PUBKEY
    let attacker_sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let attacker_provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));
    let attacker_gate = build_gate(Arc::clone(&attacker_sink))
        .with_photonic_evidence_provider(
            Arc::clone(&attacker_provider) as Arc<dyn PhotonicEvidenceProvider>
        )
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x99u8; 32]));
    let attacker_governed = attacker_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("gate atacante emite bundle autoassinado");
    let attacker_bundle = attacker_gate
        .export_photonic_h5_bundle(&act, &envelope, &attacker_governed)
        .expect("exportação de bundle autoassinado pelo atacante");
    let (ok_attacker, v_attacker) = run_verifier(&serde_json::to_string(&attacker_bundle).unwrap());
    assert!(
        !ok_attacker && v_attacker["status"] == "FAIL_CLOSED",
        "bundle autoassinado por chave atacante deve falhar fechado: {v_attacker}"
    );
    assert!(
        v_attacker["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "UNTRUSTED_SIGNER_PUBKEY")),
        "esperado código UNTRUSTED_SIGNER_PUBKEY: {v_attacker}"
    );

    // Passo 7a-quater: Chave confiável divergente fornecida via --trusted-pubkey-hex deve falhar fechado
    let wrong_pubkey_hex = SigningKey::from_bytes(&[0x11u8; 32])
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let (ok_wrong_pin, v_wrong_pin) =
        run_verifier_with_args(&bundle_json, &["--trusted-pubkey-hex", &wrong_pubkey_hex]);
    assert!(!ok_wrong_pin && v_wrong_pin["status"] == "FAIL_CLOSED");
    assert!(
        v_wrong_pin["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "UNTRUSTED_SIGNER_PUBKEY")),
        "esperado código UNTRUSTED_SIGNER_PUBKEY: {v_wrong_pin}"
    );

    // Passo 7a-quinquies: Expiração descriptor.freshness_ns > gnmi_evidence.observed_at_now_ns
    // e idade acima de MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS devem falhar fechado com FRESHNESS_EXPIRED
    let mut tampered_freshness = bundle.clone();
    tampered_freshness.descriptor.freshness_ns =
        tampered_freshness.gnmi_evidence.observed_at_now_ns + 1;
    let (ok_fresh, v_fresh) = run_verifier(&serde_json::to_string(&tampered_freshness).unwrap());
    assert!(!ok_fresh && v_fresh["status"] == "FAIL_CLOSED");
    assert!(
        v_fresh["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "FRESHNESS_EXPIRED")),
        "esperado código FRESHNESS_EXPIRED para timestamp futuro: {v_fresh}"
    );

    let mut aged_freshness = bundle.clone();
    aged_freshness.descriptor.freshness_ns =
        aged_freshness.gnmi_evidence.observed_at_now_ns - MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS - 1;
    let (ok_aged, v_aged) = run_verifier(&serde_json::to_string(&aged_freshness).unwrap());
    assert!(!ok_aged && v_aged["status"] == "FAIL_CLOSED");
    assert!(
        v_aged["rejection_codes"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|c| c == "FRESHNESS_EXPIRED")),
        "esperado código FRESHNESS_EXPIRED para descriptor.freshness_ns antigo: {v_aged}"
    );

    // Passo 7b: Adulterações obrigatórias devem falhar fechado (exit != 0 + FAIL_CLOSED)
    let mut tampered_wl = bundle.clone();
    tampered_wl.descriptor.wavelength_nm += 1;
    let (ok_wl, v_wl) = run_verifier(&serde_json::to_string(&tampered_wl).unwrap());
    assert!(!ok_wl && v_wl["status"] == "FAIL_CLOSED");

    let mut tampered_epoch = bundle.clone();
    tampered_epoch.descriptor.policy_epoch += 1;
    let (ok_ep, v_ep) = run_verifier(&serde_json::to_string(&tampered_epoch).unwrap());
    assert!(!ok_ep && v_ep["status"] == "FAIL_CLOSED");

    let mut tampered_nonce = bundle.clone();
    tampered_nonce.descriptor.nonce = "nonce-adulterado".into();
    let (ok_n, v_n) = run_verifier(&serde_json::to_string(&tampered_nonce).unwrap());
    assert!(!ok_n && v_n["status"] == "FAIL_CLOSED");

    let mut tampered_rc = bundle.clone();
    tampered_rc.finality_receipt.route_commitment_hex = "f".repeat(64);
    let (ok_rc, v_rc) = run_verifier(&serde_json::to_string(&tampered_rc).unwrap());
    assert!(!ok_rc && v_rc["status"] == "FAIL_CLOSED");

    let mut tampered_fp = bundle.clone();
    tampered_fp.io_fingerprint.route = "fabric-rogue:exfil".into();
    let (ok_fp, v_fp) = run_verifier(&serde_json::to_string(&tampered_fp).unwrap());
    assert!(!ok_fp && v_fp["status"] == "FAIL_CLOSED");

    let mut tampered_gnmi = bundle.clone();
    tampered_gnmi.gnmi_evidence.sampled_at_ns = envelope.now_ns - GNMI_MAX_AGE_NS - 5_000;
    let (ok_gnmi, v_gnmi) = run_verifier(&serde_json::to_string(&tampered_gnmi).unwrap());
    assert!(!ok_gnmi && v_gnmi["status"] == "FAIL_CLOSED");

    let mut tampered_sig = bundle.clone();
    let flipped = if tampered_sig.signature_hex.starts_with('a') {
        'b'
    } else {
        'a'
    };
    tampered_sig
        .signature_hex
        .replace_range(0..1, &flipped.to_string());
    let (ok_sig, v_sig) = run_verifier(&serde_json::to_string(&tampered_sig).unwrap());
    assert!(!ok_sig && v_sig["status"] == "FAIL_CLOSED");
}

#[tokio::test]
async fn test_unconfigured_photonic_evidence_signer_fails_closed() {
    let envelope = fixture_envelope();
    let act = fixture_act();
    let sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let provider = Arc::new(MockPhotonicEvidenceProvider::nominal(&envelope));

    // Gate criado via ContainmentGate::new sem with_photonic_evidence_signer deve falhar fechado.
    let unconfigured_gate =
        build_gate(Arc::clone(&sink)).with_photonic_evidence_provider(
            Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>
        );
    assert!(
        unconfigured_gate
            .photonic_evidence_verifying_key()
            .is_none(),
        "ContainmentGate::new não pode inicializar chave de assinatura hardcoded"
    );
    assert!(
        unconfigured_gate.photonic_verifying_key_hex().is_none(),
        "photonic_verifying_key_hex deve ser None quando o assinador não foi configurado"
    );

    let err_auth = unconfigured_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect_err(
            "authorize_photonic_act_with_evidence sem assinador configurado deve falhar fechado",
        );
    assert_eq!(err_auth.code, PhotonicRejectionCode::RejectedInvalidReceipt);
    assert_eq!(
        sink.issued_count(),
        0,
        "nenhum handle deve ser emitido quando o assinador H5 não está configurado"
    );
    assert_eq!(sink.consumed_count(), 0);
    assert!(
        unconfigured_gate.photonic_evidence_records().is_empty(),
        "nenhum registro V1/H5 deve ser gravado sem assinador configurado"
    );

    // Mesmo com um PhotonicGovernedOutcome válido de outro gate, export_photonic_h5_bundle
    // deve recusar exportar sem assinador configurado.
    let signed_sink = Arc::new(AssertivePhotonicFinalitySink::new(
        envelope.current_policy_epoch,
        envelope.safety_plane_epoch,
        envelope.now_ns,
    ));
    let signed_gate = build_gate(Arc::clone(&signed_sink))
        .with_photonic_evidence_provider(Arc::clone(&provider) as Arc<dyn PhotonicEvidenceProvider>)
        .with_photonic_evidence_signer(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let governed = signed_gate
        .authorize_photonic_act_with_evidence(&act, &envelope)
        .await
        .expect("gate com assinador configurado deve autorizar normalmente");

    let err_export = unconfigured_gate
        .export_photonic_h5_bundle(&act, &envelope, &governed)
        .expect_err("export_photonic_h5_bundle sem assinador configurado deve falhar fechado");
    assert_eq!(
        err_export.code,
        PhotonicRejectionCode::RejectedInvalidReceipt
    );
}

// ============================================================================
// Coletor assíncrono gNMI (100 ms), buffer lock-free e ancoragem MmrLog H5
// ============================================================================
mod collector_finality_tests {
    use arkhe_core::photonic::{
        PhotonicEscalationLevel, PhotonicEvidenceError, PhotonicSnapshotProvider,
        PhotonicTelemetrySnapshot, PhotonicVerificationPolicy, UnavailablePhotonicProvider,
        DEFAULT_GNMI_POLL_INTERVAL_MS, DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
        DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12, PHOTONIC_EVIDENCE_ENVELOPE_KIND,
        PHOTONIC_TRIPWIRE_ENVELOPE_KIND,
    };
    use arkhe_core::Digest32;
    use arkhe_kernel::photonic_evidence::{
        self, PhotonicFinalityRejection, PhotonicFinalityRequest, PhotonicMmrLeafKind,
        PhotonicMmrLog,
    };
    use arkhe_kernel::photonic_telemetry_collector::{
        LockFreePhotonicSnapshotBuffer, PhotonicSnapshotReader, PhotonicTelemetryCollector,
        PhotonicTelemetryCollectorConfig, PhotonicTelemetrySource,
    };
    use async_trait::async_trait;
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    };
    use std::time::Duration;

    fn build_snapshot(
        sequence: u64,
        observed_at_ms: u64,
        pre_fec_ber_e12: u64,
        io_fingerprint: Digest32,
    ) -> PhotonicTelemetrySnapshot {
        PhotonicTelemetrySnapshot {
            sequence,
            port_id_hash: PhotonicTelemetrySnapshot::hash_port_id("cpo-0/eth0"),
            observed_at_ms,
            poll_interval_ms: DEFAULT_GNMI_POLL_INTERVAL_MS,
            tx_power_dbm_milli: -1_150,
            rx_power_dbm_milli: -2_300,
            temperature_mc: 41_200,
            pre_fec_ber_e12,
            io_fingerprint,
        }
    }

    fn build_request(
        subject_tag: &[u8],
        expected_io_fingerprint: Digest32,
        now_ms: u64,
    ) -> PhotonicFinalityRequest {
        PhotonicFinalityRequest {
            subject: Digest32::blake3(b"TEST:PHOTONIC:SUBJECT:v1\0", subject_tag),
            expected_io_fingerprint,
            policy_digest: Some(Digest32::blake3(b"TEST:PHOTONIC:POLICY:v1\0", b"policy-v1")),
            causal_parents: vec![],
            now_ms,
        }
    }

    /// Guardrail 1.1: telemetria gNMI ausente, provedor indisponível ou snapshot obsoleto
    /// devem ser rejeitados fail-closed sem gravar nenhuma folha `PhotonicEvidence` no `MmrLog`.
    #[test]
    fn test_missing_or_stale_gnmi_telemetry_rejected() {
        let mut mmr = PhotonicMmrLog::new();
        let expected_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"frame-nominal-1");

        // 1) Provedor padrão indisponível -> falha fechado sem gravar no MMR.
        let unavailable_sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(
            Arc::new(UnavailablePhotonicProvider),
        );
        let req_missing = build_request(b"tx-missing-provider", expected_io, 10_000);
        let err = unavailable_sink
            .verify_and_record(&req_missing, &mut mmr)
            .expect_err("provedor indisponível deve ser rejeitado fail-closed");
        assert!(matches!(
            err,
            PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::CollectorUnavailable(_))
        ));
        assert_eq!(mmr.leaf_count(), 0);

        // 2) Buffer lock-free vazio (nenhum snapshot gNMI publicado ainda) -> MissingTelemetry.
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
            PhotonicSnapshotReader::new(Arc::clone(&buffer)),
        ));
        let err_empty = sink
            .verify_and_record(&req_missing, &mut mmr)
            .expect_err("buffer lock-free vazio deve falhar fechado com MissingTelemetry");
        assert_eq!(
            err_empty,
            PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::MissingTelemetry)
        );
        assert_eq!(mmr.leaf_count(), 0);

        // 3) Snapshot publicado porém obsoleto (> max_staleness_ms = 250 ms) -> StaleTelemetry.
        let stale_snapshot = build_snapshot(1, 10_000, 1_000_000, expected_io);
        buffer.publish(stale_snapshot);
        let req_stale = build_request(b"tx-stale", expected_io, 10_251);
        let err_stale = sink
            .verify_and_record(&req_stale, &mut mmr)
            .expect_err("snapshot gNMI obsoleto deve ser rejeitado fail-closed");
        assert!(matches!(
            err_stale,
            PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::StaleTelemetry {
                observed_at_ms: 10_000,
                now_ms: 10_251,
                age_ms: 251,
                max_staleness_ms: 250,
            })
        ));
        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
        assert_eq!(mmr.leaf_count(), 0);
        assert_eq!(
            sink.metrics()
                .gnmi_telemetry_rejected
                .load(Ordering::Relaxed),
            2
        );
    }

    /// Guardrail 1.2: divergência de fingerprint de I/O via network tap é rejeitada fail-closed
    /// sem contaminar o `MmrLog`, enquanto um snapshot válido é reconciliado e ancorado em H5 (`MmrLog`).
    #[test]
    fn test_io_fingerprint_mismatch_rejected_and_valid_reconciled_in_h5() {
        let mut mmr = PhotonicMmrLog::new();
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
            PhotonicSnapshotReader::new(Arc::clone(&buffer)),
        ));

        let observed_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-observed");
        let mismatched_expected_io = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-tampered");

        let snap = build_snapshot(7, 20_000, 5_000_000, observed_io);
        buffer.publish(snap);

        // Divergência de fingerprint -> rejeitada fail-closed, nenhuma folha inserida no H5.
        let bad_req = build_request(b"tx-io-mismatch", mismatched_expected_io, 20_050);
        let err = sink
            .verify_and_record(&bad_req, &mut mmr)
            .expect_err("fingerprint divergente deve ser rejeitado fail-closed");
        assert_eq!(
            err,
            PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::IoFingerprintMismatch {
                expected: mismatched_expected_io,
                observed: observed_io,
            })
        );
        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
        assert_eq!(
            sink.metrics()
                .io_fingerprint_mismatches
                .load(Ordering::Relaxed),
            1
        );

        // Fingerprint reconciliado -> gravado no MmrLog (H5) com EvidenceEnvelope e prova MMR válida.
        let valid_req = build_request(b"tx-io-valid", observed_io, 20_080);
        let reconciled = sink
            .verify_and_record(&valid_req, &mut mmr)
            .expect("fingerprint reconciliado deve ser aceito e gravado em H5");

        assert_eq!(reconciled.envelope.kind, PHOTONIC_EVIDENCE_ENVELOPE_KIND);
        assert_eq!(reconciled.envelope.subject, valid_req.subject);
        assert_eq!(reconciled.snapshot, snap);
        assert_eq!(reconciled.mmr_leaf_index, 0);
        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);
        assert_eq!(
            mmr.leaf_index_for_record(&reconciled.envelope.record_hash.0),
            Some(0)
        );
        let proof = mmr
            .prove(reconciled.mmr_leaf_index)
            .expect("prova MMR de inclusão em H5 deve existir");
        assert_eq!(proof.leaf_index, 0);

        // Reenvio idempotente do mesmo envelope retorna o mesmo índice de folha sem duplicar no MMR.
        let reconciled_again = sink
            .verify_and_record(&valid_req, &mut mmr)
            .expect("reconciliação idempotente deve reutilizar índice de folha existente");
        assert_eq!(reconciled_again.mmr_leaf_index, reconciled.mmr_leaf_index);
        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);
        assert!(sink.metrics().gnmi_telemetry_coverage_ratio() > 0.0);
        assert!(sink.metrics().io_fingerprint_reconciled_ratio() > 0.0);
    }

    /// Guardrail 1.3: tripwire `pre-FEC BER` (`PHOT-I12`) bloqueia a finalização nominal e escala
    /// deterministicamente para `L2` (degradação) e `L2`/`L3`/`Ring6` (quarentena crítica),
    /// registrando o evento de escalonamento no `MmrLog` (V1/H5).
    #[test]
    fn test_prefec_ber_tripwire_escalates_to_l2_l3_ring6() {
        let mut mmr = PhotonicMmrLog::new();
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let policy = PhotonicVerificationPolicy::default();
        let sink = photonic_evidence::PhotonicFinalitySink::new(
            Arc::new(PhotonicSnapshotReader::new(Arc::clone(&buffer))),
            policy,
        )
        .expect("política padrão deve ser válida");

        let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-stream-ber");

        // 1) Degradação acima do limiar L2 (1e-4) -> escala para L2 e grava folha de tripwire no MMR.
        let l2_snap = build_snapshot(10, 30_000, DEFAULT_PREFEC_BER_L2_THRESHOLD_E12 + 5, io_fp);
        buffer.publish(l2_snap);
        let req_l2 = build_request(b"tx-ber-l2", io_fp, 30_020);
        let rej_l2 = sink
            .verify_and_record(&req_l2, &mut mmr)
            .expect_err("pre-FEC BER >= limiar L2 deve bloquear finalização e escalar para L2");
        match rej_l2 {
            PhotonicFinalityRejection::TripwireEscalated(rec) => {
                assert_eq!(rec.level, PhotonicEscalationLevel::L2Degraded);
                assert_eq!(rec.escalation_targets, &["L2"]);
                assert_eq!(rec.envelope.kind, PHOTONIC_TRIPWIRE_ENVELOPE_KIND);
                assert_eq!(rec.mmr_leaf_index, 0);
            }
            other => panic!("esperado TripwireEscalated(L2Degraded), obtido: {other:?}"),
        }

        // 2) Violação crítica acima do limiar L3/Ring6 (1e-3) -> escala para L2, L3 e Ring6.
        let l3_snap = build_snapshot(
            11,
            30_100,
            DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12 + 42,
            io_fp,
        );
        buffer.publish(l3_snap);
        let req_l3 = build_request(b"tx-ber-l3-ring6", io_fp, 30_120);
        let rej_l3 = sink
            .verify_and_record(&req_l3, &mut mmr)
            .expect_err("pre-FEC BER >= limiar crítico deve escalar para L2/L3/Ring6");
        match rej_l3 {
            PhotonicFinalityRejection::TripwireEscalated(rec) => {
                assert_eq!(rec.level, PhotonicEscalationLevel::L3Ring6Quarantine);
                assert_eq!(rec.escalation_targets, &["L2", "L3", "Ring6"]);
                assert_eq!(rec.envelope.kind, PHOTONIC_TRIPWIRE_ENVELOPE_KIND);
                assert_eq!(rec.mmr_leaf_index, 1);
                let proof = mmr
                    .prove(rec.mmr_leaf_index)
                    .expect("escalonamento Ring6 deve ter prova de inclusão no MmrLog");
                assert_eq!(proof.leaf_index, 1);
            }
            other => panic!("esperado TripwireEscalated(L3Ring6Quarantine), obtido: {other:?}"),
        }

        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 0);
        assert_eq!(
            mmr.count_kind(PhotonicMmrLeafKind::PhotonicTripwireEscalation),
            2
        );
        assert_eq!(
            sink.metrics()
                .prefec_ber_escalations
                .load(Ordering::Relaxed),
            2
        );
    }

    struct MockGnmiSource {
        seq: AtomicU64,
        fail_next: AtomicBool,
        io_fingerprint: Digest32,
    }

    #[async_trait]
    impl PhotonicTelemetrySource for MockGnmiSource {
        async fn sample(&self) -> Result<PhotonicTelemetrySnapshot, String> {
            if self.fail_next.load(Ordering::Acquire) {
                return Err("timeout na subscrição gNMI".into());
            }
            let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(build_snapshot(
                seq,
                50_000 + seq * 100,
                2_000_000,
                self.io_fingerprint,
            ))
        }
    }

    /// Verifica o coletor assíncrono desacoplado publicando snapshots no buffer lock-free
    /// e a transição fail-closed quando a fonte gNMI falha.
    #[tokio::test]
    async fn test_async_gnmi_collector_publishes_lock_free_and_fails_closed_on_source_error() {
        let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-async-stream");
        let source = Arc::new(MockGnmiSource {
            seq: AtomicU64::new(0),
            fail_next: AtomicBool::new(false),
            io_fingerprint: io_fp,
        });

        let collector = PhotonicTelemetryCollector::start(
            source.clone(),
            PhotonicTelemetryCollectorConfig {
                poll_interval: Duration::from_millis(10),
                fail_closed_on_source_error: true,
            },
        );
        let reader = collector.reader();
        let sink =
            photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(reader.clone()));
        let mut mmr = PhotonicMmrLog::new();

        tokio::time::timeout(Duration::from_secs(2), async {
            while collector
                .telemetry()
                .published_snapshots
                .load(Ordering::Relaxed)
                < 2
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("coletor assíncrono deve publicar snapshots no buffer lock-free");

        let latest = PhotonicSnapshotProvider::latest_snapshot(&reader)
            .expect("leitura lock-free deve ter sucesso")
            .expect("snapshot deve estar presente");
        let req = build_request(b"tx-async-valid", io_fp, latest.observed_at_ms + 20);
        let reconciled = sink
            .verify_and_record(&req, &mut mmr)
            .expect("snapshot do coletor assíncrono deve reconciliar em H5");
        assert_eq!(reconciled.mmr_leaf_index, 0);
        assert_eq!(mmr.count_kind(PhotonicMmrLeafKind::PhotonicEvidence), 1);

        source.fail_next.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(2), async {
            while collector.telemetry().source_errors.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("coletor deve registrar erro da fonte gNMI");

        let req_after_err = build_request(b"tx-after-err", io_fp, latest.observed_at_ms + 40);
        let err = sink
            .verify_and_record(&req_after_err, &mut mmr)
            .expect_err("falha na fonte gNMI deve colocar o sink em modo fail-closed");
        assert!(matches!(
            err,
            PhotonicFinalityRejection::Evidence(PhotonicEvidenceError::CollectorUnavailable(_))
        ));

        collector.shutdown().await;
    }

    /// Quando `sqlite-activation` está habilitada, valida a ancoragem direta no `governed_execution::MmrLog`.
    #[cfg(feature = "sqlite-activation")]
    #[test]
    fn test_photonic_finality_records_directly_into_governed_mmr_log() {
        use arkhe_kernel::governed_execution::{MmrLeafKind, MmrLog};

        let mut mmr = MmrLog::new();
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let sink = photonic_evidence::PhotonicFinalitySink::with_default_policy(Arc::new(
            PhotonicSnapshotReader::new(Arc::clone(&buffer)),
        ));
        let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-governed-h5");
        buffer.publish(build_snapshot(42, 90_000, 1_500_000, io_fp));

        let req = build_request(b"tx-governed-mmr", io_fp, 90_010);
        let reconciled = sink.verify_and_record(&req, &mut mmr).expect(
            "evidência fotônica deve ser gravada diretamente no governed_execution::MmrLog",
        );
        assert_eq!(reconciled.mmr_leaf_index, 0);
        assert_eq!(mmr.count_kind(MmrLeafKind::PhotonicEvidence), 1);
    }
}
