//! Testes consumidores/integração fail-closed para a camada de evidência fotônica
//! (telemetria gNMI 100 ms, reconciliação de fingerprint óptico V1/H5 e tripwire
//! `pre-FEC BER` com escalonamento `L2`/`L3` em Ring 6).

use arkhe_core::photonic::{
    GnmiTelemetrySample, OpticalIoFingerprint, PhotonicEvidenceProvider, Ring6EscalationLevel,
    PHOTONIC_FINALITY_EVIDENCE_KIND, PHOTONIC_RING6_ESCALATION_KIND, REJECTED_FINGERPRINT_MISMATCH,
    REJECTED_LINK_DEGRADATION, REJECTED_TELEMETRY_MISSING,
};
use arkhe_core::Digest32;
use arkhe_kernel::photonic_evidence::{
    InMemoryRing6EscalationSink, MmrEvidenceCommitter, PhotonicFinalityRequest,
    PhotonicFinalitySink,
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
    let sink = PhotonicFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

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
    let sink = PhotonicFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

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
    let sink = PhotonicFinalitySink::new(provider.clone(), committer.clone(), ring6.clone());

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
    let sink = PhotonicFinalitySink::new(provider, committer, ring6);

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
