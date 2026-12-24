//! Testes de integração e consumidor fail-closed para o coletor assíncrono gNMI (100 ms),
//! buffer de leitura lock-free, `PhotonicFinalitySink` e ancoragem V1/H5 em `MmrLog`.

use arkhe_core::photonic::{
    PhotonicEscalationLevel, PhotonicEvidenceError, PhotonicTelemetrySnapshot,
    PhotonicVerificationPolicy, UnavailablePhotonicProvider, DEFAULT_GNMI_POLL_INTERVAL_MS,
    DEFAULT_PREFEC_BER_L2_THRESHOLD_E12, DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
    PHOTONIC_EVIDENCE_ENVELOPE_KIND, PHOTONIC_TRIPWIRE_ENVELOPE_KIND,
};
use arkhe_core::Digest32;
use arkhe_kernel::photonic_evidence::{
    PhotonicFinalityRejection, PhotonicFinalityRequest, PhotonicFinalitySink, PhotonicMmrLeafKind,
    PhotonicMmrLog,
};
use arkhe_kernel::photonic_telemetry_collector::{
    LockFreePhotonicSnapshotBuffer, PhotonicSnapshotReader, PhotonicTelemetryCollector,
    PhotonicTelemetryCollectorConfig, PhotonicTelemetrySource,
};
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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
    let unavailable_sink =
        PhotonicFinalitySink::with_default_policy(Arc::new(UnavailablePhotonicProvider));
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
    let sink = PhotonicFinalitySink::with_default_policy(Arc::new(PhotonicSnapshotReader::new(
        Arc::clone(&buffer),
    )));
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
    let sink = PhotonicFinalitySink::with_default_policy(Arc::new(PhotonicSnapshotReader::new(
        Arc::clone(&buffer),
    )));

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
    let sink = PhotonicFinalitySink::new(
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
    let sink = PhotonicFinalitySink::with_default_policy(Arc::new(reader.clone()));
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

    let latest = arkhe_core::photonic::PhotonicEvidenceProvider::latest_snapshot(&reader)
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
    let sink = PhotonicFinalitySink::with_default_policy(Arc::new(PhotonicSnapshotReader::new(
        Arc::clone(&buffer),
    )));
    let io_fp = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"tap-governed-h5");
    buffer.publish(build_snapshot(42, 90_000, 1_500_000, io_fp));

    let req = build_request(b"tx-governed-mmr", io_fp, 90_010);
    let reconciled = sink
        .verify_and_record(&req, &mut mmr)
        .expect("evidência fotônica deve ser gravada diretamente no governed_execution::MmrLog");
    assert_eq!(reconciled.mmr_leaf_index, 0);
    assert_eq!(mmr.count_kind(MmrLeafKind::PhotonicEvidence), 1);
}
