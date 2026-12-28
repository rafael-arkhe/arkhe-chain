use arkhe_observability::{
    health_probe_span, record_acal_snapshot_with_replication, render_metrics, AcalMetricSnapshot,
    AcalTauDecisionStatus, ReplicationContext, HEALTH_PROBE_SPAN_NAME,
    REPLICATION_EXECUTION_SEED_ATTR, REPLICATION_HARNESS_DIGEST_ATTR,
    REPLICATION_MODEL_VERSION_ATTR,
};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

#[derive(Debug, Clone, PartialEq, Eq)]
enum CapturedValue {
    Str(String),
    U64(u64),
    Other(String),
}

#[derive(Debug, Clone)]
struct CapturedSpan {
    name: String,
    fields: BTreeMap<String, CapturedValue>,
}

struct FieldRecorder {
    fields: BTreeMap<String, CapturedValue>,
}

impl FieldRecorder {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }
}

impl Visit for FieldRecorder {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), CapturedValue::U64(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.insert(
            field.name().to_string(),
            CapturedValue::Str(value.to_string()),
        );
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields.insert(
            field.name().to_string(),
            CapturedValue::Other(format!("{value:?}")),
        );
    }
}

#[derive(Default)]
struct CaptureSubscriber {
    next_id: AtomicU64,
    spans: Arc<Mutex<Vec<CapturedSpan>>>,
}

impl CaptureSubscriber {
    fn new() -> (Self, Arc<Mutex<Vec<CapturedSpan>>>) {
        let spans = Arc::new(Mutex::new(Vec::new()));
        let subscriber = Self {
            next_id: AtomicU64::new(1),
            spans: Arc::clone(&spans),
        };
        (subscriber, spans)
    }
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut recorder = FieldRecorder::new();
        span.record(&mut recorder);
        self.spans
            .lock()
            .expect("lock de spans capturados")
            .push(CapturedSpan {
                name: span.metadata().name().to_string(),
                fields: recorder.fields,
            });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[test]
fn span_includes_harness_model_and_seed_digests() {
    let harness_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let model_version = "arkhe-acal-v2.4.1-rc3";
    let execution_seed: u64 = 0x5eed_cafe_1234_5678;

    let ctx = ReplicationContext::new(harness_digest, model_version, execution_seed)
        .expect("ReplicationContext válido deve ser aceito");

    let (subscriber, captured_spans) = CaptureSubscriber::new();
    tracing::subscriber::with_default(subscriber, || {
        let span = health_probe_span("arkhe-runtime", "liveness", &ctx)
            .expect("health_probe_span deve aceitar ReplicationContext válido");
        let _guard = span.enter();

        let snapshot = AcalMetricSnapshot {
            calibration_error: 0.08,
            metacognitive_noise: 0.12,
            schema_active: true,
            process_model_active: true,
            broadcast_active: true,
            metacognition_active: true,
            tau_status: Some(AcalTauDecisionStatus::Derivado),
        };
        record_acal_snapshot_with_replication("arkhe-runtime-repl-test", &snapshot, &ctx)
            .expect("record_acal_snapshot_with_replication deve registrar span e métricas");
    });

    let spans = captured_spans.lock().expect("lock de spans");
    assert_eq!(
        spans.len(),
        2,
        "esperava exatamente 2 spans de saúde capturados"
    );

    for (idx, span) in spans.iter().enumerate() {
        assert_eq!(
            span.name, HEALTH_PROBE_SPAN_NAME,
            "span[{idx}] deve usar o nome canônico `{HEALTH_PROBE_SPAN_NAME}`"
        );
        assert_eq!(
            span.fields.get(REPLICATION_HARNESS_DIGEST_ATTR),
            Some(&CapturedValue::Str(harness_digest.to_string())),
            "span[{idx}] deve anexar `{REPLICATION_HARNESS_DIGEST_ATTR}` exato"
        );
        assert_eq!(
            span.fields.get(REPLICATION_MODEL_VERSION_ATTR),
            Some(&CapturedValue::Str(model_version.to_string())),
            "span[{idx}] deve anexar `{REPLICATION_MODEL_VERSION_ATTR}` exato"
        );
        assert_eq!(
            span.fields.get(REPLICATION_EXECUTION_SEED_ATTR),
            Some(&CapturedValue::U64(execution_seed)),
            "span[{idx}] deve anexar `{REPLICATION_EXECUTION_SEED_ATTR}` exato"
        );
    }

    // Garante baixa cardinalidade em Prometheus: nenhum campo de replicação vaza para `/metrics`.
    let metrics_text = render_metrics();
    assert!(
        !metrics_text.contains(harness_digest),
        "métricas Prometheus não podem expor harness_digest de alta cardinalidade"
    );
    assert!(
        !metrics_text.contains(model_version),
        "métricas Prometheus não podem expor model_version de alta cardinalidade"
    );
}

#[test]
fn rejects_invalid_replication_context_fail_closed() {
    let valid_digest = "a".repeat(64);

    // Digest vazio.
    assert!(ReplicationContext::new("", "v1.0.0", 7).is_err());
    // Digest com tamanho incorreto (63 e 65 caracteres).
    assert!(ReplicationContext::new("a".repeat(63), "v1.0.0", 7).is_err());
    assert!(ReplicationContext::new("a".repeat(65), "v1.0.0", 7).is_err());
    // Digest com caractere fora de hexadecimal.
    assert!(ReplicationContext::new(format!("{}g", "a".repeat(63)), "v1.0.0", 7).is_err());
    // Digest com prefixo não-hex.
    assert!(ReplicationContext::new(format!("sha256:{}", "a".repeat(57)), "v1.0.0", 7).is_err());

    // Versão de modelo vazia, apenas espaços ou com caractere de controle.
    assert!(ReplicationContext::new(&valid_digest, "", 7).is_err());
    assert!(ReplicationContext::new(&valid_digest, "   \t ", 7).is_err());
    assert!(ReplicationContext::new(&valid_digest, "v1.0.0\ninjected", 7).is_err());

    // Mesmo se construído via literal de struct, health_probe_span deve falhar fechado.
    let forged = ReplicationContext {
        harness_digest: "not-a-sha256".to_string(),
        model_version: "v1.0.0".to_string(),
        execution_seed: 99,
    };
    assert!(health_probe_span("arkhe-runtime", "readiness", &forged).is_err());
}

#[test]
fn pol_g1_snapshot_rejects_unlisted_region_or_out_of_range_bps() {
    use arkhe_observability::{
        compute_pol_g1_hhi_bps, record_pol_g1_snapshot, PolG1MetricSnapshot, PolG1ValidationError,
        POL_G1_HHI_BPS_METRIC, POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC,
        POL_G1_TOP_SHARE_BPS_METRIC,
    };

    let valid = PolG1MetricSnapshot {
        region: "BR".to_string(),
        sector: "CNAE-6201".to_string(),
        market_hhi_bps: compute_pol_g1_hhi_bps(&[5_000, 3_000, 2_000])
            .expect("HHI de mercado deve calcular em inteiros bps"),
        compute_hhi_bps: compute_pol_g1_hhi_bps(&[7_000, 3_000])
            .expect("HHI de compute deve calcular em inteiros bps"),
        data_hhi_bps: compute_pol_g1_hhi_bps(&[4_000, 4_000, 2_000])
            .expect("HHI de dados deve calcular em inteiros bps"),
        bargaining_power_hhi_bps: compute_pol_g1_hhi_bps(&[6_000, 4_000])
            .expect("HHI de poder de barganha deve calcular em inteiros bps"),
        market_top_share_bps: 5_000,
        compute_top_share_bps: 7_000,
        data_top_share_bps: 4_000,
        bargaining_power_top_share_bps: 6_000,
    };

    record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &valid)
        .expect("snapshot POL-G1 com região/setor na allowlist e bps válidos deve ser aceito");

    // Região fora da allowlist deve falhar fechado e nunca vazar para rótulos Prometheus.
    let mut unlisted_region = valid.clone();
    unlisted_region.region = "tenant-secret-region-999".to_string();
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &unlisted_region),
        Err(PolG1ValidationError::UnlistedRegion {
            region: "tenant-secret-region-999".to_string(),
        })
    );

    // Setor fora da allowlist deve falhar fechado e nunca vazar para rótulos Prometheus.
    let mut unlisted_sector = valid.clone();
    unlisted_sector.sector = "unlisted-sector-xyz".to_string();
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &unlisted_sector),
        Err(PolG1ValidationError::UnlistedSector {
            sector: "unlisted-sector-xyz".to_string(),
        })
    );

    // Participação fantasma com 0 bps deve falhar fechado em compute_pol_g1_hhi_bps.
    assert_eq!(
        compute_pol_g1_hhi_bps(&[10_000, 0]),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "shares_bps",
            value: 0,
        })
    );

    // Valor em bps igual a 0 ou acima de 10_000 deve falhar fechado.
    let mut zero_hhi = valid.clone();
    zero_hhi.compute_hhi_bps = 0;
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &zero_hhi),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "compute_hhi_bps",
            value: 0,
        })
    );

    let mut zero_top_share = valid.clone();
    zero_top_share.bargaining_power_top_share_bps = 0;
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &zero_top_share),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "bargaining_power_top_share_bps",
            value: 0,
        })
    );

    let mut out_of_range_hhi = valid.clone();
    out_of_range_hhi.compute_hhi_bps = 10_001;
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &out_of_range_hhi),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "compute_hhi_bps",
            value: 10_001,
        })
    );

    let mut out_of_range_top_share = valid.clone();
    out_of_range_top_share.bargaining_power_top_share_bps = 10_001;
    assert_eq!(
        record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &out_of_range_top_share),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "bargaining_power_top_share_bps",
            value: 10_001,
        })
    );

    // Códigos não segmentados ("global", "na") e slugs livres ("ai_foundation") devem falhar fechado.
    for forbidden_region in ["global", "GLOBAL", "na", "NA", "001", "br"] {
        let mut bad = valid.clone();
        bad.region = forbidden_region.to_string();
        assert_eq!(
            record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &bad),
            Err(PolG1ValidationError::UnlistedRegion {
                region: forbidden_region.to_string(),
            })
        );
    }
    for forbidden_sector in ["ai_foundation", "cloud_compute", "global", "na"] {
        let mut bad = valid.clone();
        bad.sector = forbidden_sector.to_string();
        assert_eq!(
            record_pol_g1_snapshot("arkhe-pol-g1-test-svc", &bad),
            Err(PolG1ValidationError::UnlistedSector {
                sector: forbidden_sector.to_string(),
            })
        );
    }

    let metrics_text = render_metrics();
    assert!(metrics_text.contains(POL_G1_HHI_BPS_METRIC));
    assert!(metrics_text.contains(POL_G1_TOP_SHARE_BPS_METRIC));
    assert!(metrics_text.contains(POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC));
    assert!(metrics_text.contains("region=\"BR\""));
    assert!(metrics_text.contains("sector=\"CNAE-6201\""));
    assert!(
        !metrics_text.contains("tenant-secret-region-999"),
        "região rejeitada não pode vazar para métricas Prometheus"
    );
    assert!(
        !metrics_text.contains("unlisted-sector-xyz"),
        "setor rejeitado não pode vazar para métricas Prometheus"
    );
}

#[test]
fn pol_g1_rejects_zero_bps_share_and_zero_snapshot_metrics() {
    use arkhe_observability::{
        compute_pol_g1_hhi_bps, record_pol_g1_snapshot, PolG1MetricSnapshot, PolG1ValidationError,
        POL_G1_HHI_BPS_METRIC, POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC,
        POL_G1_TOP_SHARE_BPS_METRIC,
    };

    // Participação zerada (0 bps) deve falhar fechado em compute_pol_g1_hhi_bps.
    assert_eq!(
        compute_pol_g1_hhi_bps(&[10_000, 0]),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "shares_bps",
            value: 0,
        })
    );

    let base_valid = PolG1MetricSnapshot {
        region: "BR".to_string(),
        sector: "CNAE-6201".to_string(),
        market_hhi_bps: 3_800,
        compute_hhi_bps: 5_800,
        data_hhi_bps: 3_600,
        bargaining_power_hhi_bps: 5_200,
        market_top_share_bps: 5_000,
        compute_top_share_bps: 7_000,
        data_top_share_bps: 4_000,
        bargaining_power_top_share_bps: 6_000,
    };

    let service = "arkhe-pol-g1-zero-bps-svc";

    let mut zero_hhi_snapshot = base_valid.clone();
    zero_hhi_snapshot.market_hhi_bps = 0;
    assert_eq!(
        record_pol_g1_snapshot(service, &zero_hhi_snapshot),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "market_hhi_bps",
            value: 0,
        })
    );

    let mut zero_top_share_snapshot = base_valid;
    zero_top_share_snapshot.compute_top_share_bps = 0;
    assert_eq!(
        record_pol_g1_snapshot(service, &zero_top_share_snapshot),
        Err(PolG1ValidationError::OutOfRangeBps {
            field: "compute_top_share_bps",
            value: 0,
        })
    );

    let metrics_text = render_metrics();
    let rejection_line = metrics_text
        .lines()
        .find(|line| {
            line.starts_with(POL_G1_SNAPSHOT_REJECTIONS_TOTAL_METRIC)
                && line.contains(&format!("service=\"{service}\""))
                && line.contains("reason=\"out_of_range_bps\"")
        })
        .expect("rejeições por 0 bps devem incrementar arkhe_pol_g1_snapshot_rejections_total com reason=\"out_of_range_bps\"");
    let rejection_count: u64 = rejection_line
        .split_whitespace()
        .last()
        .expect("linha Prometheus deve conter valor numérico")
        .parse()
        .expect("contador de rejeições deve ser inteiro");
    assert!(
        rejection_count >= 2,
        "esperava ao menos 2 rejeições por 0 bps, obtido {rejection_count}"
    );

    // Nenhuma série zerada de HHI ou top_share pode ser emitida para o serviço rejeitado.
    assert!(
        !metrics_text.lines().any(|line| {
            (line.starts_with(POL_G1_HHI_BPS_METRIC)
                || line.starts_with(POL_G1_TOP_SHARE_BPS_METRIC))
                && line.contains(&format!("service=\"{service}\""))
        }),
        "snapshots rejeitados com 0 bps não podem emitir séries no Prometheus"
    );
}
