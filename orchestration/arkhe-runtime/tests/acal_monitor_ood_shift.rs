//! Teste de integração consumidor para telemetria estruturada de shift OOD
//! com rebaixamento automático fail-closed para `HOLD` no `AcalMonitorService`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use arkhe_observability::{
    render_metrics, ACAL_OOD_DISTANCE_METRIC, ACAL_OOD_HOLD_TOTAL_METRIC, ACAL_OTLP_METER_NAME,
};
use arkhe_runtime::acal_monitor::{
    AcalMonitorService, RegimeShiftState, ACAL_RUNTIME_SERVICE_NAME,
};
use opentelemetry::global;
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

#[derive(Debug, Clone)]
struct CapturedTracingEvent {
    level: Level,
    fields: BTreeMap<String, String>,
}

struct FieldCollector {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .insert(field.name().to_string(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), value.to_string());
    }
}

struct CapturingSubscriber {
    events: Arc<Mutex<Vec<CapturedTracingEvent>>>,
}

impl Subscriber for CapturingSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        event.record(&mut collector);
        let captured = CapturedTracingEvent {
            level: *event.metadata().level(),
            fields: collector.fields,
        };
        self.events
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(captured);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn prometheus_sample_value(
    metrics_text: &str,
    metric_name: &str,
    required_labels: &[(&str, &str)],
) -> Option<f64> {
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix(metric_name) else {
            continue;
        };
        if let Some(after_brace) = rest.strip_prefix('{') {
            let Some((labels_str, value_part)) = after_brace.split_once('}') else {
                continue;
            };
            let matched_all = required_labels.iter().all(|(k, v)| {
                let needle = format!("{k}=\"{v}\"");
                labels_str.split(',').any(|pair| pair.trim() == needle)
            });
            if matched_all {
                if let Some(val_token) = value_part.split_whitespace().next() {
                    if let Ok(parsed) = val_token.parse::<f64>() {
                        return Some(parsed);
                    }
                }
            }
        }
    }
    None
}

#[test]
fn emits_ood_shift_event_and_transitions_to_hold() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter.clone())
        .build();
    global::set_meter_provider(provider.clone());

    let captured_events = Arc::new(Mutex::new(Vec::new()));
    let subscriber = CapturingSubscriber {
        events: Arc::clone(&captured_events),
    };

    let service = AcalMonitorService::new().with_ood_hysteresis_ratio(0.80);

    tracing::subscriber::with_default(subscriber, || {
        // 1. Regime nominal abaixo do limiar de histerese (0.80 * 0.50 = 0.40).
        let nominal = service.evaluate_ood_regime(0.20, 0.50);
        assert_eq!(nominal.state, RegimeShiftState::Nominal);
        assert_eq!(nominal.distribution_distance, 0.20);
        assert_eq!(nominal.threshold, 0.50);
        assert_eq!(nominal.hold_triggered_at_ms, None);
        assert_eq!(nominal.recovery_duration_ms, None);

        // 2. Banda de advertência (0.40 < 0.45 <= 0.50) sem disparar HOLD.
        let warning = service.evaluate_ood_regime(0.45, 0.50);
        assert_eq!(warning.state, RegimeShiftState::DriftWarning);
        assert_eq!(warning.hold_triggered_at_ms, None);
        assert_eq!(warning.recovery_duration_ms, None);

        // 3. Cruzamento do limiar OOD (0.75 > 0.50) -> transição Nominal/DriftWarning -> HoldOod.
        let hold = service.evaluate_ood_regime(0.75, 0.50);
        assert_eq!(hold.state, RegimeShiftState::HoldOod);
        assert_eq!(hold.distribution_distance, 0.75);
        assert_eq!(hold.threshold, 0.50);
        let hold_started_ms = hold
            .hold_triggered_at_ms
            .expect("HoldOod deve registrar hold_triggered_at_ms via monotonic_ms()");
        assert_eq!(hold.recovery_duration_ms, None);

        let snap_hold = service.snapshot();
        assert_eq!(
            snap_hold.last_tau_label.as_deref(),
            Some("HOLD"),
            "snapshot ACAL deve forçar tau_status para HOLD ao cruzar limiar OOD"
        );
        assert_eq!(snap_hold.regime_shift, Some(hold.clone()));
        assert!(
            service.is_epistemically_healthy().is_err(),
            "monitor em HoldOod deve falhar em modo fail-closed em is_epistemically_healthy()"
        );

        // 4. Histerese: distância 0.45 (< threshold 0.50, porém > 0.40) mantém HoldOod.
        let still_hold = service.evaluate_ood_regime(0.45, 0.50);
        assert_eq!(still_hold.state, RegimeShiftState::HoldOod);
        assert_eq!(still_hold.hold_triggered_at_ms, Some(hold_started_ms));
        assert_eq!(still_hold.recovery_duration_ms, None);
        assert_eq!(service.snapshot().last_tau_label.as_deref(), Some("HOLD"));

        // 5. Recuperação autônoma abaixo do limiar de histerese (0.30 <= 0.40).
        thread::sleep(Duration::from_millis(5));
        let recovered = service.evaluate_ood_regime(0.30, 0.50);
        assert_eq!(recovered.state, RegimeShiftState::Nominal);
        assert_eq!(recovered.hold_triggered_at_ms, Some(hold_started_ms));
        let recovery_ms = recovered
            .recovery_duration_ms
            .expect("recuperação OOD deve registrar recovery_duration_ms monotônico");
        assert!(
            recovery_ms >= 1,
            "recovery_duration_ms deve refletir tempo monotônico decorrido, obtido {recovery_ms}"
        );
        assert_eq!(
            service.snapshot().last_tau_label.as_deref(),
            Some("DERIVADO")
        );

        // 6. Fail-closed sob entrada NaN: transita imediatamente para HoldOod e força tau_status = HOLD.
        let nan_hold = service.evaluate_ood_regime(f64::NAN, 0.50);
        assert_eq!(nan_hold.state, RegimeShiftState::HoldOod);
        assert!(nan_hold.distribution_distance.is_nan());
        assert!(nan_hold.hold_triggered_at_ms.is_some());
        assert_eq!(nan_hold.recovery_duration_ms, None);
        assert_eq!(service.snapshot().last_tau_label.as_deref(), Some("HOLD"));
    });

    // Verifica eventos estruturados capturados (`tracing::warn!` com `tau_status = "HOLD"` e recuperação).
    let events = captured_events
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let hold_warns: Vec<&CapturedTracingEvent> = events
        .iter()
        .filter(|e| {
            e.level == Level::WARN
                && e.fields.get("tau_status").map(String::as_str) == Some("HOLD")
                && e.fields.get("regime_state").map(String::as_str) == Some("hold_ood")
        })
        .collect();
    assert!(
        hold_warns.len() >= 2,
        "esperava >= 2 eventos tracing::warn! com tau_status=\"HOLD\" (OOD + NaN), obtido: {events:#?}"
    );
    assert!(
        hold_warns
            .iter()
            .any(|e| e.fields.get("invalid_input").map(String::as_str) == Some("true")),
        "esperava evento tracing::warn! marcando invalid_input=true para entrada NaN: {hold_warns:#?}"
    );

    let recovery_events: Vec<&CapturedTracingEvent> = events
        .iter()
        .filter(|e| {
            e.level == Level::INFO
                && e.fields.get("event").map(String::as_str) == Some("acal_ood_regime_recovered")
                && e.fields.contains_key("recovery_duration_ms")
        })
        .collect();
    assert_eq!(
        recovery_events.len(),
        1,
        "esperava exatamente 1 evento auditável de recuperação OOD, obtido: {events:#?}"
    );

    // Verifica exportação Prometheus (`/metrics`).
    let prom_body = render_metrics();
    let ood_distance = prometheus_sample_value(
        &prom_body,
        ACAL_OOD_DISTANCE_METRIC,
        &[("service", ACAL_RUNTIME_SERVICE_NAME)],
    )
    .unwrap_or_else(|| {
        panic!("esperava métrica Prometheus {ACAL_OOD_DISTANCE_METRIC} em /metrics:\n{prom_body}")
    });
    assert!(
        ood_distance.is_finite() && ood_distance >= 0.0,
        "arkhe_acal_ood_distance deve ser finita e não negativa mesmo após NaN (fail-closed): {ood_distance}"
    );

    let ood_hold_total = prometheus_sample_value(
        &prom_body,
        ACAL_OOD_HOLD_TOTAL_METRIC,
        &[("service", ACAL_RUNTIME_SERVICE_NAME)],
    )
    .unwrap_or_else(|| {
        panic!("esperava métrica Prometheus {ACAL_OOD_HOLD_TOTAL_METRIC} em /metrics:\n{prom_body}")
    });
    assert!(
        ood_hold_total >= 2.0,
        "arkhe_acal_ood_hold_total deve contar transições Nominal->HoldOod (OOD + NaN), obtido {ood_hold_total}"
    );

    // Verifica exportação OpenTelemetry (`AcalOtlpInstruments`).
    provider
        .force_flush()
        .expect("force_flush OTLP deve concluir");
    let finished = exporter
        .get_finished_metrics()
        .expect("exporter OTLP em memória deve retornar métricas");
    let mut exported_names = BTreeSet::new();
    for rm in &finished {
        for sm in rm.scope_metrics() {
            if sm.scope().name() == ACAL_OTLP_METER_NAME {
                for metric in sm.metrics() {
                    exported_names.insert(metric.name().to_string());
                }
            }
        }
    }
    for expected in [ACAL_OOD_DISTANCE_METRIC, ACAL_OOD_HOLD_TOTAL_METRIC] {
        assert!(
            exported_names.contains(expected),
            "esperava métrica OTLP `{expected}` no meter `{ACAL_OTLP_METER_NAME}`; obtido: {exported_names:?}"
        );
    }

    let _ = provider.shutdown();
}
