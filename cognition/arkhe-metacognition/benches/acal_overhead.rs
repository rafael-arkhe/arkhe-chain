#![forbid(unsafe_code)]

//! Benchmark reproduzível de overhead ACAL (`arkhe-metacognition`).
//!
//! Mede a latência (`p50`/`p95`/`p99`) por avaliação dos fluxos canônicos
//! `ingest_acal_into_gate` e `observe_proposal_with_acal` em execução
//! single-thread e sob contenção multi-thread de `std::sync::Mutex`
//! (espelhando `AcalMonitorService` e o hot-path HTTP em `arkhe-runtime`),
//! com múltiplas seeds determinísticas (`n >= 20`) e verificação fail-closed
//! de orçamento configurada em [`AcalBenchmarkScenario`].

use std::hint::black_box;
use std::process::ExitCode;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Instant;

use arkhe_cognition_bridge::{
    AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
    AcalSelfReportIpc, AcalTauLabel, AcalTelemetryIpc, ACAL_IPC_SCHEMA_VERSION,
};
use arkhe_cognition_sdk::Digest32;
use arkhe_metacognition::{
    AcalBenchmarkScenario, AcalOperationBudget, AttentionProcessObservation,
    AttentionSchemaSelfModel, BroadcastEvent, BroadcastToMetacognition, CompetingSignal,
    ControlTransition, LiveAstTelemetryAdapter, LiveGwtHotTelemetryAdapter, LiveTelemetrySignal,
    MetacognitiveGate,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
struct LatencySummary {
    scenario: &'static str,
    samples: usize,
    mean_ns: f64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    max_ns: u64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    budget_p95_max_us: u64,
    budget_p99_max_us: u64,
    within_budget: bool,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkReport {
    tau_status: &'static str,
    budget_tau_status: &'static str,
    seed_count: usize,
    iterations_per_seed: usize,
    concurrent_threads: usize,
    results: Vec<LatencySummary>,
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn digest_from_ipc_id(id: &str) -> Digest32 {
    Digest32::blake3(b"AKG:ACAL:IPC:SIGNAL:v1\0", id.as_bytes())
}

fn transition_for_step(step: u64, rng: u64) -> (&'static str, ControlTransition) {
    if step == 0 {
        return ("Acquire", ControlTransition::Acquire);
    }
    match rng % 3 {
        0 => ("Maintain", ControlTransition::Maintain),
        1 => ("Shift", ControlTransition::Shift),
        _ => ("Contested", ControlTransition::Contested),
    }
}

fn build_deterministic_ipc(seed: u64, step: u64) -> AcalTelemetryIpc {
    let mut rng = seed ^ step.wrapping_mul(0x517C_C1B7_2722_0A95);
    let r0 = next_u64(&mut rng);
    let r1 = next_u64(&mut rng);
    let (transition_str, _) = transition_for_step(step, r0);
    let primary_salience = 6_000 + (r0 % 3_500) as u16;
    let secondary_salience = 2_000 + (r1 % 3_000) as u16;
    let noise_level = 0.04 + ((r0 % 120) as f64) / 1_000.0;
    let focus_id = format!("sig-{seed:016x}-{}", step % 4);
    let alt_id = format!("sig-alt-{seed:016x}-{}", (step + 1) % 4);
    let actual_competition_bps = ((u32::from(secondary_salience) * 10_000)
        / u32::from(primary_salience.max(1)))
    .min(10_000) as u16;

    AcalTelemetryIpc {
        schema_version: ACAL_IPC_SCHEMA_VERSION.to_string(),
        provenance: AcalProvenance::InMemorySimulation,
        tau_status: AcalTauLabel::Derivado,
        modeling_scope: "ProcessDynamics".to_string(),
        observation: AcalProcessObservationIpc {
            step_index: step,
            competing_signals: vec![
                AcalCompetingSignalIpc {
                    signal_id: focus_id.clone(),
                    label: "primary_goal".to_string(),
                    salience_bps: primary_salience,
                    noise_level,
                },
                AcalCompetingSignalIpc {
                    signal_id: alt_id,
                    label: "competing_proposal".to_string(),
                    salience_bps: secondary_salience,
                    noise_level: noise_level * 1.15,
                },
            ],
            attended_focus_id: focus_id.clone(),
            actual_focus_share_bps: primary_salience,
            actual_competition_bps,
            actual_transition: transition_str.to_string(),
            first_order_task_succeeded: true,
        },
        self_report: AcalSelfReportIpc {
            modeling_scope: "ProcessDynamics".to_string(),
            reported_focus_id: Some(focus_id.clone()),
            reported_focus_share_bps: primary_salience,
            reported_competition_bps: actual_competition_bps,
            reported_transition: transition_str.to_string(),
            process_confidence_bps: Some(7_800),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: (step % 4) + 1,
        },
        broadcast_event: AcalBroadcastEventIpc {
            broadcast_id: focus_id,
            source_module: "arkhe-metacognition-bench".to_string(),
            salience_bps: primary_salience,
            noise_level,
            effective_noise: noise_level * 0.5,
            calibrated_confidence_bps: Some(7_200),
            broadcast_active: true,
            metacognition_active: true,
        },
        focus_dwell_steps: (step % 4) + 1,
        focus_transitions_tracked: step / 2,
        signature_mldsa65: None,
        signer_key_id: None,
        nonce: None,
        fips204_context: None,
    }
}

fn build_deterministic_live_inputs(
    seed: u64,
    step: u64,
) -> (LiveTelemetrySignal, AttentionProcessObservation) {
    let mut rng = seed ^ step.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let r0 = next_u64(&mut rng);
    let r1 = next_u64(&mut rng);
    let (_, transition) = transition_for_step(step, r0);
    let primary_salience = 6_200 + (r0 % 3_200) as u16;
    let secondary_salience = 1_800 + (r1 % 3_000) as u16;
    let signal_id = digest_from_ipc_id(&format!("live-{seed:016x}-{}", step % 4));
    let alt_id = digest_from_ipc_id(&format!("live-alt-{seed:016x}-{}", (step + 1) % 4));
    let noise_level = 0.05 + ((r1 % 100) as f64) / 1_000.0;

    let live_signal = LiveTelemetrySignal {
        signal_id,
        source_module: "arkhe-runtime/cognition_bridge".to_string(),
        salience_bps: primary_salience,
        prediction_error: 0.03 + ((r0 % 70) as f64) / 1_000.0,
        saturation: 0.20 + ((r1 % 40) as f64) / 100.0,
        cpu_usage: 20.0 + (r0 % 60) as f64,
        network_latency: 10.0 + (r1 % 80) as f64,
        memory_usage: 35.0 + (r0 % 45) as f64,
        active_connections: 4.0 + (r1 % 24) as f64,
        evidence_refs: vec![signal_id],
    };

    let actual_competition_bps = ((u32::from(secondary_salience) * 10_000)
        / u32::from(primary_salience.max(1)))
    .min(10_000) as u16;

    let observation = AttentionProcessObservation {
        step_index: step,
        competing_signals: vec![
            CompetingSignal {
                signal_id,
                label: "primary_proposal".to_string(),
                salience_bps: primary_salience,
                noise_level,
            },
            CompetingSignal {
                signal_id: alt_id,
                label: "alternative_proposal".to_string(),
                salience_bps: secondary_salience,
                noise_level: noise_level * 1.1,
            },
        ],
        attended_focus_id: signal_id,
        actual_focus_share_bps: primary_salience,
        actual_competition_bps,
        actual_transition: transition,
        first_order_task_succeeded: true,
    };

    (live_signal, observation)
}

/// Executa o fluxo equivalente a `ingest_acal_into_gate` de `arkhe-runtime`:
/// validação fail-closed do envelope `acal-ipc/v2` + broadcast GWT+HOT +
/// atualização do Attention Schema (AST) + auto-relato metacognitivo.
fn run_ingest_acal_into_gate_step(gate: &mut MetacognitiveGate, telemetry: &AcalTelemetryIpc) {
    telemetry
        .validate()
        .expect("payload determinístico ACAL IPC deve ser válido");

    let actual_transition = match telemetry.observation.actual_transition.as_str() {
        "Idle" => ControlTransition::Idle,
        "Acquire" => ControlTransition::Acquire,
        "Maintain" => ControlTransition::Maintain,
        "Shift" => ControlTransition::Shift,
        "Contested" => ControlTransition::Contested,
        other => panic!("transição inesperada no payload determinístico: {other}"),
    };

    let broadcast_id = digest_from_ipc_id(&telemetry.broadcast_event.broadcast_id);
    let event = BroadcastEvent {
        broadcast_id,
        source_module: telemetry.broadcast_event.source_module.clone(),
        salience_bps: telemetry.broadcast_event.salience_bps,
        noise_level: telemetry.broadcast_event.noise_level,
        evidence_refs: vec![broadcast_id],
    };
    let marker = gate.on_broadcast(&event);
    let status = gate.attended_status();

    let competing_signals = telemetry
        .observation
        .competing_signals
        .iter()
        .map(|sig| CompetingSignal {
            signal_id: digest_from_ipc_id(&sig.signal_id),
            label: sig.label.clone(),
            salience_bps: sig.salience_bps,
            noise_level: sig.noise_level,
        })
        .collect();

    let observation = AttentionProcessObservation {
        step_index: telemetry.observation.step_index,
        competing_signals,
        attended_focus_id: digest_from_ipc_id(&telemetry.observation.attended_focus_id),
        actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
        actual_competition_bps: telemetry.observation.actual_competition_bps,
        actual_transition,
        first_order_task_succeeded: telemetry.observation.first_order_task_succeeded,
    };

    let snapshot = gate.update_attention_schema(&observation);
    let self_report = gate.metacognitive_self_report();
    black_box((marker, status, snapshot, self_report));
}

/// Executa o fluxo equivalente a `observe_proposal_with_acal` de `arkhe-runtime`:
/// ingestão de sinal vivo GWT+HOT seguida de observação viva AST.
fn run_observe_proposal_with_acal_step(
    gate: &mut MetacognitiveGate,
    signal: &LiveTelemetrySignal,
    observation: &AttentionProcessObservation,
) {
    let gwt_trace = gate.ingest_live_broadcast_signal(signal);
    let ast_trace = gate.ingest_live_attention_observation(observation);
    black_box((gwt_trace, ast_trace));
}

fn percentile(sorted_samples: &[u64], pct: usize) -> u64 {
    if sorted_samples.is_empty() {
        return 0;
    }
    let idx = ((sorted_samples.len() - 1) * pct) / 100;
    sorted_samples[idx]
}

fn summarize(
    scenario_name: &'static str,
    mut samples_ns: Vec<u64>,
    budget: AcalOperationBudget,
) -> LatencySummary {
    samples_ns.sort_unstable();
    let count = samples_ns.len();
    let sum: u128 = samples_ns.iter().map(|v| u128::from(*v)).sum();
    let mean_ns = if count == 0 {
        0.0
    } else {
        (sum as f64) / (count as f64)
    };
    let p50_ns = percentile(&samples_ns, 50);
    let p95_ns = percentile(&samples_ns, 95);
    let p99_ns = percentile(&samples_ns, 99);
    let max_ns = samples_ns.last().copied().unwrap_or(0);
    let p50_us = p50_ns / 1_000;
    let p95_us = p95_ns / 1_000;
    let p99_us = p99_ns / 1_000;
    let within_budget = budget.check_latency_us(p95_us, p99_us).is_ok();

    LatencySummary {
        scenario: scenario_name,
        samples: count,
        mean_ns,
        p50_ns,
        p95_ns,
        p99_ns,
        max_ns,
        p50_us,
        p95_us,
        p99_us,
        budget_p95_max_us: budget.p95_max_us,
        budget_p99_max_us: budget.p99_max_us,
        within_budget,
    }
}

fn bench_ingest_single_thread(scenario: &AcalBenchmarkScenario, seeds: &[u64]) -> LatencySummary {
    let total = seeds.len() * scenario.iterations_per_seed;
    let mut samples_ns = Vec::with_capacity(total);

    for &seed in seeds {
        let mut gate = MetacognitiveGate::default();
        for step in 0..scenario.iterations_per_seed as u64 {
            let ipc = build_deterministic_ipc(seed, step);
            let started = Instant::now();
            run_ingest_acal_into_gate_step(&mut gate, &ipc);
            samples_ns.push(started.elapsed().as_nanos() as u64);
        }
    }

    summarize(
        "ingest_acal_into_gate_single_thread",
        samples_ns,
        scenario.ingest_budget,
    )
}

fn bench_observe_single_thread(scenario: &AcalBenchmarkScenario, seeds: &[u64]) -> LatencySummary {
    let total = seeds.len() * scenario.iterations_per_seed;
    let mut samples_ns = Vec::with_capacity(total);

    for &seed in seeds {
        let mut gate = MetacognitiveGate::default();
        for step in 0..scenario.iterations_per_seed as u64 {
            let (signal, obs) = build_deterministic_live_inputs(seed, step);
            let started = Instant::now();
            run_observe_proposal_with_acal_step(&mut gate, &signal, &obs);
            samples_ns.push(started.elapsed().as_nanos() as u64);
        }
    }

    summarize(
        "observe_proposal_with_acal_single_thread",
        samples_ns,
        scenario.observe_budget,
    )
}

fn bench_mutex_contended_multi_thread(
    scenario: &AcalBenchmarkScenario,
    seeds: &[u64],
) -> LatencySummary {
    let threads = scenario.concurrent_threads;
    let shared_gate = Arc::new(Mutex::new(MetacognitiveGate::default()));
    let barrier = Arc::new(Barrier::new(threads));
    let seeds_arc = Arc::new(seeds.to_vec());
    let iterations = scenario.iterations_per_seed;

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let gate = Arc::clone(&shared_gate);
        let start_barrier = Arc::clone(&barrier);
        let thread_seeds = Arc::clone(&seeds_arc);

        handles.push(thread::spawn(move || {
            let mut local_samples = Vec::new();
            start_barrier.wait();

            for (idx, &seed) in thread_seeds.iter().enumerate() {
                if idx % threads != tid {
                    continue;
                }
                for step in 0..iterations as u64 {
                    let ipc = build_deterministic_ipc(seed, step);
                    let (signal, obs) = build_deterministic_live_inputs(seed, step);

                    let started = Instant::now();
                    {
                        let mut guard = gate.lock().unwrap_or_else(|err| err.into_inner());
                        run_ingest_acal_into_gate_step(&mut guard, &ipc);
                        run_observe_proposal_with_acal_step(&mut guard, &signal, &obs);
                    }
                    // Espelha segunda aquisição de lock para snapshot() inline em server.rs.
                    {
                        let guard = gate.lock().unwrap_or_else(|err| err.into_inner());
                        let ast = guard.attention_schema_status();
                        let gwt = guard.attended_status();
                        black_box((ast, gwt));
                    }
                    local_samples.push(started.elapsed().as_nanos() as u64);
                }
            }

            local_samples
        }));
    }

    let mut all_samples = Vec::with_capacity(seeds.len() * iterations);
    for handle in handles {
        let mut part = handle
            .join()
            .expect("thread de benchmark concorrente ACAL não deve entrar em pânico");
        all_samples.append(&mut part);
    }

    summarize(
        "acal_monitor_mutex_contended_multi_thread",
        all_samples,
        scenario.contended_budget,
    )
}

fn main() -> ExitCode {
    let scenario = AcalBenchmarkScenario::canonical();
    if let Err(err) = scenario.validate() {
        eprintln!("ERRO fail-closed em AcalBenchmarkScenario: {err}");
        return ExitCode::FAILURE;
    }

    let seeds = scenario.seeds();
    let results = vec![
        bench_ingest_single_thread(&scenario, &seeds),
        bench_observe_single_thread(&scenario, &seeds),
        bench_mutex_contended_multi_thread(&scenario, &seeds),
    ];

    let all_within_budget = results.iter().all(|r| r.within_budget);
    let report = BenchmarkReport {
        tau_status: scenario.measurement_tau_status().as_tau_label(),
        budget_tau_status: scenario.budget_tau_status().as_tau_label(),
        seed_count: scenario.seed_count,
        iterations_per_seed: scenario.iterations_per_seed,
        concurrent_threads: scenario.concurrent_threads,
        results,
    };

    let json = serde_json::to_string_pretty(&report)
        .expect("relatório JSON de benchmark ACAL deve serializar");
    println!("{json}");

    if !all_within_budget {
        eprintln!(
            "FALHA: pelo menos um cenário ACAL excedeu o orçamento de latência (p95/p99) definido em AcalBenchmarkScenario"
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
