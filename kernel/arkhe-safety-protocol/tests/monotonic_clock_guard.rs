//! Guarda consumidora de relógio monotônico (`MonotonicTimestampNs`) e proibição
//! de `std::time::SystemTime` nos caminhos de watchdog (`CG-4`).

use arkhe_safety_protocol::{
    checked_elapsed_ms, checked_elapsed_ns, CanonicalSafetyResponse, MonotonicTimestampNs,
    ProtocolError, SafetyEStopState, SafetyWatchdogLevel, WATCHDOG_ACTIVE_STOP_NS,
    WATCHDOG_DE_ENERGIZED_NS, WATCHDOG_TICK_WARNING_NS,
};
use std::path::PathBuf;
use std::time::Instant;

/// Remove comentários de linha (`//`, `///`, `//!`) e de bloco (`/* ... */`) para
/// inspecionar exclusivamente o código executável de produção.
fn strip_rust_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }

        out.push(bytes[i] as char);
        i += 1;
    }

    out
}

#[test]
fn watchdog_window_rejects_non_monotonic_delta_and_forbids_wall_clock() {
    // 1. Progressão monotônica nominal e limiares hierárquicos (10 ms / 500 ms / 2 s).
    let t0 = MonotonicTimestampNs::from_nanos(1_000_000_000);
    let t_same = MonotonicTimestampNs::from_nanos(1_000_000_000);
    let t_healthy = MonotonicTimestampNs::from_nanos(t0.as_nanos() + WATCHDOG_TICK_WARNING_NS - 1);
    let t_warn = MonotonicTimestampNs::from_nanos(t0.as_nanos() + WATCHDOG_TICK_WARNING_NS);
    let t_stop = MonotonicTimestampNs::from_nanos(t0.as_nanos() + WATCHDOG_ACTIVE_STOP_NS);
    let t_deenergize = MonotonicTimestampNs::from_nanos(t0.as_nanos() + WATCHDOG_DE_ENERGIZED_NS);

    assert_eq!(checked_elapsed_ns(t0, t_same), Ok(0));
    assert_eq!(checked_elapsed_ms(t0, t_same), Ok(0));
    assert_eq!(checked_elapsed_ms(t0, t_warn), Ok(10));
    assert_eq!(checked_elapsed_ms(t0, t_stop), Ok(500));
    assert_eq!(checked_elapsed_ms(t0, t_deenergize), Ok(2_000));

    assert_eq!(
        SafetyWatchdogLevel::evaluate_window(t0, t_healthy),
        SafetyWatchdogLevel::Healthy
    );
    assert_eq!(
        SafetyWatchdogLevel::evaluate_window(t0, t_warn),
        SafetyWatchdogLevel::TickWarning
    );
    assert_eq!(
        SafetyWatchdogLevel::evaluate_window(t0, t_stop),
        SafetyWatchdogLevel::ActiveStopEscalated
    );
    assert_eq!(
        SafetyWatchdogLevel::evaluate_window(t0, t_deenergize),
        SafetyWatchdogLevel::CertifiedDeEnergized
    );

    // 2. Regressão temporal (ex.: salto negativo de relógio) deve falhar fechado com ClockFault.
    let regressed = MonotonicTimestampNs::from_nanos(t0.as_nanos() - 1);
    assert_eq!(
        checked_elapsed_ns(t0, regressed),
        Err(ProtocolError::ClockFault {
            previous_ns: t0.as_nanos(),
            current_ns: regressed.as_nanos(),
        })
    );
    assert_eq!(
        checked_elapsed_ms(t0, regressed),
        Err(ProtocolError::ClockFault {
            previous_ns: t0.as_nanos(),
            current_ns: regressed.as_nanos(),
        })
    );
    let fault_level = SafetyWatchdogLevel::evaluate_window(t0, regressed);
    assert_eq!(fault_level, SafetyWatchdogLevel::ClockFault);
    assert!(fault_level.is_clock_fault());

    // Resposta canônica com ClockFault jamais pode ser nominal para atuação.
    let fault_response = CanonicalSafetyResponse {
        ok: true,
        allowed: true,
        code: "CLOCK_FAULT".into(),
        safety_state: SafetyEStopState::Nominal,
        watchdog_level: fault_level,
        watchdog_stage: Some("NOMINAL".into()),
        hardware_estop_active: false,
        sto_latched: false,
        quick_stop_latched: false,
        audit_healthy: true,
        clamps_active: false,
        onchain_heartbeat_fresh: true,
        onchain_heartbeat_ttl_remaining_ms: None,
        pinned_cpu: None,
        peer_uid: None,
        audit_events: 0,
        external_heartbeat_fresh: true,
        external_heartbeat_ttl_remaining_secs: None,
        command_evaluation: None,
        active_stop_telemetry: None,
        capability_decision: None,
        receipt: None,
        ethercat_ring: None,
        error: None,
    };
    assert!(
        !fault_response.is_nominal_for_actuation(),
        "ClockFault deve bloquear atuação fail-closed"
    );

    // Construção a partir de Instant monotônico preserva monotonicidade.
    let origin = Instant::now();
    let sample = Instant::now();
    let ts = MonotonicTimestampNs::from_instant_since(origin, sample)
        .expect("Instant monotônico após origin deve ser válido");
    assert_eq!(checked_elapsed_ns(ts, ts), Ok(0));

    // 3. Guarda estática: proíbe `SystemTime` / `UNIX_EPOCH` nos caminhos de produção de watchdog.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("raiz do repositório arkhe-chain")
        .to_path_buf();

    let guarded_watchdog_paths = [
        "kernel/arkhe-safety-protocol/src/lib.rs",
        "kernel/arkhe-gate/src/lib.rs",
        "orchestration/arkhe-safety-daemon/src/watchdog.rs",
    ];

    for rel_path in guarded_watchdog_paths {
        let full_path = repo_root.join(rel_path);
        let source = std::fs::read_to_string(&full_path)
            .unwrap_or_else(|e| panic!("falha ao ler {rel_path}: {e}"));
        let code_only = strip_rust_comments(&source);
        assert!(
            !code_only.contains("SystemTime") && !code_only.contains("UNIX_EPOCH"),
            "caminho de watchdog {rel_path} não pode referenciar SystemTime/UNIX_EPOCH fora de comentários"
        );
    }
}
