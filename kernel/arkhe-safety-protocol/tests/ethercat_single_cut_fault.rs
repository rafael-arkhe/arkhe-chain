//! Teste consumidor do contrato de diagnóstico do anel EtherCAT (18/15 DOFs) em `arkhe-safety-protocol`.

use arkhe_safety_protocol::{
    decode_json_line, encode_json_line, CanonicalSafetyResponse, EtherCatRingDiagnostics,
    EtherCatRingTopologyState, SafetyEStopState, SafetyWatchdogLevel, ETHERCAT_LOWER_DOF_COUNT,
    ETHERCAT_MAX_CYCLE_TIME_US, ETHERCAT_UPPER_DOF_COUNT,
};

fn nominal_response_with_ring(ring: EtherCatRingDiagnostics) -> CanonicalSafetyResponse {
    CanonicalSafetyResponse {
        ok: true,
        allowed: true,
        code: "OK".into(),
        safety_state: SafetyEStopState::Nominal,
        watchdog_level: SafetyWatchdogLevel::Healthy,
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
        capability_decision: None,
        receipt: None,
        ethercat_ring: Some(ring),
        error: None,
    }
}

#[test]
fn single_cut_preserves_envelope_and_double_cut_fails_closed() {
    // 1. Anel fechado íntegro (18/15 DOFs, <= 1000 us): Nominal sem alerta.
    let closed_ring = EtherCatRingDiagnostics {
        topology_state: EtherCatRingTopologyState::ClosedRing,
        upper_dof: ETHERCAT_UPPER_DOF_COUNT,
        lower_dof: ETHERCAT_LOWER_DOF_COUNT,
        cycle_time_us: 450,
        alert: None,
    };
    assert_eq!(closed_ring.evaluate_ring_fault(), SafetyEStopState::Nominal);
    assert_eq!(closed_ring.degraded_alert_code(), None);
    let closed_resp = nominal_response_with_ring(closed_ring);
    assert!(closed_resp.is_nominal_for_actuation());

    // 2. Corte único degradado dentro do envelope de 1 kHz (<= 1000 us):
    //    mantém Nominal com alerta explícito e roundtrip IPC íntegro.
    let single_cut = EtherCatRingDiagnostics {
        topology_state: EtherCatRingTopologyState::SingleCutDegraded,
        upper_dof: ETHERCAT_UPPER_DOF_COUNT,
        lower_dof: ETHERCAT_LOWER_DOF_COUNT,
        cycle_time_us: ETHERCAT_MAX_CYCLE_TIME_US,
        alert: Some(
            "corte único detectado no anel superior; redundância bidirecional ativa".into(),
        ),
    };
    assert_eq!(single_cut.evaluate_ring_fault(), SafetyEStopState::Nominal);
    assert_eq!(
        single_cut.degraded_alert_code(),
        Some("ETHERCAT_SINGLE_CUT_DEGRADED")
    );
    let single_cut_resp = nominal_response_with_ring(single_cut.clone());
    assert!(single_cut_resp.is_nominal_for_actuation());

    let encoded = encode_json_line(&single_cut_resp).expect("serializar resposta IPC com anel");
    let wire = std::str::from_utf8(&encoded).expect("UTF-8 válido na linha JSON");
    assert!(wire.contains("\"SINGLE_CUT_DEGRADED\""));
    let decoded: CanonicalSafetyResponse =
        decode_json_line(wire).expect("desserializar resposta IPC com anel");
    assert_eq!(decoded.ethercat_ring, Some(single_cut));
    assert!(decoded.is_nominal_for_actuation());

    // 3. Corte duplo: transição fail-closed imediata para DeEnergized,
    //    bloqueando atuação mesmo que o campo safety_state legado ainda esteja Nominal.
    let double_cut = EtherCatRingDiagnostics {
        topology_state: EtherCatRingTopologyState::DoubleCutFault,
        upper_dof: ETHERCAT_UPPER_DOF_COUNT,
        lower_dof: ETHERCAT_LOWER_DOF_COUNT,
        cycle_time_us: 500,
        alert: Some("corte duplo isolou segmento de escravos EtherCAT".into()),
    };
    assert_eq!(
        double_cut.evaluate_ring_fault(),
        SafetyEStopState::DeEnergized
    );
    assert_eq!(
        double_cut.degraded_alert_code(),
        Some("ETHERCAT_DOUBLE_CUT_FAULT")
    );
    let double_cut_resp = nominal_response_with_ring(double_cut);
    assert!(
        !double_cut_resp.is_nominal_for_actuation(),
        "corte duplo deve bloquear atuação fail-closed na resposta canônica"
    );

    // 4. Estouro de latência (> 1000 us) mesmo sob corte único ou anel fechado:
    //    transição fail-closed imediata para DeEnergized.
    for topology_state in [
        EtherCatRingTopologyState::SingleCutDegraded,
        EtherCatRingTopologyState::ClosedRing,
    ] {
        let latency_overrun = EtherCatRingDiagnostics {
            topology_state,
            upper_dof: ETHERCAT_UPPER_DOF_COUNT,
            lower_dof: ETHERCAT_LOWER_DOF_COUNT,
            cycle_time_us: ETHERCAT_MAX_CYCLE_TIME_US + 1,
            alert: None,
        };
        assert_eq!(
            latency_overrun.evaluate_ring_fault(),
            SafetyEStopState::DeEnergized
        );
        assert_eq!(
            latency_overrun.degraded_alert_code(),
            Some("ETHERCAT_CYCLE_LATENCY_OVERRUN")
        );
        let overrun_resp = nominal_response_with_ring(latency_overrun);
        assert!(
            !overrun_resp.is_nominal_for_actuation(),
            "estouro de latência > 1000 us deve bloquear atuação fail-closed"
        );
    }

    // 5. Divergência de contagem de DOFs (18/15): fail-closed para DeEnergized.
    let missing_upper_dof = EtherCatRingDiagnostics {
        topology_state: EtherCatRingTopologyState::SingleCutDegraded,
        upper_dof: ETHERCAT_UPPER_DOF_COUNT - 1,
        lower_dof: ETHERCAT_LOWER_DOF_COUNT,
        cycle_time_us: 600,
        alert: None,
    };
    assert_eq!(
        missing_upper_dof.evaluate_ring_fault(),
        SafetyEStopState::DeEnergized
    );
    assert_eq!(
        missing_upper_dof.degraded_alert_code(),
        Some("ETHERCAT_DOF_MISMATCH")
    );
    assert!(!nominal_response_with_ring(missing_upper_dof).is_nominal_for_actuation());

    let missing_lower_dof = EtherCatRingDiagnostics {
        topology_state: EtherCatRingTopologyState::ClosedRing,
        upper_dof: ETHERCAT_UPPER_DOF_COUNT,
        lower_dof: ETHERCAT_LOWER_DOF_COUNT - 1,
        cycle_time_us: 600,
        alert: None,
    };
    assert_eq!(
        missing_lower_dof.evaluate_ring_fault(),
        SafetyEStopState::DeEnergized
    );
    assert_eq!(
        missing_lower_dof.degraded_alert_code(),
        Some("ETHERCAT_DOF_MISMATCH")
    );
    assert!(!nominal_response_with_ring(missing_lower_dof).is_nominal_for_actuation());
}
