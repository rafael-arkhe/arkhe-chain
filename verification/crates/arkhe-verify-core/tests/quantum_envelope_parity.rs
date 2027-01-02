//! Testes de integração e paridade byte-a-byte Python↔Rust para
//! `arkhe_verify_core::quantum_envelope`.
//!
//! Valida golden vectors JSON reais emitidos pelos módulos quânticos Python
//! (`arkhe_rf` e `arkhe_quantum_validator`, regimes `local_aer_ideal` e
//! `local_aer_noisy`) via `parse_and_validate_quantum_envelope` e
//! `compute_provenance_payload_sha256`, além de casos negativos fail-closed.

use arkhe_verify_core::quantum_envelope::{
    compute_provenance_payload_sha256, parse_and_validate_quantum_envelope,
    require_independent_verification_for_authority, IndependentVerificationReceipt,
    QuantumEnvelopeError, QuantumExecutionRegime, QUANTUM_ENVELOPE_SCHEMA_VERSION,
};

struct GoldenVector {
    module: &'static str,
    expected_regime: QuantumExecutionRegime,
    expected_payload_sha256: &'static str,
    raw_json: &'static str,
}

/// Golden vectors JSON reais emitidos pelos módulos quânticos Python
/// (`arkhe_rf` e `arkhe_quantum_validator`) nos regimes `local_aer_ideal` e
/// `local_aer_noisy`.
const PYTHON_GOLDEN_VECTORS: &[GoldenVector] = &[
    GoldenVector {
        module: "arkhe_rf.quantum_envelope::StatevectorSamplerAdapter (local_aer_ideal)",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "539f03c0b71e395c94feeaa99bad219b4eff3211be54a1fc93ec85f49c2c6988",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_sampler",
  "calibration_timestamp": null,
  "circuit_hash": "9bb22cb4e9dfee89afa77e87040341a539ffe9935cb5945e1882ccfa56af22af",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 2,
      "physical_qubits": 2
    },
    "counts_total": 2,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.003623877,
      "T_mitigação": 0.0,
      "T_preparação": 7.197e-06,
      "T_pós-processamento": 0.002050967,
      "T_total": 0.0056820410000000005
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "539f03c0b71e395c94feeaa99bad219b4eff3211be54a1fc93ec85f49c2c6988",
    "signature_hex": "539f03c0b71e395c94feeaa99bad219b4eff3211be54a1fc93ec85f49c2c6988",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-statevector-sampler"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.quantum_envelope::AerSimulatorAdapter (local_aer_noisy)",
        expected_regime: QuantumExecutionRegime::LocalAerNoisy,
        expected_payload_sha256:
            "c11b83f2d69d50b6df27237d7a38e3d6619216cc97a95b70dbd893a7fa60d590",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": "2026-12-30T12:00:00Z",
  "circuit_hash": "9bb22cb4e9dfee89afa77e87040341a539ffe9935cb5945e1882ccfa56af22af",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_noisy",
  "noise_model_applied": true,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 2,
      "physical_qubits": 2
    },
    "counts_total": 2,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.007513808,
      "T_mitigação": 0.0,
      "T_preparação": 0.000208997,
      "T_pós-processamento": 0.001181813,
      "T_total": 0.008904618
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "c11b83f2d69d50b6df27237d7a38e3d6619216cc97a95b70dbd893a7fa60d590",
    "signature_hex": "c11b83f2d69d50b6df27237d7a38e3d6619216cc97a95b70dbd893a7fa60d590",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-aer-simulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.qpe_estimator::run_qpe",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "110244e0d77d2aa26db714c080d4ed9c991e5498ca1b909d5696376448499cf3",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_sampler",
  "calibration_timestamp": null,
  "circuit_hash": "336ea0c447d1090b9e0900e5ceaddbf043b6be4103047c8c47be4b3dde8529ac",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 5,
      "physical_qubits": 5
    },
    "counts_total": 1,
    "n_est": 4,
    "simulation_mode": "ideal_statevector",
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.010495605,
      "T_mitigação": 0.0,
      "T_preparação": 0.000607884,
      "T_pós-processamento": 0.002093041,
      "T_total": 0.01319653
    },
    "unitary_phase": 0.25
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "110244e0d77d2aa26db714c080d4ed9c991e5498ca1b909d5696376448499cf3",
    "signature_hex": "110244e0d77d2aa26db714c080d4ed9c991e5498ca1b909d5696376448499cf3",
    "signed_at": "2027-01-02T06:39:53Z",
    "signer_id": "arkhe-rf-qpe-estimator"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 0,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.quantum_pipeline::VQClassifier",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "ae9850c3edd01cbd82112947ed5ec9296ca9e0a2a23a00237ef0c53424aad4be",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_exact",
  "calibration_timestamp": null,
  "circuit_hash": "02f37d5e967a8fdf95afef58b8a96dffd23b32415783085026b414c202e6bda3",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 2,
      "physical_qubits": 2
    },
    "dataset_regime": "sintético",
    "fitted": false,
    "n_qubits": 2,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 2.84e-07,
      "T_mitigação": 0.0,
      "T_preparação": 2.188e-06,
      "T_pós-processamento": 0.001643512,
      "T_total": 0.001645984
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "ae9850c3edd01cbd82112947ed5ec9296ca9e0a2a23a00237ef0c53424aad4be",
    "signature_hex": "ae9850c3edd01cbd82112947ed5ec9296ca9e0a2a23a00237ef0c53424aad4be",
    "signed_at": "2027-01-02T06:39:53Z",
    "signer_id": "arkhe-rf-vqc"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 3,
  "shots": 1
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.validator_v3::QuantumResilienceValidatorV3",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "c27dfe3da77b9928d77ecb6d4fb80104d58664f2b7d1269356bbdc649b8f409c",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": null,
  "circuit_hash": "80aae56718bf70476ec0aa5bdc20637016383f52a21512bfed423ee0028b39b0",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 5,
      "physical_qubits": 5
    },
    "counts_total": 6,
    "decomposition": "ancilla",
    "fidelity": 0.9765625,
    "is_resilient": true,
    "iters": 3,
    "marked_state": "1010",
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.006209217,
      "T_mitigação": 0.0,
      "T_preparação": 0.025313106,
      "T_pós-processamento": 0.001936387,
      "T_total": 0.033458709999999996
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "c27dfe3da77b9928d77ecb6d4fb80104d58664f2b7d1269356bbdc649b8f409c",
    "signature_hex": "c27dfe3da77b9928d77ecb6d4fb80104d58664f2b7d1269356bbdc649b8f409c",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-v3"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3;qiskit-aer==0.18.4",
  "seed": 42,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.grover_corrected::run_grover",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "cd8138497b8fa4e6ca5d512fa41f56eaaffe4118134645a55c11ca10c7af89b8",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": null,
  "circuit_hash": "5b73a4fe64353b31c7afe09e5849f07ba63f11666a31f9f2fc918dd843320b76",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 4,
      "physical_qubits": 4
    },
    "counts_total": 6,
    "fidelity": 0.9765625,
    "iters": 3,
    "marked": "1010",
    "marked_count": 250,
    "n": 4,
    "ops": {
      "cx": 84,
      "h": 28,
      "measure": 4,
      "p": 90,
      "x": 36
    },
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.011299086,
      "T_mitigação": 0.0,
      "T_preparação": 0.008714238,
      "T_pós-processamento": 0.007068563,
      "T_total": 0.027081887
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "cd8138497b8fa4e6ca5d512fa41f56eaaffe4118134645a55c11ca10c7af89b8",
    "signature_hex": "cd8138497b8fa4e6ca5d512fa41f56eaaffe4118134645a55c11ca10c7af89b8",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-grover-corrected"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3;qiskit-aer==0.18.4",
  "seed": 42,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.statevector_oracle::NumpyStatevectorOracle",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "bb2aa793f0e4c05adf0089fd6a2e3733c5a6dbd0dc4e62f906b93c210c77b70e",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "9e90ca6b8a70f97c72351e8167853a5528437004b4712da96f8e1a838e08e95f",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "circuit_name": "qrng_2q",
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 2,
      "physical_qubits": 2
    },
    "counts": {
      "00": 38,
      "01": 35,
      "10": 29,
      "11": 26
    },
    "counts_total": 4,
    "gate_count": 2,
    "num_qubits": 2,
    "oracle_engine": "pure_numpy_linear_algebra",
    "qiskit_dependency_in_engine": false,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.000379652,
      "T_mitigação": 0.0,
      "T_preparação": 0.0,
      "T_pós-processamento": 3.448e-06,
      "T_total": 0.00038310000000000004
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "bb2aa793f0e4c05adf0089fd6a2e3733c5a6dbd0dc4e62f906b93c210c77b70e",
    "signature_hex": "bb2aa793f0e4c05adf0089fd6a2e3733c5a6dbd0dc4e62f906b93c210c77b70e",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.6.0",
  "seed": 42,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.circuit_513_encoding::build_513_execution_envelope",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "b6ebdd5ba0a43e77e4ad61a333ebb677eaad26aedab8ee76f9a355a89812c640",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "qiskit_statevector_513_verifier",
  "calibration_timestamp": null,
  "circuit_hash": "5faf5e3299eba97134a8c4df7c3809b34ca03843a5ddfbb4f372f74a0e5878c6",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "all_stabilizers_pass": true,
    "code": "[[5,1,3]]",
    "codesign_budget": {
      "code_distance": 3,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 1,
      "physical_qubits": 5
    },
    "gate_count": 32,
    "logical_bit": 0,
    "num_qubits": 5,
    "stabilizers": {
      "X_L": {
        "expectation": 0.0,
        "expected": 0.0,
        "pass": true
      },
      "Z_L": {
        "expectation": 0.999999999999998,
        "expected": 1.0,
        "pass": true
      },
      "g1_XZZXI": {
        "expectation": 0.9999999999999978,
        "expected": 1.0,
        "pass": true
      },
      "g2_IXZZX": {
        "expectation": 0.9999999999999978,
        "expected": 1.0,
        "pass": true
      },
      "g3_XIXZZ": {
        "expectation": 0.9999999999999978,
        "expected": 1.0,
        "pass": true
      },
      "g4_ZXIXZ": {
        "expectation": 0.9999999999999978,
        "expected": 1.0,
        "pass": true
      }
    },
    "timing_breakdown": {
      "T_codificação": 5.15e-07,
      "T_execução": 0.002783199,
      "T_mitigação": 0.0,
      "T_preparação": 0.0,
      "T_pós-processamento": 0.001014748,
      "T_total": 0.003798462
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "b6ebdd5ba0a43e77e4ad61a333ebb677eaad26aedab8ee76f9a355a89812c640",
    "signature_hex": "b6ebdd5ba0a43e77e4ad61a333ebb677eaad26aedab8ee76f9a355a89812c640",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-qec-513"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 42,
  "shots": 1
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.estimator_s2_brydges_elben::estimate_s2_with_envelope",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "7798ced0e47f9dca9f5dbbf1706d339d881b2b532f5b7683067525e0aac0f9d6",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": null,
  "circuit_hash": "5faf5e3299eba97134a8c4df7c3809b34ca03843a5ddfbb4f372f74a0e5878c6",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "S2_est": 2.0,
    "S2_std": 8.666544670118281,
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 5,
      "physical_qubits": 5
    },
    "estimator": "brydges_elben_2body_swap",
    "k": 2,
    "n_bases_observed": 7,
    "n_pairs_total": 120,
    "n_shadows": 16,
    "purity_est": 0.25,
    "purity_std": 1.501797750822327,
    "qubits_A": [
      0,
      1
    ],
    "shots_per_shadow": 1,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.188207415,
      "T_mitigação": 0.0,
      "T_preparação": 0.0,
      "T_pós-processamento": 0.000907049,
      "T_total": 0.18911446399999998
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "7798ced0e47f9dca9f5dbbf1706d339d881b2b532f5b7683067525e0aac0f9d6",
    "signature_hex": "7798ced0e47f9dca9f5dbbf1706d339d881b2b532f5b7683067525e0aac0f9d6",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-estimator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3;numpy==2.6.0",
  "seed": 42,
  "shots": 16
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_ideal)",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "794d37523ca118209e3d5f14881f88fe9e5765185d7b0fe9900d9905e1de5240",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_513_s2_emulator",
  "calibration_timestamp": null,
  "circuit_hash": "e496bf33f009054e16d86b5511cc7e395e7379394dbbe4696db6e52703284ce2",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "all_ok": true,
    "code": "[[5,1,3]]",
    "codesign_budget": {
      "code_distance": 3,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 1,
      "physical_qubits": 5
    },
    "emulator_engine": "pure_numpy_density_matrix",
    "fidelity_1q": 1.0,
    "p_depol": 0.0,
    "qiskit_dependency_in_engine": false,
    "rows": [
      {
        "S2_est": 1.0,
        "S2_std": 0.03444692944847617,
        "S2_theory": 1.0,
        "k": 1,
        "n_shadows": 600,
        "purity_est": 0.5,
        "purity_exact": 0.5,
        "status": "OK",
        "subset": [
          0
        ]
      },
      {
        "S2_est": 2.0,
        "S2_std": 0.047831072323182795,
        "S2_theory": 2.0,
        "k": 2,
        "n_shadows": 3200,
        "purity_est": 0.25,
        "purity_exact": 0.25,
        "status": "OK",
        "subset": [
          0,
          1
        ]
      },
      {
        "S2_est": 2.0109022584774316,
        "S2_std": 0.07537809385253527,
        "S2_theory": 2.0,
        "k": 3,
        "n_shadows": 9600,
        "purity_est": 0.24811790290655278,
        "purity_exact": 0.25,
        "status": "OK",
        "subset": [
          0,
          1,
          2
        ]
      },
      {
        "S2_est": -0.0,
        "S2_std": 19.120826040815498,
        "S2_theory": 1.0,
        "k": 4,
        "n_shadows": 64,
        "purity_est": 1.0,
        "purity_exact": 0.5,
        "status": "OK",
        "subset": [
          0,
          1,
          2,
          3
        ]
      }
    ],
    "seed": 42,
    "timing_breakdown": {
      "T_codificação": 0.00113425,
      "T_execução": 6.554515298,
      "T_mitigação": 0.0,
      "T_preparação": 0.0,
      "T_pós-processamento": 3.458e-06,
      "T_total": 6.555653006
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "794d37523ca118209e3d5f14881f88fe9e5765185d7b0fe9900d9905e1de5240",
    "signature_hex": "794d37523ca118209e3d5f14881f88fe9e5765185d7b0fe9900d9905e1de5240",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.6.0",
  "seed": 42,
  "shots": 13464
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_noisy)",
        expected_regime: QuantumExecutionRegime::LocalAerNoisy,
        expected_payload_sha256:
            "d4dcf522069c1dc4f57f02e3346f14108e5b9a241b103987942908c210b623d9",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_513_s2_emulator",
  "calibration_timestamp": "2026-12-30T12:00:00Z",
  "circuit_hash": "e496bf33f009054e16d86b5511cc7e395e7379394dbbe4696db6e52703284ce2",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_noisy",
  "noise_model_applied": true,
  "payload": {
    "all_ok": true,
    "code": "[[5,1,3]]",
    "codesign_budget": {
      "code_distance": 3,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 1,
      "physical_qubits": 5
    },
    "emulator_engine": "pure_numpy_density_matrix",
    "fidelity_1q": 0.9935,
    "p_depol": 0.0065,
    "qiskit_dependency_in_engine": false,
    "rows": [
      {
        "S2_est": 1.0,
        "S2_std": 0.03444692944847617,
        "S2_theory": 1.0,
        "k": 1,
        "n_shadows": 600,
        "purity_est": 0.5,
        "purity_exact": 0.5000000000000149,
        "status": "OK",
        "subset": [
          0
        ]
      },
      {
        "S2_est": 2.0,
        "S2_std": 0.047831072323182795,
        "S2_theory": 2.0,
        "k": 2,
        "n_shadows": 3200,
        "purity_est": 0.25,
        "purity_exact": 0.2500000000000073,
        "status": "OK",
        "subset": [
          0,
          1
        ]
      },
      {
        "S2_est": 2.051851280620311,
        "S2_std": 0.08026241026234825,
        "S2_theory": 2.0,
        "k": 3,
        "n_shadows": 9600,
        "purity_est": 0.2411744061881446,
        "purity_exact": 0.24363921646745984,
        "status": "OK",
        "subset": [
          0,
          1,
          2
        ]
      },
      {
        "S2_est": -0.0,
        "S2_std": 19.120826040815498,
        "S2_theory": 1.0,
        "k": 4,
        "n_shadows": 64,
        "purity_est": 1.0,
        "purity_exact": 0.474666004693,
        "status": "OK",
        "subset": [
          0,
          1,
          2,
          3
        ]
      }
    ],
    "seed": 42,
    "timing_breakdown": {
      "T_codificação": 0.207597401,
      "T_execução": 6.541516064,
      "T_mitigação": 0.0,
      "T_preparação": 0.0,
      "T_pós-processamento": 3.403e-06,
      "T_total": 6.749116868
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "d4dcf522069c1dc4f57f02e3346f14108e5b9a241b103987942908c210b623d9",
    "signature_hex": "d4dcf522069c1dc4f57f02e3346f14108e5b9a241b103987942908c210b623d9",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.6.0",
  "seed": 42,
  "shots": 13464
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_vqe_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "0ab357300568e13e9b394e70e90a0a807af506edc807215019c6b66803da9d02",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "9c81929c90cc8fc58ce21851daf1b8b225e3ff0eee07839ffc121659a438719a",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "absolute_error": 8.948233709560327e-09,
    "ansatz_layers": 2,
    "benchmark": "vqe",
    "circuit_name": "vqe_ising_1d_2q",
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 2,
      "physical_qubits": 2
    },
    "counts": {
      "00": 416,
      "01": 1571,
      "10": 1678,
      "11": 431
    },
    "counts_total": 4,
    "disclaimer": "AVISO EPISTEMICO ANTI-HYPE: benchmark variacional executado em simulador statevector ideal em NumPy puro (local_aer_ideal) sobre problema de pequeno porte com referencia classica exata; nao demonstra vantagem quantica, nao substitui avaliacao sob ruido (local_aer_noisy) nem hardware QPU real, e nao e elegivel como prova de autoridade (authority_eligible=false).",
    "energy": -1.7204650444602914,
    "exact_ground_energy": -1.720465053408525,
    "gate_count": 8,
    "hamiltonian_name": "ising_1d_2q",
    "iterations": 312,
    "num_qubits": 2,
    "oracle_engine": "pure_numpy_linear_algebra",
    "qiskit_dependency_in_engine": false,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.87797714,
      "T_mitigação": 0.0,
      "T_preparação": 0.000648604,
      "T_pós-processamento": 4.3355e-05,
      "T_total": 0.878669099
    },
    "tolerance": 0.001
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "0ab357300568e13e9b394e70e90a0a807af506edc807215019c6b66803da9d02",
    "signature_hex": "0ab357300568e13e9b394e70e90a0a807af506edc807215019c6b66803da9d02",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.6.0",
  "seed": 42,
  "shots": 4096
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_qaoa_maxcut_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "2da8f51beb8b72cebd30dbdf311a9cbe39df7d555c2d68fab5f0786c50d3441a",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "79767a2a6da74af137667b24d1d9db7fcec873dbefcd7ed7f9aa4e58568ce4df",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "approximation_ratio": 0.9243790248061995,
    "benchmark": "qaoa_maxcut",
    "circuit_name": "qaoa_maxcut_4v_p1",
    "codesign_budget": {
      "code_distance": 1,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 4,
      "physical_qubits": 4
    },
    "counts": {
      "0000": 32,
      "0001": 124,
      "0010": 121,
      "0011": 549,
      "0100": 130,
      "0101": 508,
      "0110": 486,
      "0111": 110,
      "1000": 118,
      "1001": 496,
      "1010": 503,
      "1011": 153,
      "1100": 490,
      "1101": 127,
      "1110": 122,
      "1111": 27
    },
    "counts_total": 16,
    "disclaimer": "AVISO EPISTEMICO ANTI-HYPE: benchmark variacional executado em simulador statevector ideal em NumPy puro (local_aer_ideal) sobre problema de pequeno porte com referencia classica exata; nao demonstra vantagem quantica, nao substitui avaliacao sob ruido (local_aer_noisy) nem hardware QPU real, e nao e elegivel como prova de autoridade (authority_eligible=false).",
    "exact_max_cut": 4.0,
    "expected_cut": 3.697516099224798,
    "gate_count": 26,
    "iterations": 240,
    "min_approximation_ratio": 0.85,
    "num_edges": 6,
    "num_qubits": 4,
    "num_vertices": 4,
    "oracle_engine": "pure_numpy_linear_algebra",
    "p_layers": 1,
    "qiskit_dependency_in_engine": false,
    "timing_breakdown": {
      "T_codificação": 0.0,
      "T_execução": 0.844274263,
      "T_mitigação": 0.0,
      "T_preparação": 0.000164254,
      "T_pós-processamento": 0.000128015,
      "T_total": 0.844566532
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "2da8f51beb8b72cebd30dbdf311a9cbe39df7d555c2d68fab5f0786c50d3441a",
    "signature_hex": "2da8f51beb8b72cebd30dbdf311a9cbe39df7d555c2d68fab5f0786c50d3441a",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.6.0",
  "seed": 42,
  "shots": 4096
}"#,
    },
];

#[test]
fn python_rust_byte_for_byte_parity_across_all_quantum_modules() {
    let mut ideal_count = 0usize;
    let mut noisy_count = 0usize;

    for vector in PYTHON_GOLDEN_VECTORS {
        let envelope = parse_and_validate_quantum_envelope(vector.raw_json.as_bytes())
            .unwrap_or_else(|err| {
                panic!(
                    "golden vector Python '{}' deveria passar em Rust: {err}",
                    vector.module
                )
            });

        assert_eq!(
            envelope.schema_version, QUANTUM_ENVELOPE_SCHEMA_VERSION,
            "schema_version divergente em '{}'",
            vector.module
        );
        assert_eq!(
            envelope.execution_regime, vector.expected_regime,
            "execution_regime divergente em '{}'",
            vector.module
        );
        assert!(
            !envelope.authority_eligible,
            "authority_eligible deve permanecer false em '{}'",
            vector.module
        );
        assert!(
            envelope.payload.contains_key("timing_breakdown"),
            "payload.timing_breakdown ausente no golden vector '{}'",
            vector.module
        );
        assert!(
            envelope.payload.contains_key("codesign_budget"),
            "payload.codesign_budget ausente no golden vector '{}'",
            vector.module
        );

        let rust_sha256 = compute_provenance_payload_sha256(&envelope);
        assert_eq!(
            rust_sha256, vector.expected_payload_sha256,
            "paridade SHA-256 Python↔Rust quebrada em '{}'",
            vector.module
        );
        assert_eq!(
            envelope.provenance_signature.payload_sha256, rust_sha256,
            "payload_sha256 assinado diverge do digest Rust em '{}'",
            vector.module
        );

        match envelope.execution_regime {
            QuantumExecutionRegime::LocalAerIdeal => {
                assert!(!envelope.noise_model_applied);
                ideal_count += 1;
            }
            QuantumExecutionRegime::LocalAerNoisy => {
                assert!(envelope.noise_model_applied);
                assert!(envelope.calibration_timestamp.is_some());
                noisy_count += 1;
            }
            _ => {}
        }
    }

    assert!(
        ideal_count >= 9,
        "esperados ao menos 9 golden vectors local_aer_ideal, obtidos {ideal_count}"
    );
    assert!(
        noisy_count >= 2,
        "esperados ao menos 2 golden vectors local_aer_noisy, obtidos {noisy_count}"
    );
}

#[test]
fn rejects_authority_eligible_true_fail_closed() {
    let mut val: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    val.as_object_mut().expect("objeto raiz").insert(
        "authority_eligible".to_string(),
        serde_json::Value::Bool(true),
    );

    let err = parse_and_validate_quantum_envelope(val.to_string().as_bytes())
        .expect_err("authority_eligible=true deve falhar fechado");
    assert_eq!(err, QuantumEnvelopeError::AuthorityEligibleForbidden);
}

#[test]
fn rejects_local_aer_noisy_without_calibration_timestamp_fail_closed() {
    let noisy_vector = PYTHON_GOLDEN_VECTORS
        .iter()
        .find(|v| v.expected_regime == QuantumExecutionRegime::LocalAerNoisy)
        .expect("golden vector local_aer_noisy presente");

    let mut val: serde_json::Value =
        serde_json::from_str(noisy_vector.raw_json).expect("JSON válido");
    val.as_object_mut()
        .expect("objeto raiz")
        .insert("calibration_timestamp".to_string(), serde_json::Value::Null);

    let err = parse_and_validate_quantum_envelope(val.to_string().as_bytes())
        .expect_err("local_aer_noisy sem calibration_timestamp deve falhar fechado");
    assert_eq!(
        err,
        QuantumEnvelopeError::MissingCalibrationTimestamp("local_aer_noisy")
    );
}

#[test]
fn rejects_tampered_payload_sha256_duplicate_keys_and_regime_mismatches() {
    // 1. Alteração de shots sem recalcular payload_sha256 deve falhar na proveniência.
    let mut tampered: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    tampered
        .as_object_mut()
        .expect("objeto raiz")
        .insert("shots".to_string(), serde_json::Value::Number(9999.into()));
    let err = parse_and_validate_quantum_envelope(tampered.to_string().as_bytes())
        .expect_err("payload_sha256 divergente deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::PayloadIntegrityMismatch { .. }
    ));

    // 2. Contrabando de chave duplicada em JSON.
    let dup_json = r#"{"execution_regime":"local_aer_ideal","authority_eligible":false,"authority_eligible":true}"#;
    let err = parse_and_validate_quantum_envelope(dup_json.as_bytes())
        .expect_err("chave duplicada deve falhar fechado");
    assert!(matches!(err, QuantumEnvelopeError::InvalidJson(_)));

    // 3. Provedor incompatível com regime local_aer_noisy.
    let noisy_vector = PYTHON_GOLDEN_VECTORS
        .iter()
        .find(|v| v.expected_regime == QuantumExecutionRegime::LocalAerNoisy)
        .expect("golden vector local_aer_noisy presente");
    let mut mismatch: serde_json::Value =
        serde_json::from_str(noisy_vector.raw_json).expect("JSON válido");
    mismatch.as_object_mut().expect("objeto raiz").insert(
        "provider".to_string(),
        serde_json::Value::String("qiskit_statevector_sampler".to_string()),
    );
    let err = parse_and_validate_quantum_envelope(mismatch.to_string().as_bytes())
        .expect_err("provider incompatível com local_aer_noisy deve falhar fechado");
    assert_eq!(
        err,
        QuantumEnvelopeError::ProviderRegimeMismatch {
            regime: "local_aer_noisy",
            provider: "qiskit_statevector_sampler",
        }
    );
}

#[test]
fn enforces_independent_verification_barrier_on_real_python_envelope() {
    let envelope =
        parse_and_validate_quantum_envelope(PYTHON_GOLDEN_VECTORS[1].raw_json.as_bytes())
            .expect("golden vector local_aer_noisy válido");

    // Sem recibo independente -> negado.
    let err = require_independent_verification_for_authority(&envelope, None)
        .expect_err("sem recibo independente deve falhar fechado");
    assert_eq!(
        err,
        QuantumEnvelopeError::AuthorityProofDeniedWithoutIndependentVerification
    );

    // Com recibo vinculado ao payload_sha256 real emitido por Python -> aceito.
    let receipt = IndependentVerificationReceipt {
        verifier_id: "arkhe-independent-verifier-parity-test".to_string(),
        evidence_digest_sha256: PYTHON_GOLDEN_VECTORS[1].expected_payload_sha256.to_string(),
    };
    let accepted = require_independent_verification_for_authority(&envelope, Some(&receipt))
        .expect("recibo independente vinculado ao digest Python deve ser aceito");
    assert_eq!(accepted.verifier_id, receipt.verifier_id);
}

#[test]
fn test_rejects_tampered_payload_without_resign() {
    // Mutar payload.fidelity e injetar payload.fake_claim sem re-assinar deve falhar fechado.
    let mut val: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[4].raw_json).expect("JSON válido");
    let payload = val["payload"].as_object_mut().expect("objeto payload");
    payload.insert("fidelity".to_string(), serde_json::json!(0.999999));
    payload.insert("fake_claim".to_string(), serde_json::json!("forged_qpu"));

    let err = parse_and_validate_quantum_envelope(val.to_string().as_bytes())
        .expect_err("mutação de payload sem re-assinar deve ser rejeitada");
    assert!(matches!(
        err,
        QuantumEnvelopeError::PayloadIntegrityMismatch { .. }
    ));
}

#[test]
fn test_rejects_plasma_noise_in_ideal_regime() {
    // Injetar plasma_noise=true em local_aer_ideal deve ser rejeitado fail-closed.
    let mut with_plasma: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    with_plasma["payload"]
        .as_object_mut()
        .expect("objeto payload")
        .insert("plasma_noise".to_string(), serde_json::Value::Bool(true));
    let err = parse_and_validate_quantum_envelope(with_plasma.to_string().as_bytes())
        .expect_err("plasma_noise=true em local_aer_ideal deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(_)
    ));

    // Injetar density_perturb=0.25 em local_aer_ideal também deve ser rejeitado fail-closed.
    let mut with_density: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    with_density["payload"]
        .as_object_mut()
        .expect("objeto payload")
        .insert("density_perturb".to_string(), serde_json::json!(0.25));
    let err = parse_and_validate_quantum_envelope(with_density.to_string().as_bytes())
        .expect_err("density_perturb > 0 em local_aer_ideal deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(_)
    ));
}

#[test]
fn test_rejects_tampered_historical_circuit_source_and_forbidden_patterns() {
    let historical_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../python/packages/arkhe-quantum-validator/historical");
    for name in [
        "circuit_513_encoding.envelope.json",
        "grover_6_011001.envelope.json",
        "grover_6_011001_nisq_noisy_archive.envelope.json",
    ] {
        let raw = std::fs::read(historical_dir.join(name))
            .unwrap_or_else(|e| panic!("falha ao ler {name}: {e}"));
        let parsed = parse_and_validate_quantum_envelope(&raw)
            .unwrap_or_else(|e| panic!("envelope histórico {name} v1.1.0 deve passar: {e}"));
        assert_eq!(parsed.schema_version, QUANTUM_ENVELOPE_SCHEMA_VERSION);
        assert!(!parsed.authority_eligible);
    }

    // Adulteração de payload.circuit_source em envelope histórico -> HistoricalCircuitHashMismatch.
    let raw = std::fs::read_to_string(historical_dir.join("circuit_513_encoding.envelope.json"))
        .expect("leitura do envelope histórico");
    let mut tampered: serde_json::Value = serde_json::from_str(&raw).expect("JSON válido");
    tampered["payload"]["circuit_source"] =
        serde_json::Value::String("OPENQASM 2.0;\nqreg q[1];\nx q[0];\n".to_string());
    let err = parse_and_validate_quantum_envelope(tampered.to_string().as_bytes())
        .expect_err("adulteração de circuit_source em arquivo histórico deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::HistoricalCircuitHashMismatch(_)
    ));

    // Padrão proibido (puzzle 71) em envelope histórico re-selado -> HistoricalCircuitHashMismatch.
    let mut with_forbidden: serde_json::Value = serde_json::from_str(&raw).expect("JSON válido");
    with_forbidden["payload"]
        .as_object_mut()
        .expect("payload")
        .insert("note".to_string(), serde_json::json!("ref Puzzle 71"));
    let err = parse_and_validate_quantum_envelope(with_forbidden.to_string().as_bytes())
        .expect_err("padrão proibido em arquivo histórico deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::HistoricalCircuitHashMismatch(_)
    ));
}

#[test]
fn test_rejects_legacy_v1_0_0_envelope_fail_closed() {
    let mut legacy: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    legacy
        .as_object_mut()
        .expect("objeto raiz")
        .insert("schema_version".to_string(), serde_json::json!("1.0.0"));
    let err = parse_and_validate_quantum_envelope(legacy.to_string().as_bytes())
        .expect_err("schema_version 1.0.0 sem vínculo de payload deve ser rejeitada");
    assert_eq!(
        err,
        QuantumEnvelopeError::UnsupportedSchemaVersion("1.0.0".to_string())
    );
}

const PYTHON_513_TIMING_AND_CODESIGN_VECTOR: &str = r#"{
  "authority_eligible": false,
  "backend_name": "qiskit_statevector_513_verifier",
  "calibration_timestamp": null,
  "circuit_hash": "5faf5e3299eba97134a8c4df7c3809b34ca03843a5ddfbb4f372f74a0e5878c6",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "all_stabilizers_pass": true,
    "code": "[[5,1,3]]",
    "codesign_budget": {
      "code_distance": 3,
      "decoder_latency_budget_us": 2.0,
      "erasure_conversion_fraction": 0.0,
      "erasure_model": "none",
      "logical_cycle_budget_us": 10.0,
      "logical_qubits": 1,
      "physical_qubits": 5
    },
    "gate_count": 32,
    "logical_bit": 0,
    "num_qubits": 5,
    "timing_breakdown": {
      "T_codificação": 0.0008,
      "T_execução": 0.0045,
      "T_mitigação": 0.0,
      "T_preparação": 0.0012,
      "T_pós-processamento": 0.0005,
      "T_total": 0.007
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "cd29a86b1c2cfc57eebbf81142c4b4261ec9ffe5bc806f02c0ad88d5a9bc2366",
    "signature_hex": "cd29a86b1c2cfc57eebbf81142c4b4261ec9ffe5bc806f02c0ad88d5a9bc2366",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-qec-513"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 42,
  "shots": 1
}"#;

#[test]
fn python_rust_parity_accepts_timing_breakdown_and_codesign_budget() {
    let env = parse_and_validate_quantum_envelope(PYTHON_513_TIMING_AND_CODESIGN_VECTOR.as_bytes())
        .expect("envelope com timing_breakdown (QNT-08) e codesign_budget válidos deve passar");
    assert_eq!(
        compute_provenance_payload_sha256(&env),
        "cd29a86b1c2cfc57eebbf81142c4b4261ec9ffe5bc806f02c0ad88d5a9bc2366"
    );
    assert!(!env.authority_eligible);
}

#[test]
fn rejects_invalid_timing_breakdown_vectors_fail_closed() {
    let base: serde_json::Value =
        serde_json::from_str(PYTHON_513_TIMING_AND_CODESIGN_VECTOR).expect("JSON válido");

    // 1. Parcela obrigatória ausente (T_mitigação)
    let mut missing = base.clone();
    missing["payload"]["timing_breakdown"]
        .as_object_mut()
        .expect("timing_breakdown")
        .remove("T_mitigação");
    let err = parse_and_validate_quantum_envelope(missing.to_string().as_bytes())
        .expect_err("omissão de T_mitigação deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));

    // 2. Campo desconhecido em timing_breakdown
    let mut extra = base.clone();
    extra["payload"]["timing_breakdown"]
        .as_object_mut()
        .expect("timing_breakdown")
        .insert("T_extra".to_string(), serde_json::json!(0.0));
    let err = parse_and_validate_quantum_envelope(extra.to_string().as_bytes())
        .expect_err("campo extra em timing_breakdown deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));

    // 3. Parcela negativa
    let mut negative = base.clone();
    negative["payload"]["timing_breakdown"]["T_execução"] = serde_json::json!(-0.001);
    let err = parse_and_validate_quantum_envelope(negative.to_string().as_bytes())
        .expect_err("parcela negativa em timing_breakdown deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));

    // 4. T_total divergente da soma das 5 parcelas
    let mut mismatch = base.clone();
    mismatch["payload"]["timing_breakdown"]["T_total"] = serde_json::json!(0.005);
    let err = parse_and_validate_quantum_envelope(mismatch.to_string().as_bytes())
        .expect_err("T_total divergente da soma das parcelas deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));
}

#[test]
fn rejects_invalid_codesign_budget_vectors_fail_closed() {
    let base: serde_json::Value =
        serde_json::from_str(PYTHON_513_TIMING_AND_CODESIGN_VECTOR).expect("JSON válido");

    // 1. Campo obrigatório ausente (code_distance)
    let mut missing = base.clone();
    missing["payload"]["codesign_budget"]
        .as_object_mut()
        .expect("codesign_budget")
        .remove("code_distance");
    let err = parse_and_validate_quantum_envelope(missing.to_string().as_bytes())
        .expect_err("ausência de code_distance deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 2. physical_qubits < logical_qubits
    let mut bad_qubits = base.clone();
    bad_qubits["payload"]["codesign_budget"]["physical_qubits"] = serde_json::json!(1);
    bad_qubits["payload"]["codesign_budget"]["logical_qubits"] = serde_json::json!(2);
    let err = parse_and_validate_quantum_envelope(bad_qubits.to_string().as_bytes())
        .expect_err("physical_qubits < logical_qubits deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 3. decoder_latency_budget_us > logical_cycle_budget_us
    let mut bad_decoder = base.clone();
    bad_decoder["payload"]["codesign_budget"]["decoder_latency_budget_us"] =
        serde_json::json!(12.0);
    let err = parse_and_validate_quantum_envelope(bad_decoder.to_string().as_bytes())
        .expect_err("decoder_latency_budget_us > logical_cycle_budget_us deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 4. erasure_model='none' com erasure_conversion_fraction > 0
    let mut bad_erasure_none = base.clone();
    bad_erasure_none["payload"]["codesign_budget"]["erasure_conversion_fraction"] =
        serde_json::json!(0.2);
    let err = parse_and_validate_quantum_envelope(bad_erasure_none.to_string().as_bytes())
        .expect_err("erasure_model='none' com fração > 0 deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 5. erasure_model != 'none' com erasure_conversion_fraction == 0
    let mut bad_erasure_heralded = base.clone();
    bad_erasure_heralded["payload"]["codesign_budget"]["erasure_model"] =
        serde_json::json!("dual_rail_heralded");
    bad_erasure_heralded["payload"]["codesign_budget"]["erasure_conversion_fraction"] =
        serde_json::json!(0.0);
    let err = parse_and_validate_quantum_envelope(bad_erasure_heralded.to_string().as_bytes())
        .expect_err("erasure_model != 'none' com fração 0 deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 6. Campo desconhecido em codesign_budget
    let mut extra = base.clone();
    extra["payload"]["codesign_budget"]
        .as_object_mut()
        .expect("codesign_budget")
        .insert("unexpected".to_string(), serde_json::json!(true));
    let err = parse_and_validate_quantum_envelope(extra.to_string().as_bytes())
        .expect_err("campo extra em codesign_budget deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));
}

#[test]
fn test_rejects_nfc_colliding_keys_in_payload_f01() {
    let raw = PYTHON_GOLDEN_VECTORS[0].raw_json.replacen(
        "\"counts_total\": 2,",
        "\"caf\\u00e9\": 1, \"cafe\\u0301\": 2, \"counts_total\": 2,",
        1,
    );
    let err = parse_and_validate_quantum_envelope(raw.as_bytes())
        .expect_err("colisão de chaves Unicode NFC em payload deve falhar fechado (F0.1)");
    assert!(matches!(err, QuantumEnvelopeError::InvalidJson(_)));
}

#[test]
fn test_rejects_non_ascii_unicode_digits_in_rfc3339_timestamps() {
    let arabic_indic_ts = "٢٠٢٧-٠١-٠٢T١٢:٠٠:٠٠Z";

    // 1. calibration_timestamp com dígitos arábicos-índicos
    let noisy_vector = PYTHON_GOLDEN_VECTORS
        .iter()
        .find(|v| v.expected_regime == QuantumExecutionRegime::LocalAerNoisy)
        .expect("golden vector local_aer_noisy presente");
    let mut bad_cal: serde_json::Value =
        serde_json::from_str(noisy_vector.raw_json).expect("JSON válido");
    bad_cal["calibration_timestamp"] = serde_json::Value::String(arabic_indic_ts.to_string());
    let err = parse_and_validate_quantum_envelope(bad_cal.to_string().as_bytes())
        .expect_err("calibration_timestamp com dígitos Unicode não-ASCII deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidProvenanceSignature(_)
    ));

    // 2. provenance_signature.signed_at com dígitos arábicos-índicos
    let mut bad_signed: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    bad_signed["provenance_signature"]["signed_at"] =
        serde_json::Value::String(arabic_indic_ts.to_string());
    let err = parse_and_validate_quantum_envelope(bad_signed.to_string().as_bytes())
        .expect_err("signed_at com dígitos Unicode não-ASCII deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidProvenanceSignature(_)
    ));
}

#[test]
fn test_rejects_lone_surrogate_with_typed_quantum_envelope_error() {
    let raw = PYTHON_GOLDEN_VECTORS[0].raw_json.replacen(
        "\"counts_total\": 2,",
        "\"bad_surrogate\": \"\\ud800\", \"counts_total\": 2,",
        1,
    );
    let err = parse_and_validate_quantum_envelope(raw.as_bytes())
        .expect_err("lone surrogate \\ud800 deve falhar fechado com QuantumEnvelopeError tipado");
    assert!(matches!(err, QuantumEnvelopeError::InvalidJson(_)));
}
