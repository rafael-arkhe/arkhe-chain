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
            "fb4edf93b9b6fbf8ec617be94c5ef80e4ace986521e80db6bf39f874389232db",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 2,
      "realtime_decode_feasible": null
    },
    "counts_total": 2,
    "timing_breakdown": {
      "t_encoding_ms": 0.0,
      "t_execution_ms": 3.623877000336506,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 2.0509669998318714,
      "t_preparation_ms": 0.007196999831649009,
      "t_total_ms": 5.6820410000000265
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "fb4edf93b9b6fbf8ec617be94c5ef80e4ace986521e80db6bf39f874389232db",
    "signature_hex": "fb4edf93b9b6fbf8ec617be94c5ef80e4ace986521e80db6bf39f874389232db",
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
            "b97f7c493d07c4b9ff065438b88f74677d08013af7f11e7c5dd661cb1a5f16c3",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 2,
      "realtime_decode_feasible": null
    },
    "counts_total": 2,
    "timing_breakdown": {
      "t_encoding_ms": 0.0,
      "t_execution_ms": 7.513808000112476,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 1.1818130001302052,
      "t_preparation_ms": 0.20899699984511244,
      "t_total_ms": 8.904618000087794
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "b97f7c493d07c4b9ff065438b88f74677d08013af7f11e7c5dd661cb1a5f16c3",
    "signature_hex": "b97f7c493d07c4b9ff065438b88f74677d08013af7f11e7c5dd661cb1a5f16c3",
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
            "515a36251e986005dc767d1b8ee6a0684feea96cd2bff7d83f4101e64d4997dc",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 5,
      "realtime_decode_feasible": null
    },
    "counts_total": 1,
    "n_est": 4,
    "simulation_mode": "ideal_statevector",
    "timing_breakdown": {
      "t_encoding_ms": 0.0,
      "t_execution_ms": 10.495604999960051,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 2.0930410000801203,
      "t_preparation_ms": 0.6078840001464414,
      "t_total_ms": 13.196530000186613
    },
    "unitary_phase": 0.25
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "515a36251e986005dc767d1b8ee6a0684feea96cd2bff7d83f4101e64d4997dc",
    "signature_hex": "515a36251e986005dc767d1b8ee6a0684feea96cd2bff7d83f4101e64d4997dc",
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
            "b4043c8b914cb051db3ac38a599bacf60545cae31e6075e5f0445bbc5039ef20",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 2,
      "realtime_decode_feasible": null
    },
    "dataset_regime": "sint\u00e9tico",
    "fitted": false,
    "n_qubits": 2,
    "timing_breakdown": {
      "t_encoding_ms": 0.0,
      "t_execution_ms": 0.00028399972507031634,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 1.6435120001005998,
      "t_preparation_ms": 0.0021880000531382393,
      "t_total_ms": 1.6459839998788084
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "b4043c8b914cb051db3ac38a599bacf60545cae31e6075e5f0445bbc5039ef20",
    "signature_hex": "b4043c8b914cb051db3ac38a599bacf60545cae31e6075e5f0445bbc5039ef20",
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
            "c77e204ea1b36629e90732f998c82361c20ec1def665cf7d28eb006b89dec9ca",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 5,
      "realtime_decode_feasible": null
    },
    "counts_total": 6,
    "decomposition": "ancilla",
    "fidelity": 0.9765625,
    "is_resilient": true,
    "iters": 3,
    "marked_state": "1010",
    "timing_breakdown": {
      "t_encoding_ms": 0.0,
      "t_execution_ms": 6.20921699965038,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 1.9363870001143368,
      "t_preparation_ms": 25.313106000339758,
      "t_total_ms": 33.458710000104475
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "c77e204ea1b36629e90732f998c82361c20ec1def665cf7d28eb006b89dec9ca",
    "signature_hex": "c77e204ea1b36629e90732f998c82361c20ec1def665cf7d28eb006b89dec9ca",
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
            "e6e7f1f5417d1c5a70a0b25b70f7892d66698822e27e8039ab83afd379db3324",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 4,
      "realtime_decode_feasible": null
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
      "t_encoding_ms": 0.0,
      "t_execution_ms": 11.299086000235548,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 7.068562999847927,
      "t_preparation_ms": 8.71423800026605,
      "t_total_ms": 27.081887000349525
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "e6e7f1f5417d1c5a70a0b25b70f7892d66698822e27e8039ab83afd379db3324",
    "signature_hex": "e6e7f1f5417d1c5a70a0b25b70f7892d66698822e27e8039ab83afd379db3324",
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
            "2364dc40226f2d484e891a93ced89ba47426bf63559665e9409a6d5a0728e105",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 2,
      "realtime_decode_feasible": null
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
      "t_encoding_ms": 0.0,
      "t_execution_ms": 0.37965199999234756,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.0034479999158065766,
      "t_preparation_ms": 0.0,
      "t_total_ms": 0.38309999990815413
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "2364dc40226f2d484e891a93ced89ba47426bf63559665e9409a6d5a0728e105",
    "signature_hex": "2364dc40226f2d484e891a93ced89ba47426bf63559665e9409a6d5a0728e105",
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
            "64c7ac9f74c69c53ee7270095227c06c556584914caabe517598729bd44ddbf5",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 1,
      "physical_error_rate": 0.0,
      "physical_qubits": 5,
      "realtime_decode_feasible": false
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
      "t_encoding_ms": 0.000515000010636868,
      "t_execution_ms": 2.7831989996229822,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 1.0147480002160592,
      "t_preparation_ms": 0.0,
      "t_total_ms": 3.7984619998496783
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "64c7ac9f74c69c53ee7270095227c06c556584914caabe517598729bd44ddbf5",
    "signature_hex": "64c7ac9f74c69c53ee7270095227c06c556584914caabe517598729bd44ddbf5",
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
            "a5dbdac8f230c6ea8fee1a7e6469407e89f97aa8d8fdceb7b8eada0d3249424d",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 5,
      "realtime_decode_feasible": null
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
      "t_encoding_ms": 0.0,
      "t_execution_ms": 188.20741500030636,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.9070490000340214,
      "t_preparation_ms": 0.0,
      "t_total_ms": 189.11446400034038
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "a5dbdac8f230c6ea8fee1a7e6469407e89f97aa8d8fdceb7b8eada0d3249424d",
    "signature_hex": "a5dbdac8f230c6ea8fee1a7e6469407e89f97aa8d8fdceb7b8eada0d3249424d",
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
            "d8501a5e6a417028b77bd0dc96288246c08dcc4025eac66cecbd9e836d437fec",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 1,
      "physical_error_rate": 0.0,
      "physical_qubits": 5,
      "realtime_decode_feasible": false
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
      "t_encoding_ms": 1.134250000177417,
      "t_execution_ms": 6554.515297999842,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.003458000264799921,
      "t_preparation_ms": 0.0,
      "t_total_ms": 6555.653006000284
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "d8501a5e6a417028b77bd0dc96288246c08dcc4025eac66cecbd9e836d437fec",
    "signature_hex": "d8501a5e6a417028b77bd0dc96288246c08dcc4025eac66cecbd9e836d437fec",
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
            "99546744c0d11581181be4dd7b93cdaa83e06a6f7acdfbdccba61a8b842d12de",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 1,
      "physical_error_rate": 0.0065,
      "physical_qubits": 5,
      "realtime_decode_feasible": false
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
      "t_encoding_ms": 207.59740099992996,
      "t_execution_ms": 6541.516064000007,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.0034029999369522557,
      "t_preparation_ms": 0.0,
      "t_total_ms": 6749.116867999874
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "99546744c0d11581181be4dd7b93cdaa83e06a6f7acdfbdccba61a8b842d12de",
    "signature_hex": "99546744c0d11581181be4dd7b93cdaa83e06a6f7acdfbdccba61a8b842d12de",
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
            "c5d3b6a5edeb3315ad9297f2d38c17991a2920deac3a2c213674e1dead3efb01",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 2,
      "realtime_decode_feasible": null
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
      "t_encoding_ms": 0.0,
      "t_execution_ms": 877.9771399999845,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.043354999888833845,
      "t_preparation_ms": 0.6486040001618676,
      "t_total_ms": 878.6690990000352
    },
    "tolerance": 0.001
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "c5d3b6a5edeb3315ad9297f2d38c17991a2920deac3a2c213674e1dead3efb01",
    "signature_hex": "c5d3b6a5edeb3315ad9297f2d38c17991a2920deac3a2c213674e1dead3efb01",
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
            "6f7f1424a31afaeec26ce2283cc8adbf0424b862ef4558e60e044e27b03532e4",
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
      "decoder_latency_us": null,
      "erasure_rate": 0.0,
      "logical_cycle_time_us": null,
      "logical_qubits": 0,
      "physical_error_rate": 0.0,
      "physical_qubits": 4,
      "realtime_decode_feasible": null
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
      "t_encoding_ms": 0.0,
      "t_execution_ms": 844.2742629999884,
      "t_mitigation_ms": 0.0,
      "t_postprocessing_ms": 0.1280149999729474,
      "t_preparation_ms": 0.1642540000830195,
      "t_total_ms": 844.5665320000444
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "6f7f1424a31afaeec26ce2283cc8adbf0424b862ef4558e60e044e27b03532e4",
    "signature_hex": "6f7f1424a31afaeec26ce2283cc8adbf0424b862ef4558e60e044e27b03532e4",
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

#[test]
fn rejects_invalid_timing_breakdown_fail_closed() {
    // 1. Soma inconsistente acima de 1e-6 ms.
    let mut bad_sum: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    bad_sum["payload"].as_object_mut().expect("payload").insert(
        "timing_breakdown".to_string(),
        serde_json::json!({
            "t_preparation_ms": 1.0,
            "t_encoding_ms": 0.5,
            "t_execution_ms": 2.0,
            "t_mitigation_ms": 0.0,
            "t_postprocessing_ms": 0.25,
            "t_total_ms": 3.76
        }),
    );
    let err = parse_and_validate_quantum_envelope(bad_sum.to_string().as_bytes())
        .expect_err("soma inconsistente em timing_breakdown deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));

    // 2. Valor negativo em parcela.
    let mut negative: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    negative["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "timing_breakdown".to_string(),
            serde_json::json!({
                "t_preparation_ms": -0.1,
                "t_encoding_ms": 0.0,
                "t_execution_ms": 0.5,
                "t_mitigation_ms": 0.0,
                "t_postprocessing_ms": 0.0,
                "t_total_ms": 0.4
            }),
        );
    let err = parse_and_validate_quantum_envelope(negative.to_string().as_bytes())
        .expect_err("valor negativo em timing_breakdown deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));

    // 3. Campo extra (additionalProperties=false).
    let mut extra: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    extra["payload"].as_object_mut().expect("payload").insert(
        "timing_breakdown".to_string(),
        serde_json::json!({
            "t_preparation_ms": 0.0,
            "t_encoding_ms": 0.0,
            "t_execution_ms": 1.0,
            "t_mitigation_ms": 0.0,
            "t_postprocessing_ms": 0.0,
            "t_total_ms": 1.0,
            "t_extra_ms": 0.0
        }),
    );
    let err = parse_and_validate_quantum_envelope(extra.to_string().as_bytes())
        .expect_err("campo extra em timing_breakdown deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidTimingBreakdown(_)
    ));
}

#[test]
fn rejects_invalid_codesign_budget_fail_closed() {
    // 1. physical_qubits < logical_qubits.
    let mut bad_qubits: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    bad_qubits["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "codesign_budget".to_string(),
            serde_json::json!({
                "physical_qubits": 3,
                "logical_qubits": 5,
                "code_distance": 3,
                "logical_cycle_time_us": null,
                "decoder_latency_us": null,
                "physical_error_rate": 0.0,
                "erasure_rate": 0.0,
                "realtime_decode_feasible": false
            }),
        );
    let err = parse_and_validate_quantum_envelope(bad_qubits.to_string().as_bytes())
        .expect_err("physical_qubits < logical_qubits deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 2. decoder_latency_us > logical_cycle_time_us com realtime_decode_feasible=true.
    let mut false_claim: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    false_claim["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "codesign_budget".to_string(),
            serde_json::json!({
                "physical_qubits": 5,
                "logical_qubits": 1,
                "code_distance": 3,
                "logical_cycle_time_us": 10.0,
                "decoder_latency_us": 15.0,
                "physical_error_rate": 0.001,
                "erasure_rate": 0.0,
                "realtime_decode_feasible": true
            }),
        );
    let err = parse_and_validate_quantum_envelope(false_claim.to_string().as_bytes())
        .expect_err("decoder_latency_us > logical_cycle_time_us com realtime_decode_feasible=true deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 3. realtime_decode_feasible=true sem decoder_latency_us e logical_cycle_time_us explícitos.
    let mut missing_latencies: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    missing_latencies["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "codesign_budget".to_string(),
            serde_json::json!({
                "physical_qubits": 5,
                "logical_qubits": 1,
                "code_distance": 3,
                "logical_cycle_time_us": null,
                "decoder_latency_us": null,
                "physical_error_rate": 0.0,
                "erasure_rate": 0.0,
                "realtime_decode_feasible": true
            }),
        );
    let err = parse_and_validate_quantum_envelope(missing_latencies.to_string().as_bytes())
        .expect_err("realtime_decode_feasible=true sem tempos explícitos deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 4. logical_qubits >= 1 e code_distance >= 3 com realtime_decode_feasible=null.
    let mut null_feasible: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    null_feasible["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "codesign_budget".to_string(),
            serde_json::json!({
                "physical_qubits": 5,
                "logical_qubits": 1,
                "code_distance": 3,
                "logical_cycle_time_us": null,
                "decoder_latency_us": null,
                "physical_error_rate": 0.0,
                "erasure_rate": 0.0,
                "realtime_decode_feasible": null
            }),
        );
    let err = parse_and_validate_quantum_envelope(null_feasible.to_string().as_bytes())
        .expect_err("realtime_decode_feasible=null com logical_qubits>=1 e code_distance>=3 deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));

    // 5. Campo extra em codesign_budget.
    let mut extra_budget: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    extra_budget["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "codesign_budget".to_string(),
            serde_json::json!({
                "physical_qubits": 4,
                "logical_qubits": 0,
                "code_distance": 1,
                "logical_cycle_time_us": null,
                "decoder_latency_us": null,
                "physical_error_rate": 0.0,
                "erasure_rate": 0.0,
                "realtime_decode_feasible": null,
                "forged_ft_claim": true
            }),
        );
    let err = parse_and_validate_quantum_envelope(extra_budget.to_string().as_bytes())
        .expect_err("campo extra em codesign_budget deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidCodesignBudget(_)
    ));
}
