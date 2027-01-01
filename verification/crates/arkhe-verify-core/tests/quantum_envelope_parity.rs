//! Testes de integração e paridade byte-a-byte Python↔Rust para
//! `arkhe_verify_core::quantum_envelope`.
//!
//! Valida golden vectors JSON reais emitidos pelos módulos quânticos Python
//! (`arkhe_rf` e `arkhe_quantum_validator`, regimes `local_aer_ideal` e
//! `local_aer_noisy`) via `parse_and_validate_quantum_envelope` e
//! `compute_provenance_payload_sha256`, além de casos negativos fail-closed.

use arkhe_verify_core::quantum_envelope::{
    compute_observational_payload_sha256, compute_provenance_payload_sha256,
    parse_and_validate_quantum_envelope, require_bound_observational_payload,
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
            "33ee2efba53cc56931b4a81cc9fb58668f00bdb791f4a08ce27c35bdf0cf98a2",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_sampler",
  "calibration_timestamp": null,
  "circuit_hash": "dd3c9a0f5ca76638791446e5eaea7dd2ebe950aa662d7cc57e7402acb0a5f8aa",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "counts_total": 2
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "33ee2efba53cc56931b4a81cc9fb58668f00bdb791f4a08ce27c35bdf0cf98a2",
    "signature_hex": "33ee2efba53cc56931b4a81cc9fb58668f00bdb791f4a08ce27c35bdf0cf98a2",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-statevector-sampler"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.quantum_envelope::AerSimulatorAdapter (local_aer_noisy)",
        expected_regime: QuantumExecutionRegime::LocalAerNoisy,
        expected_payload_sha256:
            "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": "2026-12-30T12:00:00Z",
  "circuit_hash": "dd3c9a0f5ca76638791446e5eaea7dd2ebe950aa662d7cc57e7402acb0a5f8aa",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_noisy",
  "noise_model_applied": true,
  "payload": {
    "counts_total": 2
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "signature_hex": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-aer-simulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.qpe_estimator::run_qpe",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "655d6cdd31f0a6ef86ce325b84fc93c1f7371bfa79446ae00d1fe8d19060602b",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_sampler",
  "calibration_timestamp": null,
  "circuit_hash": "336ea0c447d1090b9e0900e5ceaddbf043b6be4103047c8c47be4b3dde8529ac",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "counts_total": 1,
    "n_est": 4,
    "simulation_mode": "ideal_statevector",
    "unitary_phase": 0.25
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "655d6cdd31f0a6ef86ce325b84fc93c1f7371bfa79446ae00d1fe8d19060602b",
    "signature_hex": "655d6cdd31f0a6ef86ce325b84fc93c1f7371bfa79446ae00d1fe8d19060602b",
    "signed_at": "2026-12-31T14:00:44Z",
    "signer_id": "arkhe-rf-qpe-estimator"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 0,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_rf.quantum_pipeline::VQClassifier",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "26d29476357fb292e0d4715d62caea39f2b94b938ccd2188b52db7ab579ccf9f",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "statevector_exact",
  "calibration_timestamp": null,
  "circuit_hash": "02f37d5e967a8fdf95afef58b8a96dffd23b32415783085026b414c202e6bda3",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "dataset_regime": "sint\u00e9tico",
    "fitted": false,
    "n_qubits": 2
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "26d29476357fb292e0d4715d62caea39f2b94b938ccd2188b52db7ab579ccf9f",
    "signature_hex": "26d29476357fb292e0d4715d62caea39f2b94b938ccd2188b52db7ab579ccf9f",
    "signed_at": "2026-12-31T14:00:44Z",
    "signer_id": "arkhe-rf-vqc"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 3,
  "shots": 1
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.validator_v3::QuantumResilienceValidatorV3",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "090695bf6ce169dc01a129a3f682d43d6a4027fbf6a9e79e10f4339867ad855c",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": null,
  "circuit_hash": "80aae56718bf70476ec0aa5bdc20637016383f52a21512bfed423ee0028b39b0",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "counts_total": 6,
    "decomposition": "ancilla",
    "fidelity": 0.9765625,
    "is_resilient": true,
    "iters": 3,
    "marked_state": "1010"
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "090695bf6ce169dc01a129a3f682d43d6a4027fbf6a9e79e10f4339867ad855c",
    "signature_hex": "090695bf6ce169dc01a129a3f682d43d6a4027fbf6a9e79e10f4339867ad855c",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-v3"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3;qiskit-aer==0.18.4",
  "seed": 42,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.grover_corrected::run_grover",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "6f36e0f53fcbac07eeb26bc13f2eda875249a9620431c234e50c62812e68c8ae",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": null,
  "circuit_hash": "5b73a4fe64353b31c7afe09e5849f07ba63f11666a31f9f2fc918dd843320b76",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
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
    }
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "6f36e0f53fcbac07eeb26bc13f2eda875249a9620431c234e50c62812e68c8ae",
    "signature_hex": "6f36e0f53fcbac07eeb26bc13f2eda875249a9620431c234e50c62812e68c8ae",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-grover-corrected"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3;qiskit-aer==0.18.4",
  "seed": 42,
  "shots": 256
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.statevector_oracle::NumpyStatevectorOracle",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "12d8ce10a8af9db3d5f134b6aa5544e462fb0e0fb794a565b5365d91bb77f540",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "9e90ca6b8a70f97c72351e8167853a5528437004b4712da96f8e1a838e08e95f",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "benchmark": "qrng",
    "circuit_name": "qrng_2q",
    "counts": {
      "00": 38,
      "01": 35,
      "10": 29,
      "11": 26
    },
    "counts_total": 4,
    "gate_count": 2,
    "ideal_entropy_bits": 2.0,
    "max_abs_uniformity_bias": 0.046875,
    "num_qubits": 2,
    "oracle_engine": "pure_numpy_linear_algebra",
    "qiskit_dependency_in_engine": false,
    "shannon_entropy_bits": 1.9840700575445462
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "12d8ce10a8af9db3d5f134b6aa5544e462fb0e0fb794a565b5365d91bb77f540",
    "signature_hex": "12d8ce10a8af9db3d5f134b6aa5544e462fb0e0fb794a565b5365d91bb77f540",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.circuit_513_encoding::build_513_execution_envelope",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "ff808c8afaa1753f29083a30f89b287cd520f63eeecb3ae5b99ddf9dcec37edc",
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
    "gate_count": 32,
    "logical_bit": 0,
    "num_qubits": 5
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "ff808c8afaa1753f29083a30f89b287cd520f63eeecb3ae5b99ddf9dcec37edc",
    "signature_hex": "ff808c8afaa1753f29083a30f89b287cd520f63eeecb3ae5b99ddf9dcec37edc",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-qec-513"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 42,
  "shots": 1
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.estimator_s2_brydges_elben::estimate_s2_with_envelope",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "20479ac161ce5403c5a89806674553753be8f0f39ea7d9e599c2f1d75be69cfc",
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
    "estimator": "brydges_elben_2body_swap",
    "k": 2,
    "n_shadows": 16,
    "purity_est": 0.25,
    "qubits_A": [0, 1]
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "20479ac161ce5403c5a89806674553753be8f0f39ea7d9e599c2f1d75be69cfc",
    "signature_hex": "20479ac161ce5403c5a89806674553753be8f0f39ea7d9e599c2f1d75be69cfc",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-estimator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3;numpy==2.5.5",
  "seed": 42,
  "shots": 16
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_ideal)",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "3dc08e0f7fccf16de4fcccbdc5295b513b3b06bba0e52561ba64f654e8b1a174",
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
    "emulator_engine": "pure_numpy_density_matrix",
    "fidelity_1q": 1.0,
    "p_depol": 0.0,
    "qiskit_dependency_in_engine": false,
    "seed": 42
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "3dc08e0f7fccf16de4fcccbdc5295b513b3b06bba0e52561ba64f654e8b1a174",
    "signature_hex": "3dc08e0f7fccf16de4fcccbdc5295b513b3b06bba0e52561ba64f654e8b1a174",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 160
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_noisy)",
        expected_regime: QuantumExecutionRegime::LocalAerNoisy,
        expected_payload_sha256:
            "c7e34f09328a5172e9ee085312be9dcb2a3397661b8d3cae4de170d2c81371b1",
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
    "emulator_engine": "pure_numpy_density_matrix",
    "fidelity_1q": 0.9935,
    "p_depol": 0.0065,
    "qiskit_dependency_in_engine": false,
    "seed": 42
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "c7e34f09328a5172e9ee085312be9dcb2a3397661b8d3cae4de170d2c81371b1",
    "signature_hex": "c7e34f09328a5172e9ee085312be9dcb2a3397661b8d3cae4de170d2c81371b1",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 160
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_vqe_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "1a3eddb6cd0d0874834c777a6cfca1d5aa688f210f44fdd593cd72b7869a312c",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "e0bf437d5ef607aa41c8b6c52883ebf37f6a693a591e4f5a325398e0cd89f621",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "benchmark": "vqe",
    "circuit_name": "vqe_ising_1d_2q",
    "hamiltonian_name": "ising_1d_2q",
    "num_qubits": 2,
    "oracle_engine": "pure_numpy_linear_algebra",
    "qiskit_dependency_in_engine": false
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "1a3eddb6cd0d0874834c777a6cfca1d5aa688f210f44fdd593cd72b7869a312c",
    "signature_hex": "1a3eddb6cd0d0874834c777a6cfca1d5aa688f210f44fdd593cd72b7869a312c",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 4096
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_qaoa_maxcut_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "37c23e10a7a5d03dbac86ec1a76721535a8f25c7b03f7845860be6599c66dc1d",
        raw_json: r#"{
  "authority_eligible": false,
  "backend_name": "arkhe_numpy_statevector_oracle",
  "calibration_timestamp": null,
  "circuit_hash": "84772c38a8a5d93f3735cb5159fa4b881eac0f918e0c031c3d5ce94d6ad07af8",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {
    "benchmark": "qaoa_maxcut",
    "circuit_name": "qaoa_maxcut_4v_p1",
    "num_qubits": 4,
    "oracle_engine": "pure_numpy_linear_algebra",
    "p_layers": 1,
    "qiskit_dependency_in_engine": false
  },
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "37c23e10a7a5d03dbac86ec1a76721535a8f25c7b03f7845860be6599c66dc1d",
    "signature_hex": "37c23e10a7a5d03dbac86ec1a76721535a8f25c7b03f7845860be6599c66dc1d",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.5.5",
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
        QuantumEnvelopeError::InvalidProvenanceSignature(_)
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
fn test_rejects_observational_payload_mismatch() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("raiz do repositório arkhe-chain");
    let historical_dir = repo_root.join("python/packages/arkhe-quantum-validator/historical");

    let archived_files = [
        "circuit_513_encoding.envelope.json",
        "grover_6_011001.envelope.json",
        "grover_6_011001_nisq_noisy_archive.envelope.json",
    ];
    for name in archived_files {
        let raw = std::fs::read(historical_dir.join(name))
            .unwrap_or_else(|e| panic!("leitura do envelope histórico {name}: {e}"));
        let parsed = parse_and_validate_quantum_envelope(&raw)
            .unwrap_or_else(|e| panic!("envelope histórico {name} deve validar em Rust: {e}"));
        let bound = require_bound_observational_payload(&parsed).unwrap_or_else(|e| {
            panic!("envelope histórico {name} deve conter observational_payload_sha256: {e}")
        });
        assert_eq!(bound, compute_observational_payload_sha256(&parsed.payload));
    }

    // Mutação observacional em circuit_513_encoding.envelope.json mantendo payload_sha256 legado
    // intacto deve ser rejeitada fail-closed por observational_payload_sha256 divergente.
    let raw_513 =
        std::fs::read_to_string(historical_dir.join("circuit_513_encoding.envelope.json"))
            .expect("leitura circuit_513_encoding.envelope.json");
    let mut mutated: serde_json::Value = serde_json::from_str(&raw_513).expect("JSON válido");
    {
        let payload = mutated["payload"].as_object_mut().expect("objeto payload");
        payload.insert("fidelity".to_string(), serde_json::json!(0.999999));
        payload.insert(
            "fake_claim".to_string(),
            serde_json::Value::String("unverified_advantage".to_string()),
        );
    }
    let err = parse_and_validate_quantum_envelope(mutated.to_string().as_bytes())
        .expect_err("mutação em payload com observational_payload_sha256 deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::ObservationalPayloadSha256Mismatch { .. }
    ));

    // Mesmo após resselar observational_payload_sha256, adulterar payload.circuit_source em
    // envelope com historical_archive=true deve falhar fechado por divergência de circuit_hash.
    let mut tampered_circuit: serde_json::Value =
        serde_json::from_str(&raw_513).expect("JSON válido");
    let orig_src = tampered_circuit["payload"]["circuit_source"]
        .as_str()
        .expect("circuit_source")
        .to_string();
    tampered_circuit["payload"]
        .as_object_mut()
        .expect("payload")
        .insert(
            "circuit_source".to_string(),
            serde_json::Value::String(format!("{orig_src}\nx q[0];\n")),
        );
    let new_obs = compute_observational_payload_sha256(
        tampered_circuit["payload"].as_object().expect("payload"),
    );
    tampered_circuit["provenance_signature"]
        .as_object_mut()
        .expect("provenance_signature")
        .insert(
            "observational_payload_sha256".to_string(),
            serde_json::Value::String(new_obs),
        );
    let err = parse_and_validate_quantum_envelope(tampered_circuit.to_string().as_bytes())
        .expect_err("circuit_source adulterado em historical_archive=true deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidHistoricalArchive(_)
    ));

    // Envelope legado v1.0.0 sem observational_payload_sha256 passa no modo retrocompatível,
    // mas falha fechado em require_bound_observational_payload.
    let legacy = parse_and_validate_quantum_envelope(PYTHON_GOLDEN_VECTORS[0].raw_json.as_bytes())
        .expect("golden vector legado v1.0.0 permanece retrocompatível");
    let err = require_bound_observational_payload(&legacy)
        .expect_err("modo estrito deve rejeitar envelope sem observational_payload_sha256");
    assert_eq!(err, QuantumEnvelopeError::MissingObservationalPayloadSha256);
}

#[test]
fn test_rejects_plasma_noise_mismatch() {
    // Envelope local_aer_ideal com plasma_noise=true e density_perturb=0.25 deve ser rejeitado
    // em paridade estrita com Python.
    let mut ideal_with_plasma: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    {
        let payload = ideal_with_plasma["payload"]
            .as_object_mut()
            .expect("objeto payload");
        payload.insert("plasma_noise".to_string(), serde_json::Value::Bool(true));
        payload.insert("density_perturb".to_string(), serde_json::json!(0.25));
    }
    let err = parse_and_validate_quantum_envelope(ideal_with_plasma.to_string().as_bytes())
        .expect_err("local_aer_ideal com plasma_noise=true deve falhar fechado em Rust");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(_)
    ));

    // Apenas density_perturb > 0 fora de local_aer_noisy também deve falhar fechado.
    let mut ideal_with_dp: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[0].raw_json).expect("JSON válido");
    ideal_with_dp["payload"]
        .as_object_mut()
        .expect("objeto payload")
        .insert("density_perturb".to_string(), serde_json::json!(0.25));
    let err = parse_and_validate_quantum_envelope(ideal_with_dp.to_string().as_bytes())
        .expect_err("local_aer_ideal com density_perturb > 0 deve falhar fechado em Rust");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(_)
    ));

    // density_perturb negativo deve falhar fechado mesmo em local_aer_noisy.
    let mut noisy_neg_dp: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[1].raw_json).expect("JSON válido");
    noisy_neg_dp["payload"]
        .as_object_mut()
        .expect("objeto payload")
        .insert("density_perturb".to_string(), serde_json::json!(-0.05));
    let err = parse_and_validate_quantum_envelope(noisy_neg_dp.to_string().as_bytes())
        .expect_err("density_perturb negativo deve falhar fechado");
    assert!(matches!(
        err,
        QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(_)
    ));

    // Em local_aer_noisy com noise_model_applied=true, plasma_noise=true e density_perturb=0.25
    // são válidos.
    let mut noisy_valid_plasma: serde_json::Value =
        serde_json::from_str(PYTHON_GOLDEN_VECTORS[1].raw_json).expect("JSON válido");
    {
        let payload = noisy_valid_plasma["payload"]
            .as_object_mut()
            .expect("objeto payload");
        payload.insert("plasma_noise".to_string(), serde_json::Value::Bool(true));
        payload.insert("density_perturb".to_string(), serde_json::json!(0.25));
    }
    let obs_digest = compute_observational_payload_sha256(
        noisy_valid_plasma["payload"].as_object().expect("payload"),
    );
    noisy_valid_plasma["provenance_signature"]
        .as_object_mut()
        .expect("provenance_signature")
        .insert(
            "observational_payload_sha256".to_string(),
            serde_json::Value::String(obs_digest),
        );
    let parsed = parse_and_validate_quantum_envelope(noisy_valid_plasma.to_string().as_bytes())
        .expect("local_aer_noisy com plasma_noise e density_perturb válidos deve passar");
    assert_eq!(
        parsed.execution_regime,
        QuantumExecutionRegime::LocalAerNoisy
    );
    assert!(parsed.noise_model_applied);
}
