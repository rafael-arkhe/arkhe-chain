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
            "e82a8591c3cd7be6e2fc6387dfa5c875d19931cf27b9ee397c636c636b62644b",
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
    "payload_sha256": "e82a8591c3cd7be6e2fc6387dfa5c875d19931cf27b9ee397c636c636b62644b",
    "signature_hex": "e82a8591c3cd7be6e2fc6387dfa5c875d19931cf27b9ee397c636c636b62644b",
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
            "aac6e76672504e5cf567ad4432f9ab3c244f538214fd35d9848c983ceac52ef8",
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
    "payload_sha256": "aac6e76672504e5cf567ad4432f9ab3c244f538214fd35d9848c983ceac52ef8",
    "signature_hex": "aac6e76672504e5cf567ad4432f9ab3c244f538214fd35d9848c983ceac52ef8",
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
            "5b6d38a70157e1e8c331ffb19d94126865fecdbaa5e33c980ccc934bf39969b5",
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
    "payload_sha256": "5b6d38a70157e1e8c331ffb19d94126865fecdbaa5e33c980ccc934bf39969b5",
    "signature_hex": "5b6d38a70157e1e8c331ffb19d94126865fecdbaa5e33c980ccc934bf39969b5",
    "signed_at": "2026-12-31T14:00:44Z",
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
            "d440c66a3aa38a5423eada768a70fc08882ad28b871508881fd8130a90c1a879",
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
    "payload_sha256": "d440c66a3aa38a5423eada768a70fc08882ad28b871508881fd8130a90c1a879",
    "signature_hex": "d440c66a3aa38a5423eada768a70fc08882ad28b871508881fd8130a90c1a879",
    "signed_at": "2026-12-31T14:00:44Z",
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
            "7abce593ce2930b8b48c05d5c47ab6490ec7be3de92310992ba18c1560e4cb82",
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
    "payload_sha256": "7abce593ce2930b8b48c05d5c47ab6490ec7be3de92310992ba18c1560e4cb82",
    "signature_hex": "7abce593ce2930b8b48c05d5c47ab6490ec7be3de92310992ba18c1560e4cb82",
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
            "077e6156d83536bc17d06b222a512239491c6187997a31589188c5e5881d6d3a",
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
    "payload_sha256": "077e6156d83536bc17d06b222a512239491c6187997a31589188c5e5881d6d3a",
    "signature_hex": "077e6156d83536bc17d06b222a512239491c6187997a31589188c5e5881d6d3a",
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
            "9e82878a51140fe987bfa345f7562d2a7b9155ba32365d133a4fe6e9ceae54af",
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
    "payload_sha256": "9e82878a51140fe987bfa345f7562d2a7b9155ba32365d133a4fe6e9ceae54af",
    "signature_hex": "9e82878a51140fe987bfa345f7562d2a7b9155ba32365d133a4fe6e9ceae54af",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 128
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.circuit_513_encoding::build_513_execution_envelope",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "8d95c3ca8b38422a4abe19822e8d61029f8b9b4f548dd5326b6054b7b4fc80f3",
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
    "payload_sha256": "8d95c3ca8b38422a4abe19822e8d61029f8b9b4f548dd5326b6054b7b4fc80f3",
    "signature_hex": "8d95c3ca8b38422a4abe19822e8d61029f8b9b4f548dd5326b6054b7b4fc80f3",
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
            "043b8bea6a8e823a1499e3bb4479daa901607cb660f19d9d974daf0c0608f477",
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
    "payload_sha256": "043b8bea6a8e823a1499e3bb4479daa901607cb660f19d9d974daf0c0608f477",
    "signature_hex": "043b8bea6a8e823a1499e3bb4479daa901607cb660f19d9d974daf0c0608f477",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-estimator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "qiskit==2.6.3;numpy==2.5.5",
  "seed": 42,
  "shots": 16
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_ideal)",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "f02a214ff3dbfa50df27b42a2696e6c6caa2adb5b712489883eb74ad82be1af6",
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
    "payload_sha256": "f02a214ff3dbfa50df27b42a2696e6c6caa2adb5b712489883eb74ad82be1af6",
    "signature_hex": "f02a214ff3dbfa50df27b42a2696e6c6caa2adb5b712489883eb74ad82be1af6",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 160
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.emulator_s2_validation::run_emulator_s2_validation (local_aer_noisy)",
        expected_regime: QuantumExecutionRegime::LocalAerNoisy,
        expected_payload_sha256:
            "ebaab4fd30f89979d11cebe811d5e48048dfc245d29b27ad935b678e4852510f",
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
    "payload_sha256": "ebaab4fd30f89979d11cebe811d5e48048dfc245d29b27ad935b678e4852510f",
    "signature_hex": "ebaab4fd30f89979d11cebe811d5e48048dfc245d29b27ad935b678e4852510f",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-s2-emulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-513-emulator==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 160
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_vqe_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "ce851764b8f63611d69168db3839235f663a819a6e9f5066d155e078741ae0fe",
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
    "payload_sha256": "ce851764b8f63611d69168db3839235f663a819a6e9f5066d155e078741ae0fe",
    "signature_hex": "ce851764b8f63611d69168db3839235f663a819a6e9f5066d155e078741ae0fe",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
  "sdk_version": "arkhe-numpy-statevector-oracle==0.1.0;numpy==2.5.5",
  "seed": 42,
  "shots": 4096
}"#,
    },
    GoldenVector {
        module: "arkhe_quantum_validator.variational_benchmarks::run_qaoa_maxcut_benchmark",
        expected_regime: QuantumExecutionRegime::LocalAerIdeal,
        expected_payload_sha256:
            "1f4faa09a41377c8ef0a1d97ab57e771d2fcb5021eb0dbf2b97901b9657e38d8",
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
    "payload_sha256": "1f4faa09a41377c8ef0a1d97ab57e771d2fcb5021eb0dbf2b97901b9657e38d8",
    "signature_hex": "1f4faa09a41377c8ef0a1d97ab57e771d2fcb5021eb0dbf2b97901b9657e38d8",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-quantum-validator-statevector-oracle"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.1.0",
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
