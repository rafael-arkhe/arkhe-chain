"""
arkhe_rf — pipeline de inteligência RF/ELF da Catedral.

Captura AntSDR → espectro → features (68-dim) → rastreamento Doppler;
loop ELF → ressonância Schumann (20-dim); GPS/PPS → linha do tempo
absoluta; autoencoder multi-modal → anomalias temporais.

Módulos:
    config            Parâmetros, alvos Starlink DTC, ELF/GPS/autoencoder
    capture           AntSDRCapture (SoapySDR real ou modo simulação LEO)
    features          compute_spectrum / extract_features
    doppler           DopplerTracker, estimativas físicas e correção IQ
    elf_loop          ELFLoop + features de Schumann
    gps_sync          GPSSync (PPS) para coerência temporal RF/ELF
    autoencoder       MultiModalAutoencoder + detecção de anomalias (torch)
    quantum_pipeline  QKM/VQC (caminho paralelo Fase 3, qiskit)
    dpdm_reference    Benchmark DPDM (fóton escuro) — referência física
    qpe_estimator     QPE + ruído de frequência de plasma (saturação DPDM)
    elf_saturation_monitor  Monitor de saturação ionosférica (razão de modos)
    elt_contract      Contrato `TabularFeatureExtractor` e manifesto Parquet SHA-256
    elt_duckdb        Backend ELT tabular DuckDB (Parquet → features normalizadas)
    presto_copula_nested_cv  Harness PRESTO de cópula gaussiana e nested-CV/bootstrap
    dashboard         Visualização (Streamlit quando disponível; CLI fallback)
"""

from . import config, doppler, features
from .capture import AntSDRCapture
from .doppler import (
    DopplerState,
    DopplerTracker,
    doppler_shift_iq,
    estimate_leo_doppler_max,
    validate_doppler_claim,
)
from .dpdm_reference import DPDMReference
from .elf_loop import ELFLoop, schumann_feature_vector_size
from .elf_saturation_monitor import IonosphericSaturationMonitor
from .elt_contract import (
    ELT_MANIFEST_SCHEMA_VERSION,
    ELTContractError,
    ParquetFeatureManifest,
    TabularFeatureExtractor,
    TabularFeatureSpec,
    compute_file_sha256,
)
from .elt_duckdb import DuckDBTabularFeatureExtractor
from .etl_contract import (
    ETL_MANIFEST_SCHEMA_VERSION,
    ColumnContract,
    ColumnDType,
    FeatureDatasetManifest,
    FeaturePipelineResult,
    FeaturePipelineStage,
    QualityInvariant,
)
from .etl_pipeline import (
    DeterministicFeatureETLPipeline,
    FeatureValidationStage,
    SpectralFeatureExtractStage,
    build_default_rf_etl_pipeline,
    canonical_json_bytes,
    compute_canonical_sha256,
    verify_feature_manifest,
)
from .features import compute_spectrum, extract_features, feature_vector_size
from .gps_sync import GPSSync, pps_next_second
from .presto_copula_nested_cv import (
    PRESTO_HARNESS_SCHEMA_VERSION,
    REASON_REJECTED_CALIBRATION,
    CopulaCalibrationReport,
    DomainOverrideSpec,
    GaussianCopulaCalibrator,
    GaussianCopulaSpec,
    MarginalFitComparison,
    MarginalSpec,
    MovingBlockBootstrapResult,
    NestedCVFoldResult,
    NestedCVReport,
    NestedCVSpec,
    NestedCVValidator,
    PairedDifferenceBootstrapResult,
    PrestoCopulaCalibrator,
    PrestoValidationVerdict,
    PriorAblationReport,
    SklearnNestedCVHarness,
    audit_split_leakage,
    compare_gamma_vs_negative_binomial,
    moving_block_bootstrap,
    paired_difference_bootstrap,
    run_presto_validation_harness,
)
from .qpe_estimator import ExecutionRegime, QPEResult
from .quantum_envelope import (
    QUANTUM_ENVELOPE_SCHEMA_VERSION,
    AerSimulatorAdapter,
    AzureQuantumAdapter,
    IbmQuantumRuntimeAdapter,
    QuantumEnvelopeError,
    QuantumProviderUnavailableError,
    StatevectorSamplerAdapter,
    build_quantum_execution_envelope,
    compute_circuit_ir_hash,
    compute_provenance_payload_sha256,
    parse_quantum_envelope_json,
    validate_quantum_execution_envelope,
)

try:  # PyTorch é opcional (extra "ml").
    from .autoencoder import (
        TORCH_AVAILABLE,
        MultiModalAutoencoder,
        ReconstructionAnomalyDetector,
        anomaly_event,
        train_autoencoder,
    )

    TORCH_OK = TORCH_AVAILABLE
except ImportError:  # pragma: no cover
    TORCH_OK = False

try:  # Qiskit é opcional (extra "quantum").
    from .qpe_estimator import run_qpe, run_qpe_with_plasma_noise
    from .quantum_pipeline import (
        QISKIT_AVAILABLE,
        QuantumExecutionEnvelope,
        QuantumKernel,
        QuantumSVMPipeline,
        VQClassifier,
        assert_non_authority_envelope,
        compare_quantum_classical,
    )

    QISKIT_OK = QISKIT_AVAILABLE
except ImportError:  # pragma: no cover
    QISKIT_OK = False

__all__ = [
    "AerSimulatorAdapter",
    "AntSDRCapture",
    "AzureQuantumAdapter",
    "ColumnContract",
    "ColumnDType",
    "CopulaCalibrationReport",
    "DPDMReference",
    "DeterministicFeatureETLPipeline",
    "DomainOverrideSpec",
    "DopplerState",
    "DopplerTracker",
    "DuckDBTabularFeatureExtractor",
    "ELFLoop",
    "ELTContractError",
    "ELT_MANIFEST_SCHEMA_VERSION",
    "ETL_MANIFEST_SCHEMA_VERSION",
    "ExecutionRegime",
    "FeatureDatasetManifest",
    "FeaturePipelineResult",
    "FeaturePipelineStage",
    "FeatureValidationStage",
    "GPSSync",
    "GaussianCopulaCalibrator",
    "GaussianCopulaSpec",
    "IbmQuantumRuntimeAdapter",
    "IonosphericSaturationMonitor",
    "MarginalFitComparison",
    "MarginalSpec",
    "MovingBlockBootstrapResult",
    "NestedCVFoldResult",
    "NestedCVReport",
    "NestedCVSpec",
    "NestedCVValidator",
    "PRESTO_HARNESS_SCHEMA_VERSION",
    "PairedDifferenceBootstrapResult",
    "ParquetFeatureManifest",
    "PrestoCopulaCalibrator",
    "PrestoValidationVerdict",
    "PriorAblationReport",
    "QPEResult",
    "QUANTUM_ENVELOPE_SCHEMA_VERSION",
    "QualityInvariant",
    "QuantumEnvelopeError",
    "QuantumProviderUnavailableError",
    "REASON_REJECTED_CALIBRATION",
    "SklearnNestedCVHarness",
    "SpectralFeatureExtractStage",
    "StatevectorSamplerAdapter",
    "TabularFeatureExtractor",
    "TabularFeatureSpec",
    "audit_split_leakage",
    "build_default_rf_etl_pipeline",
    "build_quantum_execution_envelope",
    "canonical_json_bytes",
    "compare_gamma_vs_negative_binomial",
    "compute_canonical_sha256",
    "compute_circuit_ir_hash",
    "compute_file_sha256",
    "compute_provenance_payload_sha256",
    "compute_spectrum",
    "config",
    "doppler",
    "doppler_shift_iq",
    "estimate_leo_doppler_max",
    "extract_features",
    "feature_vector_size",
    "features",
    "moving_block_bootstrap",
    "paired_difference_bootstrap",
    "parse_quantum_envelope_json",
    "pps_next_second",
    "run_presto_validation_harness",
    "schumann_feature_vector_size",
    "validate_doppler_claim",
    "validate_quantum_execution_envelope",
    "verify_feature_manifest",
]
if TORCH_OK:  # pragma: no cover
    __all__ += [
        "MultiModalAutoencoder",
        "ReconstructionAnomalyDetector",
        "anomaly_event",
        "train_autoencoder",
    ]
if QISKIT_OK:  # pragma: no cover
    __all__ += [
        "QuantumExecutionEnvelope",
        "QuantumKernel",
        "QuantumSVMPipeline",
        "VQClassifier",
        "assert_non_authority_envelope",
        "compare_quantum_classical",
        "run_qpe",
        "run_qpe_with_plasma_noise",
    ]

__version__ = "0.3.0"
