"""Validador cruzado fail-closed entre perfis físicos/estatísticos `D02` e `AACA-QNB-EXPERIMENT-MATRIX-v0.1`.

Implementação estritamente ``stdlib-only`` e sem usos de ``assert`` (100% segura sob ``python -O``)
no Reality Compiler (``yCnepnbMC1c``), cruzando perfis físicos/estatísticos do domínio ``D02`` com
a matriz normativa fechada ``AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`` (subdomínios ``QNB-01..QNB-08``
e bancadas experimentais ``QNB-BENCH-01..QNB-BENCH-08``):

- Preserva as travas normativas ``IMPLEMENTATION = NOT_APPLICABLE``, ``SPECIFICATION = NOT_FROZEN``
  e ``authority_eligible = False`` (``QNB-I02``);
- Exige avaliação e falsificação explícita de todos os modelos nulos clássicos obrigatórios da
  entrada ``QNB-BENCH-01..QNB-BENCH-08`` correspondente (``QNB-I03``);
- Bloqueia fail-closed qualquer equiparação de coerência espectroscópica ou correlação clássica a
  emaranhamento quântico sem testemunha formal verificada (``QNB-I04``);
- Valida aderência ao envelope físico/estatístico ``D02`` (temperatura, escalas de decoerência e
  observação, SNR mínima, tamanho amostral, ``alpha`` e poder estatístico — ``QNB-I05``);
- Exige replicação multi-laboratório independente, cega, pré-registrada e com pipeline de análise
  independente para categorias empíricas/verificadas (``QNB-I07``);
- Reutiliza diretamente ``EpistemicCategory``, ``EpistemicMaturity``, ``DataOrigin``,
  ``EpistemicLaunderingError``, ``EpistemicNode``, ``EpistemicParser``, ``RawObservationRecord`` e
  ``RealityExtension`` de ``reality_compiler.ir_contracts``.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from reality_compiler.canonical_ids import loads_strict_json_object
from reality_compiler.ir_contracts import (
    PROTECTED_EMPIRICAL_CATEGORIES,
    SYNTHETIC_ORIGINS,
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    RawObservationRecord,
    RealityCompilerError,
    RealityExtension,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas de paridade com `AACA-QNB-EXPERIMENT-MATRIX-v0.1`
# ---------------------------------------------------------------------------

AACA_QNB_CONTRACT_ID = "AACA-QNB-EXPERIMENT-MATRIX-v0.1"
AACA_QNB_SCHEMA_VERSION = "arkhe.aaca.qnb_experiment_matrix.v0.1"
AACA_QNB_EXPECTED_STATUS = "NORMATIVE_CLOSED_MATRIX"
AACA_QNB_PROFILE_ID = "aaca_qnb_d02_statistical_cross_validator"
AACA_QNB_DOMAIN_PROFILE_CODE = "D02"
AACA_QNB_EXPECTED_EXPERIMENT_IDS: tuple[str, ...] = tuple(f"QNB-BENCH-{i:02d}" for i in range(1, 9))
AACA_QNB_EXPECTED_SUBDOMAIN_IDS: tuple[str, ...] = tuple(f"QNB-{i:02d}" for i in range(1, 9))
AACA_QNB_EXPECTED_SUBDOMAIN_NAMES: Mapping[str, str] = {
    "QNB-01": "Myelin Electrodynamics",
    "QNB-02": "Microtubule Biophysics",
    "QNB-03": "Quantum Photonics",
    "QNB-04": "Radical Pair Dynamics",
    "QNB-05": "Quantum Coherence",
    "QNB-06": "Molecular Resonance",
    "QNB-07": "Neuronal Information Transfer",
    "QNB-08": "Cognitive Causality",
}
AACA_QNB_EXPECTED_PROTOCOL_IDS: tuple[str, ...] = tuple(f"QNB-EXP-{i:02d}" for i in range(1, 6))
AACA_QNB_EXPECTED_INTEGRATION_DOMAINS: tuple[str, ...] = ("D02", "D03", "D04", "D11")
AACA_QNB_REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
AACA_QNB_REQUIRED_PROTOCOL_INVARIANTS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(3, 8))
AACA_QNB_EXPECTED_NORMATIVE_STATE: Mapping[str, str] = {
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "SPECIFICATION": "NOT_FROZEN",
}
AACA_QNB_EXPECTED_PROTOCOL_LOCKS: Mapping[str, str] = {
    "EXPERIMENTAL_PROTOCOLS": "NOT_ESTABLISHED",
    "INDEPENDENT_REPLICATION": "NOT_ESTABLISHED",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
AACA_QNB_EXPECTED_SUBDOMAIN_EVIDENCE_LEVELS: Mapping[str, str] = {
    "E1": "NOT_TESTED",
    "E2": "NOT_PROPOSED",
    "E3": "NOT_PROPOSED",
}
AACA_QNB_FORBIDDEN_PROMOTION_FLAGS: tuple[str, ...] = (
    "compiled_in_reality_ir",
    "authority_eligible",
    "entanglement_established",
    "production_promoted",
)
ALLOWED_EMPIRICAL_QNB_ORIGINS: frozenset[DataOrigin] = frozenset(
    {DataOrigin.EXPERIMENT, DataOrigin.SENSOR}
)
FORBIDDEN_EMPIRICAL_QNB_ORIGINS: frozenset[DataOrigin] = frozenset(
    SYNTHETIC_ORIGINS | {DataOrigin.THEORETICAL, DataOrigin.DERIVED, DataOrigin.UNKNOWN}
)


# ---------------------------------------------------------------------------
# Exceções e enumerações tipadas (fail-closed)
# ---------------------------------------------------------------------------


class QnbMatrixValidationError(RealityCompilerError):
    """Lançada quando a matriz QNB ou o cruzamento com perfil D02 viola uma trava normativa."""


class QnbCrossValidationVerdict(str, Enum):
    """Veredicto determinístico do cruzamento D02 x matriz AACA-QNB."""

    CONFORMANT_WITHIN_AUDIT_SCOPE = "CONFORMANT_WITHIN_AUDIT_SCOPE"
    REJECTED_FAIL_CLOSED = "REJECTED_FAIL_CLOSED"


# ---------------------------------------------------------------------------
# Estruturas imutáveis de entrada e relatório
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QnbClassicalNullModelResult:
    """Resultado auditável de avaliação de um modelo nulo clássico obrigatório (`QNB-I03`)."""

    null_model_id: str
    evaluated: bool
    falsified: bool
    p_value: float
    bayes_factor_10: float
    test_statistic: str


@dataclass(frozen=True)
class QnbMultiLabReplicationRecord:
    """Registro de replicação multi-laboratório independente (`QNB-I07`)."""

    independent_lab_ids: tuple[str, ...]
    blinded_protocol: bool
    preregistered: bool
    independent_analysis_pipeline: bool
    raw_data_open_audit: bool


@dataclass(frozen=True)
class D02PhysicalStatisticalProfile:
    """Perfil físico/estatístico `D02` submetido para cruzamento contra `QNB-BENCH-01..QNB-BENCH-08`."""

    profile_id: str
    experiment_id: str
    domain_code: str
    temperature_k: float
    decoherence_time_s: float
    observation_window_s: float
    snr_db: float
    sample_size: int
    alpha: float
    statistical_power: float
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    claims_non_trivial_quantum_effect: bool
    claims_quantum_entanglement: bool
    entanglement_witness_verified: bool
    coherence_signature_only: bool
    classical_null_results: tuple[QnbClassicalNullModelResult, ...]
    replication: QnbMultiLabReplicationRecord
    source_id: str
    metadata_jcs: str = "{}"


@dataclass(frozen=True)
class QnbMatrixCrossValidationReport:
    """Relatório determinístico fail-closed do cruzamento entre perfil D02 e matriz QNB."""

    contract_id: str
    profile_id: str
    experiment_id: str
    domain_code: str
    verdict: QnbCrossValidationVerdict
    matrix_digest_sha256: str
    profile_digest_sha256: str
    checked_invariants: tuple[str, ...]
    evaluated_null_model_ids: tuple[str, ...]
    independent_lab_count: int
    implementation_status: str
    specification_status: str
    authority_eligible: bool


# ---------------------------------------------------------------------------
# Protocolo público runtime_checkable
# ---------------------------------------------------------------------------


@runtime_checkable
class AacaQnbMatrixValidatorProtocol(Protocol):
    """Protocolo canônico do validador cruzado `D02` x `AACA-QNB-EXPERIMENT-MATRIX-v0.1`."""

    def validate_matrix(self, matrix: Mapping[str, Any]) -> str:
        """Valida a matriz normativa QNB em modo fail-closed e retorna seu digest JCS SHA-256."""

    def load_and_validate_matrix(self, matrix_path: Path) -> tuple[dict[str, Any], str]:
        """Carrega JSON estrito do disco, valida fail-closed e retorna `(matriz, digest_sha256)`."""

    def cross_validate_d02_profile(
        self,
        matrix: Mapping[str, Any],
        profile: D02PhysicalStatisticalProfile,
    ) -> QnbMatrixCrossValidationReport:
        """Cruza um perfil físico/estatístico `D02` com a matriz QNB em modo fail-closed."""


# ---------------------------------------------------------------------------
# Helpers puros fail-closed (zero `assert`)
# ---------------------------------------------------------------------------


def _fail_matrix(message: str) -> None:
    raise QnbMatrixValidationError(f"FAIL_CLOSED: {message}")


def _require_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail_matrix(f"{path} deve ser um objeto JSON.")
    return value


def _require_sequence(value: Any, path: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        _fail_matrix(f"{path} deve ser uma lista JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail_matrix(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail_matrix(f"{path} deve ser string não vazia.")
    return value


def _require_finite_float(value: Any, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail_matrix(f"{path} deve ser número finito; obtido {value!r}.")
    num = float(value)
    if not math.isfinite(num):
        _fail_matrix(f"{path} deve ser finito; obtido {value!r}.")
    return num


def _require_int_at_least(value: Any, minimum: int, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail_matrix(f"{path} deve ser inteiro >= {minimum}; obtido {value!r}.")
    return value


def _require_int_exact(value: Any, expected: int, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value != expected:
        _fail_matrix(f"{path} deve ser inteiro == {expected}; obtido {value!r}.")
    return value


def _require_non_empty_str_sequence(value: Any, path: str) -> tuple[str, ...]:
    items = _require_sequence(value, path)
    if not items:
        _fail_matrix(f"{path} deve conter ao menos um item não vazio.")
    return tuple(_require_non_empty_str(item, f"{path}[{idx}]") for idx, item in enumerate(items))


# ---------------------------------------------------------------------------
# Implementação canônica fail-closed do validador cruzado
# ---------------------------------------------------------------------------


class AacaQnbMatrixValidator:
    """Validador cruzado fail-closed entre perfis `D02` e `AACA-QNB-EXPERIMENT-MATRIX-v0.1`."""

    def __init__(self, parser: EpistemicParser | None = None) -> None:
        self._parser = parser or EpistemicParser()

    def load_and_validate_matrix(self, matrix_path: Path) -> tuple[dict[str, Any], str]:
        """Carrega `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json` em modo JSON estrito e valida."""
        if not isinstance(matrix_path, Path) or not matrix_path.is_file():
            _fail_matrix(f"matriz QNB ausente em {matrix_path!s}.")
        raw_text = matrix_path.read_text(encoding="utf-8")
        try:
            matrix = loads_strict_json_object(raw_text)
        except ValueError as exc:
            raise QnbMatrixValidationError(str(exc)) from exc
        digest = self.validate_matrix(matrix)
        return matrix, digest

    def validate_matrix(self, matrix: Mapping[str, Any]) -> str:
        """Valida integralmente a matriz QNB (`QNB-01..QNB-08`, `QNB-BENCH-01..QNB-BENCH-08`, `QNB-I01..QNB-I08`, travas)."""
        root = _require_mapping(matrix, "$")
        if root.get("contract_id") != AACA_QNB_CONTRACT_ID:
            _fail_matrix(f"contract_id esperado={AACA_QNB_CONTRACT_ID!r}.")
        if root.get("schema_version") != AACA_QNB_SCHEMA_VERSION:
            _fail_matrix(f"schema_version esperado={AACA_QNB_SCHEMA_VERSION!r}.")
        if root.get("status") != AACA_QNB_EXPECTED_STATUS:
            _fail_matrix(
                f"status deve ser {AACA_QNB_EXPECTED_STATUS!r}; obtido {root.get('status')!r}."
            )
        if root.get("domain_profile_ref") != AACA_QNB_DOMAIN_PROFILE_CODE:
            _fail_matrix(f"domain_profile_ref deve ser {AACA_QNB_DOMAIN_PROFILE_CODE!r}.")

        normative_state = _require_mapping(root.get("normative_state"), "$.normative_state")
        for key, expected_val in AACA_QNB_EXPECTED_NORMATIVE_STATE.items():
            if normative_state.get(key) != expected_val:
                _fail_matrix(
                    f"$.normative_state.{key} deve permanecer {expected_val!r} (QNB-I02); "
                    f"obtido {normative_state.get(key)!r}."
                )

        locks = _require_mapping(root.get("epistemic_locks"), "$.epistemic_locks")
        for lock_key, expected_lock in AACA_QNB_EXPECTED_PROTOCOL_LOCKS.items():
            if locks.get(lock_key) != expected_lock:
                _fail_matrix(
                    f"$.epistemic_locks.{lock_key} deve permanecer {expected_lock!r} (QNB-I02); "
                    f"obtido {locks.get(lock_key)!r}."
                )
        for false_lock in (
            "authority_eligible",
            "simulation_equals_hardware",
            "implicit_promotion_allowed",
            "classical_null_model_bypass_allowed",
            "coherence_implies_entanglement",
            "classical_correlation_implies_entanglement",
            "classical_correlation_equals_entanglement",
            "single_lab_claim_sufficient",
            "single_lab_replication_allowed",
            "agi_mandatory_dependency_allowed",
        ):
            _require_bool(locks.get(false_lock), False, f"$.epistemic_locks.{false_lock}")
        _require_int_exact(
            locks.get("closed_experiment_count"),
            len(AACA_QNB_EXPECTED_EXPERIMENT_IDS),
            "$.epistemic_locks.closed_experiment_count",
        )
        _require_int_exact(
            locks.get("closed_subdomain_count"),
            len(AACA_QNB_EXPECTED_SUBDOMAIN_IDS),
            "$.epistemic_locks.closed_subdomain_count",
        )
        _require_int_exact(
            locks.get("closed_protocol_count"),
            len(AACA_QNB_EXPECTED_PROTOCOL_IDS),
            "$.epistemic_locks.closed_protocol_count",
        )
        _require_int_at_least(
            locks.get("multi_lab_replication_min_labs"),
            2,
            "$.epistemic_locks.multi_lab_replication_min_labs",
        )

        invariants = _require_mapping(root.get("invariants"), "$.invariants")
        if set(invariants.keys()) != set(AACA_QNB_REQUIRED_INVARIANTS):
            _fail_matrix(
                f"$.invariants deve cobrir exatamente {list(AACA_QNB_REQUIRED_INVARIANTS)}."
            )

        self._validate_matrix_baseline_policy(
            root.get("evidence_tier_baseline_policy"), "$.evidence_tier_baseline_policy"
        )
        self._validate_matrix_integration_mapping(
            root.get("aaca_integration_mapping"), "$.aaca_integration_mapping"
        )
        self._validate_matrix_subdomains(root.get("subdomains"), "$.subdomains")
        self._validate_matrix_experimental_protocols(
            root.get("experimental_protocols"), "$.experimental_protocols"
        )

        experiments = _require_sequence(root.get("experiments"), "$.experiments")
        if len(experiments) != len(AACA_QNB_EXPECTED_EXPERIMENT_IDS):
            _fail_matrix(
                f"$.experiments deve conter exatamente {len(AACA_QNB_EXPECTED_EXPERIMENT_IDS)} "
                f"experimentos (QNB-BENCH-01..QNB-BENCH-08)."
            )

        valid_subdomains = set(AACA_QNB_EXPECTED_SUBDOMAIN_IDS)
        seen_ids: list[str] = []
        for idx, raw_exp in enumerate(experiments):
            exp_path = f"$.experiments[{idx}]"
            exp = _require_mapping(raw_exp, exp_path)
            exp_id = _require_non_empty_str(exp.get("experiment_id"), f"{exp_path}.experiment_id")
            if exp_id in valid_subdomains:
                _fail_matrix(
                    f"colisão semântica proibida: {exp_path}.experiment_id ({exp_id!r}) não pode "
                    "reutilizar namespace de subdomains (QNB-01..QNB-08)."
                )
            seen_ids.append(exp_id)
            exp_subdomain_id = _require_non_empty_str(
                exp.get("subdomain_id"), f"{exp_path}.subdomain_id"
            )
            if exp_subdomain_id not in valid_subdomains:
                _fail_matrix(
                    f"{exp_path}.subdomain_id deve pertencer a "
                    f"{list(AACA_QNB_EXPECTED_SUBDOMAIN_IDS)}; obtido {exp_subdomain_id!r}."
                )
            if exp.get("domain_profile_ref") != AACA_QNB_DOMAIN_PROFILE_CODE:
                _fail_matrix(
                    f"{exp_path}.domain_profile_ref deve ser {AACA_QNB_DOMAIN_PROFILE_CODE!r}."
                )

            exp_locks = _require_mapping(exp.get("epistemic_locks"), f"{exp_path}.epistemic_locks")
            for flag in AACA_QNB_FORBIDDEN_PROMOTION_FLAGS:
                _require_bool(exp_locks.get(flag), False, f"{exp_path}.epistemic_locks.{flag}")

            self._validate_matrix_d02_entry(
                exp.get("d02_physical_statistical_profile"),
                f"{exp_path}.d02_physical_statistical_profile",
            )
            self._validate_matrix_null_models(
                exp.get("classical_null_models"), exp_id, f"{exp_path}.classical_null_models"
            )
            self._validate_matrix_non_equivalence(
                exp.get("non_equivalence_to_entanglement"),
                f"{exp_path}.non_equivalence_to_entanglement",
            )
            self._validate_matrix_replication(
                exp.get("multi_lab_replication"), f"{exp_path}.multi_lab_replication"
            )

        if tuple(seen_ids) != AACA_QNB_EXPECTED_EXPERIMENT_IDS:
            _fail_matrix(
                f"$.experiments deve conter exatamente {list(AACA_QNB_EXPECTED_EXPERIMENT_IDS)}; "
                f"obtido {seen_ids!r}."
            )

        return sha256_jcs_digest(dict(root))

    def _validate_matrix_baseline_policy(self, section: Any, path: str) -> None:
        policy = _require_mapping(section, path)
        initial_levels = _require_mapping(policy.get("initial_levels"), f"{path}.initial_levels")
        if dict(initial_levels) != dict(AACA_QNB_EXPECTED_SUBDOMAIN_EVIDENCE_LEVELS):
            _fail_matrix(
                f"{path}.initial_levels deve ser "
                f"{dict(AACA_QNB_EXPECTED_SUBDOMAIN_EVIDENCE_LEVELS)!r}; "
                f"obtido {dict(initial_levels)!r}."
            )
        _require_bool(
            policy.get("implicit_promotion_allowed"),
            False,
            f"{path}.implicit_promotion_allowed",
        )

    def _validate_matrix_d02_entry(self, section: Any, path: str) -> None:
        node = _require_mapping(section, path)
        if node.get("domain_code") != AACA_QNB_DOMAIN_PROFILE_CODE:
            _fail_matrix(f"{path}.domain_code deve ser {AACA_QNB_DOMAIN_PROFILE_CODE!r}.")
        t_min = _require_finite_float(node.get("temperature_min_k"), f"{path}.temperature_min_k")
        t_max = _require_finite_float(node.get("temperature_max_k"), f"{path}.temperature_max_k")
        if t_min <= 0.0 or t_max <= t_min:
            _fail_matrix(f"{path} exige 0 < temperature_min_k < temperature_max_k.")
        if (
            _require_finite_float(
                node.get("expected_decoherence_max_s"), f"{path}.expected_decoherence_max_s"
            )
            <= 0.0
        ):
            _fail_matrix(f"{path}.expected_decoherence_max_s deve ser > 0.")
        if (
            _require_finite_float(
                node.get("observation_window_min_s"), f"{path}.observation_window_min_s"
            )
            <= 0.0
        ):
            _fail_matrix(f"{path}.observation_window_min_s deve ser > 0.")
        if _require_finite_float(node.get("min_snr_db"), f"{path}.min_snr_db") <= 0.0:
            _fail_matrix(f"{path}.min_snr_db deve ser > 0.")
        _require_int_at_least(node.get("min_sample_size"), 30, f"{path}.min_sample_size")
        alpha_max = _require_finite_float(node.get("alpha_max"), f"{path}.alpha_max")
        if not (0.0 < alpha_max <= 0.05):
            _fail_matrix(f"{path}.alpha_max fora de (0, 0.05].")
        min_power = _require_finite_float(
            node.get("min_statistical_power"), f"{path}.min_statistical_power"
        )
        if not (0.8 <= min_power < 1.0):
            _fail_matrix(f"{path}.min_statistical_power fora de [0.8, 1.0).")

    def _validate_matrix_null_models(self, section: Any, exp_id: str, path: str) -> None:
        items = _require_sequence(section, path)
        if not items:
            _fail_matrix(f"{path} exige ao menos um modelo nulo clássico obrigatório (QNB-I03).")
        for idx, raw_item in enumerate(items):
            item = _require_mapping(raw_item, f"{path}[{idx}]")
            null_id = _require_non_empty_str(
                item.get("null_model_id"), f"{path}[{idx}].null_model_id"
            )
            if not null_id.startswith(f"{exp_id}-NULL-"):
                _fail_matrix(f"{path}[{idx}].null_model_id deve iniciar com '{exp_id}-NULL-'.")
            _require_bool(item.get("mandatory"), True, f"{path}[{idx}].mandatory")

    def _validate_matrix_non_equivalence(self, section: Any, path: str) -> None:
        node = _require_mapping(section, path)
        _require_bool(
            node.get("coherence_implies_entanglement"),
            False,
            f"{path}.coherence_implies_entanglement",
        )
        _require_bool(
            node.get("classical_correlation_implies_entanglement"),
            False,
            f"{path}.classical_correlation_implies_entanglement",
        )
        _require_bool(
            node.get("entanglement_witness_required"),
            True,
            f"{path}.entanglement_witness_required",
        )

    def _validate_matrix_replication(self, section: Any, path: str) -> None:
        node = _require_mapping(section, path)
        _require_int_at_least(node.get("min_independent_labs"), 2, f"{path}.min_independent_labs")
        _require_bool(
            node.get("blinded_protocol_required"), True, f"{path}.blinded_protocol_required"
        )
        _require_bool(
            node.get("preregistration_required"), True, f"{path}.preregistration_required"
        )
        _require_bool(
            node.get("independent_analysis_pipeline_required"),
            True,
            f"{path}.independent_analysis_pipeline_required",
        )
        _require_bool(
            node.get("raw_data_open_audit_required"),
            True,
            f"{path}.raw_data_open_audit_required",
        )
        _require_bool(node.get("single_lab_sufficient"), False, f"{path}.single_lab_sufficient")

    def _validate_matrix_subdomains(self, section: Any, path: str) -> None:
        items = _require_sequence(section, path)
        if len(items) != len(AACA_QNB_EXPECTED_SUBDOMAIN_IDS):
            _fail_matrix(
                f"{path} deve conter exatamente {len(AACA_QNB_EXPECTED_SUBDOMAIN_IDS)} "
                f"subdomínios fechados (QNB-01..QNB-08); obtido {len(items)}."
            )
        valid_protocols = set(AACA_QNB_EXPECTED_PROTOCOL_IDS)
        seen_ids: list[str] = []
        for idx, raw_item in enumerate(items):
            sub_path = f"{path}[{idx}]"
            sub = _require_mapping(raw_item, sub_path)
            sub_id = _require_non_empty_str(sub.get("subdomain_id"), f"{sub_path}.subdomain_id")
            seen_ids.append(sub_id)
            sub_name = _require_non_empty_str(sub.get("name"), f"{sub_path}.name")
            expected_name = AACA_QNB_EXPECTED_SUBDOMAIN_NAMES.get(sub_id)
            if expected_name is not None and sub_name != expected_name:
                _fail_matrix(
                    f"{sub_path}.name deve ser {expected_name!r} para {sub_id}; "
                    f"obtido {sub_name!r}."
                )
            _require_non_empty_str(sub.get("title_pt_br"), f"{sub_path}.title_pt_br")

            levels = _require_mapping(sub.get("evidence_levels"), f"{sub_path}.evidence_levels")
            for tier, expected_level in AACA_QNB_EXPECTED_SUBDOMAIN_EVIDENCE_LEVELS.items():
                if levels.get(tier) != expected_level:
                    _fail_matrix(
                        f"{sub_path}.evidence_levels.{tier} deve permanecer {expected_level!r}; "
                        f"obtido {levels.get(tier)!r}."
                    )

            _require_bool(
                sub.get("implicit_promotion_allowed"),
                False,
                f"{sub_path}.implicit_promotion_allowed",
            )
            _require_bool(sub.get("promotion_blocked"), True, f"{sub_path}.promotion_blocked")
            _require_bool(sub.get("authority_eligible"), False, f"{sub_path}.authority_eligible")

            covered_by = _require_non_empty_str_sequence(
                sub.get("covered_by_protocols"), f"{sub_path}.covered_by_protocols"
            )
            unknown_protocols = sorted(set(covered_by) - valid_protocols)
            if unknown_protocols:
                _fail_matrix(
                    f"{sub_path}.covered_by_protocols contém protocolos fora da matriz fechada: "
                    f"{unknown_protocols}."
                )

        if tuple(seen_ids) != AACA_QNB_EXPECTED_SUBDOMAIN_IDS:
            _fail_matrix(
                f"{path} deve conter exatamente {list(AACA_QNB_EXPECTED_SUBDOMAIN_IDS)}; "
                f"obtido {seen_ids!r}."
            )

    def _validate_matrix_experimental_protocols(self, section: Any, path: str) -> None:
        items = _require_sequence(section, path)
        if len(items) != len(AACA_QNB_EXPECTED_PROTOCOL_IDS):
            _fail_matrix(
                f"{path} deve conter exatamente {len(AACA_QNB_EXPECTED_PROTOCOL_IDS)} "
                f"protocolos experimentais fechados (QNB-EXP-01..QNB-EXP-05); obtido {len(items)}."
            )
        valid_subdomains = set(AACA_QNB_EXPECTED_SUBDOMAIN_IDS)
        required_invariants = set(AACA_QNB_REQUIRED_PROTOCOL_INVARIANTS)
        seen_ids: list[str] = []
        for idx, raw_item in enumerate(items):
            proto_path = f"{path}[{idx}]"
            proto = _require_mapping(raw_item, proto_path)
            proto_id = _require_non_empty_str(proto.get("protocol_id"), f"{proto_path}.protocol_id")
            seen_ids.append(proto_id)
            _require_non_empty_str(proto.get("protocol_key"), f"{proto_path}.protocol_key")
            _require_non_empty_str(proto.get("title"), f"{proto_path}.title")
            if proto.get("status") != "NOT_ESTABLISHED":
                _fail_matrix(
                    f"{proto_path}.status deve permanecer 'NOT_ESTABLISHED'; "
                    f"obtido {proto.get('status')!r}."
                )

            target_subdomains = _require_non_empty_str_sequence(
                proto.get("target_subdomains"), f"{proto_path}.target_subdomains"
            )
            unknown_subdomains = sorted(set(target_subdomains) - valid_subdomains)
            if unknown_subdomains:
                _fail_matrix(
                    f"{proto_path}.target_subdomains contém subdomínios fora da matriz fechada: "
                    f"{unknown_subdomains}."
                )

            _require_non_empty_str_sequence(
                proto.get("classical_null_models_required"),
                f"{proto_path}.classical_null_models_required",
            )
            _require_non_empty_str_sequence(
                proto.get("forbidden_conflations"), f"{proto_path}.forbidden_conflations"
            )
            _require_non_empty_str_sequence(
                proto.get("physiological_controls"), f"{proto_path}.physiological_controls"
            )
            _require_non_empty_str_sequence(
                proto.get("causal_identification_requirements"),
                f"{proto_path}.causal_identification_requirements",
            )
            _require_int_at_least(
                proto.get("multi_lab_replication_min_labs"),
                2,
                f"{proto_path}.multi_lab_replication_min_labs",
            )

            proto_locks = _require_mapping(
                proto.get("epistemic_locks"), f"{proto_path}.epistemic_locks"
            )
            for lock_key, expected_lock in AACA_QNB_EXPECTED_PROTOCOL_LOCKS.items():
                if proto_locks.get(lock_key) != expected_lock:
                    _fail_matrix(
                        f"{proto_path}.epistemic_locks.{lock_key} deve permanecer "
                        f"{expected_lock!r}; obtido {proto_locks.get(lock_key)!r}."
                    )

            enforced = _require_non_empty_str_sequence(
                proto.get("invariants_enforced"), f"{proto_path}.invariants_enforced"
            )
            missing_invariants = sorted(required_invariants - set(enforced))
            if missing_invariants:
                _fail_matrix(
                    f"{proto_path}.invariants_enforced omite invariantes obrigatórios: "
                    f"{missing_invariants}."
                )

        if tuple(seen_ids) != AACA_QNB_EXPECTED_PROTOCOL_IDS:
            _fail_matrix(
                f"{path} deve conter exatamente {list(AACA_QNB_EXPECTED_PROTOCOL_IDS)}; "
                f"obtido {seen_ids!r}."
            )

    def _validate_matrix_integration_mapping(self, section: Any, path: str) -> None:
        mapping = _require_mapping(section, path)
        if set(mapping.keys()) != set(AACA_QNB_EXPECTED_INTEGRATION_DOMAINS):
            _fail_matrix(
                f"{path} deve cobrir exatamente {list(AACA_QNB_EXPECTED_INTEGRATION_DOMAINS)}; "
                f"obtido {sorted(mapping.keys())!r}."
            )
        for domain_code in AACA_QNB_EXPECTED_INTEGRATION_DOMAINS:
            dom_path = f"{path}.{domain_code}"
            dom = _require_mapping(mapping.get(domain_code), dom_path)
            if dom.get("domain_code") != domain_code:
                _fail_matrix(
                    f"{dom_path}.domain_code deve ser {domain_code!r}; "
                    f"obtido {dom.get('domain_code')!r}."
                )
            _require_non_empty_str(dom.get("title"), f"{dom_path}.title")
            _require_non_empty_str(dom.get("coupling_mode"), f"{dom_path}.coupling_mode")
            _require_non_empty_str(dom.get("boundary_rule"), f"{dom_path}.boundary_rule")
            _require_bool(
                dom.get("mandatory_agi_dependency"),
                False,
                f"{dom_path}.mandatory_agi_dependency",
            )
            if domain_code == "D04":
                _require_bool(
                    dom.get("agi_core_depends_on_qnb"),
                    False,
                    f"{dom_path}.agi_core_depends_on_qnb",
                )

    def cross_validate_d02_profile(
        self,
        matrix: Mapping[str, Any],
        profile: D02PhysicalStatisticalProfile,
    ) -> QnbMatrixCrossValidationReport:
        """Cruza um perfil físico/estatístico `D02` com a entrada correspondente de `QNB-BENCH-01..QNB-BENCH-08`."""
        matrix_digest = self.validate_matrix(matrix)

        if not isinstance(profile, D02PhysicalStatisticalProfile):
            _fail_matrix("profile deve ser uma instância de D02PhysicalStatisticalProfile.")
        _require_non_empty_str(profile.profile_id, "profile.profile_id")
        _require_non_empty_str(profile.source_id, "profile.source_id")
        if profile.domain_code != AACA_QNB_DOMAIN_PROFILE_CODE:
            _fail_matrix(
                f"profile.domain_code deve ser {AACA_QNB_DOMAIN_PROFILE_CODE!r}; "
                f"obtido {profile.domain_code!r}."
            )

        # Valida metadata_jcs estrito e bloqueia metadados sintéticos ocultos em categorias empíricas
        try:
            meta = loads_strict_json_object(profile.metadata_jcs)
        except ValueError as exc:
            raise QnbMatrixValidationError(str(exc)) from exc

        # QNB-I01: bloqueio de epistemic laundering entre simulação/teoria e observação/evidência
        if profile.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES:
            if profile.origin not in ALLOWED_EMPIRICAL_QNB_ORIGINS:
                raise EpistemicLaunderingError(
                    "FAIL_CLOSED (QNB-I01): origem não experimental "
                    f"{profile.origin.value!r} não pode ser rotulada como "
                    f"{profile.epistemic_category.value!r}."
                )
            if str(meta.get("origin", "")).lower() in {"simulation", "synthetic", "theoretical"}:
                raise EpistemicLaunderingError(
                    "FAIL_CLOSED (QNB-I01): metadado sintético/teórico oculto em registro empírico."
                )

        # Localiza a entrada fechada QNB-BENCH-01..QNB-BENCH-08
        entry: Mapping[str, Any] | None = None
        for candidate in matrix["experiments"]:
            if candidate["experiment_id"] == profile.experiment_id:
                entry = candidate
                break
        if entry is None:
            _fail_matrix(
                f"experiment_id {profile.experiment_id!r} não pertence à matriz fechada "
                "QNB-BENCH-01..QNB-BENCH-08."
            )

        # QNB-I05: valida aderência estrita ao envelope físico/estatístico D02
        d02 = entry["d02_physical_statistical_profile"]
        temp_k = _require_finite_float(profile.temperature_k, "profile.temperature_k")
        if not (float(d02["temperature_min_k"]) <= temp_k <= float(d02["temperature_max_k"])):
            _fail_matrix(
                f"QNB-I05/D02: temperature_k={temp_k} fora do envelope "
                f"[{d02['temperature_min_k']}, {d02['temperature_max_k']}] K para {profile.experiment_id}."
            )

        decoherence_s = _require_finite_float(
            profile.decoherence_time_s, "profile.decoherence_time_s"
        )
        if decoherence_s <= 0.0:
            _fail_matrix("QNB-I05/D02: decoherence_time_s deve ser > 0.")

        obs_window_s = _require_finite_float(
            profile.observation_window_s, "profile.observation_window_s"
        )
        if obs_window_s < float(d02["observation_window_min_s"]):
            _fail_matrix(
                f"QNB-I05/D02: observation_window_s={obs_window_s} abaixo do mínimo "
                f"{d02['observation_window_min_s']} s para {profile.experiment_id}."
            )

        snr_db = _require_finite_float(profile.snr_db, "profile.snr_db")
        if snr_db < float(d02["min_snr_db"]):
            _fail_matrix(
                f"QNB-I05/D02: snr_db={snr_db} abaixo do mínimo {d02['min_snr_db']} dB "
                f"para {profile.experiment_id}."
            )

        sample_size = _require_int_at_least(
            profile.sample_size, int(d02["min_sample_size"]), "profile.sample_size"
        )

        alpha = _require_finite_float(profile.alpha, "profile.alpha")
        if not (0.0 < alpha <= float(d02["alpha_max"])):
            _fail_matrix(
                f"QNB-I05/D02: alpha={alpha} excede alpha_max={d02['alpha_max']} "
                f"para {profile.experiment_id}."
            )

        power = _require_finite_float(profile.statistical_power, "profile.statistical_power")
        if not (float(d02["min_statistical_power"]) <= power < 1.0):
            _fail_matrix(
                f"QNB-I05/D02: statistical_power={power} fora de "
                f"[{d02['min_statistical_power']}, 1.0) para {profile.experiment_id}."
            )

        # QNB-I03: valida modelos nulos clássicos obrigatórios
        required_null_ids = {m["null_model_id"] for m in entry["classical_null_models"]}
        submitted_by_id: dict[str, QnbClassicalNullModelResult] = {}
        for null_res in profile.classical_null_results:
            if not isinstance(null_res, QnbClassicalNullModelResult):
                _fail_matrix("classical_null_results deve conter QnbClassicalNullModelResult.")
            if null_res.null_model_id in submitted_by_id:
                _fail_matrix(f"QNB-I03: null_model_id duplicado: {null_res.null_model_id!r}.")
            p_val = _require_finite_float(
                null_res.p_value, f"null[{null_res.null_model_id}].p_value"
            )
            if not (0.0 <= p_val <= 1.0):
                _fail_matrix(f"QNB-I03: p_value fora de [0, 1] em {null_res.null_model_id!r}.")
            bf10 = _require_finite_float(
                null_res.bayes_factor_10, f"null[{null_res.null_model_id}].bayes_factor_10"
            )
            if bf10 <= 0.0:
                _fail_matrix(
                    f"QNB-I03: bayes_factor_10 deve ser > 0 em {null_res.null_model_id!r}."
                )
            _require_non_empty_str(
                null_res.test_statistic, f"null[{null_res.null_model_id}].test_statistic"
            )
            submitted_by_id[null_res.null_model_id] = null_res

        missing_nulls = sorted(required_null_ids - set(submitted_by_id.keys()))
        if missing_nulls:
            _fail_matrix(
                f"QNB-I03: modelos nulos clássicos obrigatórios ausentes para "
                f"{profile.experiment_id}: {missing_nulls}."
            )

        for req_id in sorted(required_null_ids):
            res = submitted_by_id[req_id]
            if not res.evaluated:
                _fail_matrix(
                    f"QNB-I03: modelo nulo clássico obrigatório {req_id!r} não foi avaliado."
                )
            if profile.claims_non_trivial_quantum_effect:
                if not res.falsified or res.p_value >= alpha:
                    raise EpistemicLaunderingError(
                        f"FAIL_CLOSED (QNB-I03): afirmação de efeito quântico não-trivial "
                        f"bloqueada porque o modelo nulo clássico {req_id!r} não foi falsificado "
                        f"(falsified={res.falsified}, p_value={res.p_value}, alpha={alpha})."
                    )

        # QNB-I04: critérios de não-equivalência a emaranhamento
        if profile.claims_quantum_entanglement:
            if profile.coherence_signature_only or not profile.entanglement_witness_verified:
                raise EpistemicLaunderingError(
                    f"FAIL_CLOSED (QNB-I04): coerência espectroscópica ou correlação clássica "
                    f"não equivale a emaranhamento quântico em {profile.experiment_id}; exige "
                    f"entanglement_witness_verified=True e coherence_signature_only=False."
                )

        # QNB-I07: replicação multi-laboratório independente
        rep = profile.replication
        if not isinstance(rep, QnbMultiLabReplicationRecord):
            _fail_matrix("profile.replication deve ser QnbMultiLabReplicationRecord.")
        unique_labs = tuple(
            sorted(
                {
                    lab.strip()
                    for lab in rep.independent_lab_ids
                    if isinstance(lab, str) and lab.strip()
                }
            )
        )
        min_labs = int(entry["multi_lab_replication"]["min_independent_labs"])

        requires_full_replication = (
            profile.epistemic_category is EpistemicCategory.EVIDENCE
            or profile.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE
            or profile.claims_non_trivial_quantum_effect
        )
        if requires_full_replication:
            if len(unique_labs) < min_labs:
                _fail_matrix(
                    f"QNB-I07: replicação multi-laboratório insuficiente para "
                    f"{profile.experiment_id}; exigidos >= {min_labs} laboratórios independentes, "
                    f"obtidos {len(unique_labs)}."
                )
            if not rep.blinded_protocol:
                _fail_matrix(f"QNB-I07: protocolo cego obrigatório em {profile.experiment_id}.")
            if not rep.preregistered:
                _fail_matrix(f"QNB-I07: pré-registro obrigatório em {profile.experiment_id}.")
            if not rep.independent_analysis_pipeline:
                _fail_matrix(
                    f"QNB-I07: pipeline de análise independente obrigatório em {profile.experiment_id}."
                )
            if not rep.raw_data_open_audit:
                _fail_matrix(
                    f"QNB-I07: auditoria aberta de dados brutos obrigatória em {profile.experiment_id}."
                )

        profile_payload = {
            "profile_id": profile.profile_id,
            "experiment_id": profile.experiment_id,
            "domain_code": profile.domain_code,
            "temperature_k": temp_k,
            "decoherence_time_s": decoherence_s,
            "observation_window_s": obs_window_s,
            "snr_db": snr_db,
            "sample_size": sample_size,
            "alpha": alpha,
            "statistical_power": power,
            "origin": profile.origin.value,
            "epistemic_category": profile.epistemic_category.value,
            "maturity": profile.maturity.value,
            "claims_non_trivial_quantum_effect": profile.claims_non_trivial_quantum_effect,
            "claims_quantum_entanglement": profile.claims_quantum_entanglement,
            "entanglement_witness_verified": profile.entanglement_witness_verified,
            "coherence_signature_only": profile.coherence_signature_only,
            "evaluated_null_model_ids": sorted(required_null_ids),
            "independent_lab_ids": list(unique_labs),
        }
        profile_digest = sha256_jcs_digest(profile_payload)

        return QnbMatrixCrossValidationReport(
            contract_id=AACA_QNB_CONTRACT_ID,
            profile_id=profile.profile_id,
            experiment_id=profile.experiment_id,
            domain_code=profile.domain_code,
            verdict=QnbCrossValidationVerdict.CONFORMANT_WITHIN_AUDIT_SCOPE,
            matrix_digest_sha256=matrix_digest,
            profile_digest_sha256=profile_digest,
            checked_invariants=AACA_QNB_REQUIRED_INVARIANTS,
            evaluated_null_model_ids=tuple(sorted(required_null_ids)),
            independent_lab_count=len(unique_labs),
            implementation_status=str(matrix["normative_state"]["IMPLEMENTATION"]),
            specification_status=str(matrix["normative_state"]["SPECIFICATION"]),
            authority_eligible=False,
        )

    def map_to_epistemic_node(
        self,
        matrix: Mapping[str, Any],
        profile: D02PhysicalStatisticalProfile,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> tuple[EpistemicNode, QnbMatrixCrossValidationReport]:
        """Valida o perfil D02 contra a matriz QNB e projeta em `EpistemicNode` do Reality IR."""
        report = self.cross_validate_d02_profile(matrix, profile)

        extension = (
            RealityExtension.QUANTUM
            if profile.claims_quantum_entanglement and profile.entanglement_witness_verified
            else RealityExtension.PHYSICAL
        )
        symbol_type = (
            "QuantumState" if extension is RealityExtension.QUANTUM else "PhysicalMeasurement"
        )
        payload: dict[str, Any] = {
            "experiment_id": profile.experiment_id,
            "domain_code": profile.domain_code,
            "temperature_k": profile.temperature_k,
            "decoherence_time_s": profile.decoherence_time_s,
            "observation_window_s": profile.observation_window_s,
            "snr_db": profile.snr_db,
            "sample_size": profile.sample_size,
            "alpha": profile.alpha,
            "statistical_power": profile.statistical_power,
            "value": profile.snr_db,
            "uncertainty": max(0.01, profile.alpha),
            "unit": "dB",
        }
        metadata: dict[str, Any] = {
            "validator_profile_id": AACA_QNB_PROFILE_ID,
            "contract_id": AACA_QNB_CONTRACT_ID,
            "experiment_id": profile.experiment_id,
            "domain_code": profile.domain_code,
            "matrix_digest_sha256": report.matrix_digest_sha256,
            "implementation_status": report.implementation_status,
            "specification_status": report.specification_status,
            "authority_eligible": False,
        }
        node = self._parser.parse_node(
            node_id=f"aaca-qnb-{profile.experiment_id.lower()}-{profile.profile_id}",
            category=profile.epistemic_category,
            maturity=profile.maturity,
            extension=extension,
            symbol_type=symbol_type,
            payload=payload,
            origin=profile.origin,
            source_id=profile.source_id,
            observation_record=observation_record,
            metadata=metadata,
        )
        return node, report


__all__ = [
    "AACA_QNB_CONTRACT_ID",
    "AACA_QNB_DOMAIN_PROFILE_CODE",
    "AACA_QNB_EXPECTED_EXPERIMENT_IDS",
    "AACA_QNB_EXPECTED_INTEGRATION_DOMAINS",
    "AACA_QNB_EXPECTED_NORMATIVE_STATE",
    "AACA_QNB_EXPECTED_PROTOCOL_IDS",
    "AACA_QNB_EXPECTED_PROTOCOL_LOCKS",
    "AACA_QNB_EXPECTED_STATUS",
    "AACA_QNB_EXPECTED_SUBDOMAIN_EVIDENCE_LEVELS",
    "AACA_QNB_EXPECTED_SUBDOMAIN_IDS",
    "AACA_QNB_EXPECTED_SUBDOMAIN_NAMES",
    "AACA_QNB_FORBIDDEN_PROMOTION_FLAGS",
    "AACA_QNB_PROFILE_ID",
    "AACA_QNB_REQUIRED_INVARIANTS",
    "AACA_QNB_REQUIRED_PROTOCOL_INVARIANTS",
    "AACA_QNB_SCHEMA_VERSION",
    "ALLOWED_EMPIRICAL_QNB_ORIGINS",
    "FORBIDDEN_EMPIRICAL_QNB_ORIGINS",
    "AacaQnbMatrixValidator",
    "AacaQnbMatrixValidatorProtocol",
    "D02PhysicalStatisticalProfile",
    "QnbClassicalNullModelResult",
    "QnbCrossValidationVerdict",
    "QnbMatrixCrossValidationReport",
    "QnbMatrixValidationError",
    "QnbMultiLabReplicationRecord",
]
