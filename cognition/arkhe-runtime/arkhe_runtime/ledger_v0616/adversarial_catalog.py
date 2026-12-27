"""Catálogo adversarial completo `T-001..T-115` (Checklist I) do `LedgerV0616` / `NCA-001`.

Este módulo define os contratos fechados, o índice `O(1)` por `test_id` para todos
os 115 cenários adversariais (`T-001..T-115`) com estado inicial explícito
`NOT_STARTED` (zero falsos positivos) e o avaliador determinístico fail-closed de
cobertura real (sem `unittest.mock` e sem `assert` em código de produção).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .adversarial_catalog_specs import (
    _DOMAIN_RANGES as _SPECS_DOMAIN_RANGES,
)
from .adversarial_catalog_specs import (
    _EXPLICIT_CASE_SPECS as _SPECS_EXPLICIT_CASE_SPECS,
)
from .contracts import POLICY_VERSION, IntegrityError
from .crypto_and_locks_v0616 import is_hex64, is_nonneg_int, sha256_json

ADVERSARIAL_CATALOG_SCHEMA = "aaca-adversarial-catalog-v0.6.17"
ADVERSARIAL_CATALOG_TOTAL_CASES = 115

_TEST_ID_RE = re.compile(r"^T-(00[1-9]|0[1-9][0-9]|10[0-9]|11[0-5])$")

ADVERSARIAL_CATALOG_IDS: tuple[str, ...] = tuple(
    f"T-{idx:03d}" for idx in range(1, ADVERSARIAL_CATALOG_TOTAL_CASES + 1)
)

PRIORITY_SUITE_I_IDS: tuple[str, ...] = (
    "T-010",
    "T-023",
    "T-024",
    "T-030",
    "T-031",
    "T-050",
    "T-063",
    "T-072",
    "T-073",
    "T-092",
    "T-095",
    "T-114",
)

COMPLEMENTARY_BOUNDARY_IDS: tuple[str, ...] = (
    "T-001",
    "T-005",
    "T-018",
    "T-035",
    "T-054",
    "T-068",
    "T-080",
    "T-105",
)

SUITE_I_DOMAIN_IDS: dict[str, tuple[str, ...]] = {
    "CRYPTO_IDENTITY_TRUST_STORE": tuple(f"T-{idx:03d}" for idx in range(1, 16)),
    "STRICT_JSON_SCHEMA_DOS": tuple(f"T-{idx:03d}" for idx in range(16, 31)),
    "PATH_PROVENANCE_KERNEL_LOCKS": tuple(f"T-{idx:03d}" for idx in range(31, 46)),
    "DOMAIN_SEMANTICS_M4_ADJUDICATION": tuple(f"T-{idx:03d}" for idx in range(46, 61)),
    "ANCHOR_ANTI_ROLLBACK_WITNESS": tuple(f"T-{idx:03d}" for idx in range(61, 76)),
    "QUARANTINE_RECOVERY_JOURNALS": tuple(f"T-{idx:03d}" for idx in range(76, 96)),
    "NCA001_ATTESTATION_MANIFEST_GATES": tuple(f"T-{idx:03d}" for idx in range(96, 116)),
}

SUITE_I_CORE_BATCH_IDS: tuple[str, ...] = tuple(
    sorted(
        set(SUITE_I_DOMAIN_IDS["CRYPTO_IDENTITY_TRUST_STORE"])
        | set(SUITE_I_DOMAIN_IDS["STRICT_JSON_SCHEMA_DOS"])
        | set(SUITE_I_DOMAIN_IDS["PATH_PROVENANCE_KERNEL_LOCKS"])
        | set(SUITE_I_DOMAIN_IDS["DOMAIN_SEMANTICS_M4_ADJUDICATION"])
        | set(PRIORITY_SUITE_I_IDS)
        | set(COMPLEMENTARY_BOUNDARY_IDS)
    )
)

SUITE_I_EXT_BATCH_IDS: tuple[str, ...] = tuple(
    tid for tid in ADVERSARIAL_CATALOG_IDS if tid not in set(SUITE_I_CORE_BATCH_IDS)
)

SUITE_I_IMPLEMENTED_IDS: tuple[str, ...] = ADVERSARIAL_CATALOG_IDS

ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY = (
    "LEDGER_V0617_CHECKLIST_I_CATALOG_T001_T115 | "
    "ONLY_EXECUTED_REAL_NO_MOCK_COUNTS_AS_TESTED_PASS | "
    "UNEXECUTED_REMAINS_NOT_STARTED | AGI_NOT_DEMONSTRATED"
)


class AdversarialTestState(str, Enum):
    """Estados fechados de execução do catálogo adversarial `T-001..T-115`."""

    NOT_STARTED = "NOT_STARTED"
    TESTED_PASS = "TESTED_PASS"
    TESTED_FAIL = "TESTED_FAIL"
    BLOCKED = "BLOCKED"


def _validate_test_id(test_id: object) -> str:
    if not isinstance(test_id, str) or not _TEST_ID_RE.match(test_id):
        raise IntegrityError(f"INVALID_ADVERSARIAL_TEST_ID ({test_id!r})")
    return test_id


@dataclass(frozen=True)
class AdversarialTestCase:
    """Definição imutável de um caso do catálogo adversarial `T-001..T-115`."""

    test_id: str
    domain: str
    title: str
    target_invariant: str
    priority_checklist_i: bool
    initial_state: AdversarialTestState = AdversarialTestState.NOT_STARTED

    def __post_init__(self) -> None:
        _validate_test_id(self.test_id)
        if not isinstance(self.domain, str) or not self.domain.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_DOMAIN ({self.test_id})")
        if not isinstance(self.title, str) or not self.title.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_TITLE ({self.test_id})")
        if not isinstance(self.target_invariant, str) or not self.target_invariant.strip():
            raise IntegrityError(f"INVALID_ADVERSARIAL_TARGET_INVARIANT ({self.test_id})")
        if not isinstance(self.priority_checklist_i, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_PRIORITY_FLAG ({self.test_id})")
        if self.initial_state is not AdversarialTestState.NOT_STARTED:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_CASE_MUST_START_NOT_STARTED ({self.test_id}={self.initial_state!r})"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o caso de teste em dicionário canônico."""
        return {
            "test_id": self.test_id,
            "domain": self.domain,
            "title": self.title,
            "target_invariant": self.target_invariant,
            "priority_checklist_i": self.priority_checklist_i,
            "initial_state": self.initial_state.value,
        }


@dataclass(frozen=True)
class AdversarialExecutionResult:
    """Resultado imutável de execução de um caso adversarial com disciplina anti-gaming."""

    test_id: str
    state: AdversarialTestState
    executed_real: bool
    used_mocks: bool
    evidence_sha256: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        _validate_test_id(self.test_id)
        if not isinstance(self.state, AdversarialTestState):
            raise IntegrityError(f"INVALID_ADVERSARIAL_TEST_STATE ({self.test_id}={self.state!r})")
        if not isinstance(self.executed_real, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EXECUTED_REAL_FLAG ({self.test_id})")
        if not isinstance(self.used_mocks, bool):
            raise IntegrityError(f"INVALID_ADVERSARIAL_USED_MOCKS_FLAG ({self.test_id})")
        if not isinstance(self.detail, str):
            raise IntegrityError(f"INVALID_ADVERSARIAL_DETAIL ({self.test_id})")

        if self.state is AdversarialTestState.TESTED_PASS:
            if self.used_mocks:
                raise IntegrityError(f"ADVERSARIAL_MOCKED_PASS_FORBIDDEN ({self.test_id})")
            if not self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_PASS_REQUIRES_REAL_EXECUTION ({self.test_id})")
            if not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"ADVERSARIAL_PASS_REQUIRES_EVIDENCE_SHA256 ({self.test_id})")
        elif self.state is AdversarialTestState.TESTED_FAIL:
            if not self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_FAIL_REQUIRES_REAL_EXECUTION ({self.test_id})")
            if not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"ADVERSARIAL_FAIL_REQUIRES_EVIDENCE_SHA256 ({self.test_id})")
        elif self.state is AdversarialTestState.NOT_STARTED:
            if self.executed_real:
                raise IntegrityError(f"ADVERSARIAL_NOT_STARTED_CANNOT_BE_EXECUTED ({self.test_id})")
            if self.evidence_sha256 is not None and not is_hex64(self.evidence_sha256):
                raise IntegrityError(f"INVALID_ADVERSARIAL_EVIDENCE_SHA256 ({self.test_id})")
        elif self.evidence_sha256 is not None and not is_hex64(self.evidence_sha256):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EVIDENCE_SHA256 ({self.test_id})")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado de execução em dicionário canônico."""
        return {
            "test_id": self.test_id,
            "state": self.state.value,
            "executed_real": self.executed_real,
            "used_mocks": self.used_mocks,
            "evidence_sha256": self.evidence_sha256,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AdversarialCoverageReport:
    """Relatório determinístico e fail-closed de cobertura do catálogo `T-001..T-115`."""

    total_catalog_cases: int
    executed_real_count: int
    tested_pass_count: int
    tested_fail_count: int
    blocked_count: int
    not_started_count: int
    priority_total_count: int
    priority_pass_count: int
    results_by_id: dict[str, AdversarialTestState]
    passed_ids: tuple[str, ...]
    failed_ids: tuple[str, ...]
    blocked_ids: tuple[str, ...]
    not_started_ids: tuple[str, ...]
    coverage_ratio: float
    report_sha256: str
    epistemic_boundary: str = ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY
    schema: str = ADVERSARIAL_CATALOG_SCHEMA
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.schema != ADVERSARIAL_CATALOG_SCHEMA:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_POLICY ({self.policy_version!r})")

        for label, value in (
            ("total_catalog_cases", self.total_catalog_cases),
            ("executed_real_count", self.executed_real_count),
            ("tested_pass_count", self.tested_pass_count),
            ("tested_fail_count", self.tested_fail_count),
            ("blocked_count", self.blocked_count),
            ("not_started_count", self.not_started_count),
            ("priority_total_count", self.priority_total_count),
            ("priority_pass_count", self.priority_pass_count),
        ):
            if not is_nonneg_int(value):
                raise IntegrityError(f"INVALID_ADVERSARIAL_COUNT ({label}={value!r})")

        if self.total_catalog_cases != ADVERSARIAL_CATALOG_TOTAL_CASES:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_SIZE_MISMATCH ({self.total_catalog_cases} != {ADVERSARIAL_CATALOG_TOTAL_CASES})"
            )
        if not isinstance(self.results_by_id, dict) or set(self.results_by_id.keys()) != set(
            ADVERSARIAL_CATALOG_IDS
        ):
            raise IntegrityError("ADVERSARIAL_RESULTS_BY_ID_INCOMPLETE_OR_EXTRA")
        for tid, st in self.results_by_id.items():
            if not isinstance(st, AdversarialTestState):
                raise IntegrityError(f"INVALID_ADVERSARIAL_RESULT_STATE ({tid}={st!r})")

        if (
            self.tested_pass_count
            + self.tested_fail_count
            + self.blocked_count
            + self.not_started_count
            != self.total_catalog_cases
        ):
            raise IntegrityError("ADVERSARIAL_STATE_COUNTS_SUM_MISMATCH")
        if self.tested_pass_count != len(self.passed_ids):
            raise IntegrityError("ADVERSARIAL_PASSED_COUNT_MISMATCH")
        if self.tested_fail_count != len(self.failed_ids):
            raise IntegrityError("ADVERSARIAL_FAILED_COUNT_MISMATCH")
        if self.blocked_count != len(self.blocked_ids):
            raise IntegrityError("ADVERSARIAL_BLOCKED_COUNT_MISMATCH")
        if self.not_started_count != len(self.not_started_ids):
            raise IntegrityError("ADVERSARIAL_NOT_STARTED_COUNT_MISMATCH")
        if self.executed_real_count != self.tested_pass_count + self.tested_fail_count:
            raise IntegrityError("ADVERSARIAL_EXECUTED_REAL_COUNT_MISMATCH")
        if self.priority_total_count != len(PRIORITY_SUITE_I_IDS):
            raise IntegrityError("ADVERSARIAL_PRIORITY_TOTAL_MISMATCH")
        if self.priority_pass_count > self.priority_total_count:
            raise IntegrityError("ADVERSARIAL_PRIORITY_PASS_EXCEEDS_TOTAL")
        if not is_hex64(self.report_sha256):
            raise IntegrityError("INVALID_ADVERSARIAL_REPORT_SHA256")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de cobertura em dicionário canônico."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "total_catalog_cases": self.total_catalog_cases,
            "executed_real_count": self.executed_real_count,
            "tested_pass_count": self.tested_pass_count,
            "tested_fail_count": self.tested_fail_count,
            "blocked_count": self.blocked_count,
            "not_started_count": self.not_started_count,
            "priority_total_count": self.priority_total_count,
            "priority_pass_count": self.priority_pass_count,
            "passed_ids": list(self.passed_ids),
            "failed_ids": list(self.failed_ids),
            "blocked_ids": list(self.blocked_ids),
            "not_started_ids": list(self.not_started_ids),
            "results_by_id": {
                tid: self.results_by_id[tid].value for tid in ADVERSARIAL_CATALOG_IDS
            },
            "coverage_ratio": self.coverage_ratio,
            "epistemic_boundary": self.epistemic_boundary,
            "report_sha256": self.report_sha256,
        }


# ---------------------------------------------------------------------------
# Definição canônica do catálogo completo T-001..T-115 (estado inicial NOT_STARTED)
# ---------------------------------------------------------------------------

_DOMAIN_RANGES: tuple[tuple[int, int, str, str], ...] = _SPECS_DOMAIN_RANGES or (
    (1, 15, "CRYPTO_IDENTITY_TRUST_STORE", "Ed25519 por principal e imutabilidade do trust store"),
    (16, 30, "STRICT_JSON_SCHEMA_DOS", "JSON estrito F0.1, limites anti-DoS e schema fechado"),
    (31, 45, "PATH_PROVENANCE_KERNEL_LOCKS", "Anti-symlink, allowed_root e travas de kernel"),
    (46, 60, "DOMAIN_SEMANTICS_M4_ADJUDICATION", "Semântica de domínio, adjudicação e recibos M4"),
    (61, 75, "ANCHOR_ANTI_ROLLBACK_WITNESS", "AnchorAuthorityService, anti-rollback e testemunha"),
    (76, 95, "QUARANTINE_RECOVERY_JOURNALS", "Quarentena, recuperação de cauda e journals"),
    (
        96,
        115,
        "NCA001_ATTESTATION_MANIFEST_GATES",
        "Adaptador NCA-001, atestação, manifesto e gates",
    ),
)

_EXPLICIT_CASE_SPECS: dict[str, tuple[str, str]] = _SPECS_EXPLICIT_CASE_SPECS or {
    "T-001": (
        "Rejeição fail-closed de assinatura Ed25519 forjada ou principal não registrado (rogue)",
        "I-5: verificação Ed25519 somente por chaves públicas registradas",
    ),
    "T-002": (
        "Rejeição fail-closed de assinatura Ed25519 adulterada sobre payload modificado",
        "I-5: integridade criptográfica Ed25519 sobre payload canônico",
    ),
    "T-003": (
        "Rejeição fail-closed de assinatura Ed25519 malformada ou não hexadecimal",
        "I-5: formato hex128 estrito em verify_action_signature",
    ),
    "T-004": (
        "Rejeição fail-closed de papel desconhecido ou não autorizado para a operação",
        "I-5: matriz OPERATION_ROLES e VALID_ROLES por principal",
    ),
    "T-005": (
        "Replay histórico com revogação por época (revoked_at_anchor_seq)",
        "I-5: fronteira temporal de revogação no AuthorityTrustStore",
    ),
    "T-006": (
        "Rejeição fail-closed de operação desconhecida e anchor_seq negativo ou booleano",
        "I-5: validação estrita de operation e anchor_seq em verify_action_signature_at_epoch",
    ),
    "T-007": (
        "Rejeição fail-closed de chave pública Ed25519 com hex inválido ou bytes fora de curva",
        "I-5: decodificação antecipada de Ed25519PublicKey no registro",
    ),
    "T-008": (
        "Rejeição fail-closed de principal com roles vazias, papel inválido ou flag active não booleana",
        "I-5: validação estrita de metadados em register_principal",
    ),
    "T-009": (
        "Rejeição fail-closed de principal ativo com revoked_at_anchor_seq preenchido ou época inválida",
        "I-5: coerência entre active e revoked_at_anchor_seq",
    ),
    "T-010": (
        "Bloqueio de reativação/sobrescrita de principal revogado e mutação de trust store selado",
        "I-5 / G1: PRINCIPAL_REVOKED_REUSE_FORBIDDEN e TRUST_STORE_SEALED_IMMUTABLE",
    ),
    "T-011": (
        "Rejeição fail-closed de revogação dupla ou revogação de principal desconhecido",
        "I-5: PRINCIPAL_ALREADY_REVOKED e UNKNOWN_PRINCIPAL em revoke_principal",
    ),
    "T-012": (
        "Bloqueio de revogação sem época em trust store selado e permissão controlada com época",
        "I-5 / G1: imutabilidade pós-selagem em revoke_principal",
    ),
    "T-013": (
        "Separação criptográfica de domínios (domain_tag) em assinatura Ed25519",
        "I-5: isolamento entre domínios de assinatura em sign_obj/verify_action_signature",
    ),
    "T-014": (
        "Reconstrução determinística de snapshot e digest histórico do trust store por época",
        "I-5: to_dict_at_epoch e trust_store_digest_at_epoch fail-closed",
    ),
    "T-015": (
        "Validação de identificador de principal e round-trip de chave privada Ed25519",
        "I-5: PrincipalSigner.from_private_hex e validate_identifier",
    ),
    "T-016": (
        "Rejeição fail-closed de sintaxe JSON inválida em strict_json_loads",
        "F0.1: INVALID_JSON_SYNTAX sem coerção silenciosa",
    ),
    "T-017": (
        "Rejeição fail-closed de limites max_bytes e max_depth inválidos (zero, negativo, booleano)",
        "F0.1 / K1-K24: validação de parâmetros anti-DoS em strict_json_loads",
    ),
    "T-018": (
        "Rejeição fail-closed de UTF-8 inválido e tipo de entrada inválido em strict_json_loads",
        "F0.1: desserialização JSON estrita sem coerção silenciosa",
    ),
    "T-019": (
        "Rejeição fail-closed de string UTF-8 multibyte excedendo max_bytes em bytes codificados",
        "F0.1 / K1-K24: limite de bytes UTF-8 sobre str em strict_json_loads",
    ),
    "T-020": (
        "Fronteira exata de profundidade JSON (max_depth aceito vs max_depth+1 rejeitado em objetos)",
        "F0.1 / K1-K24: contagem exata de profundidade em _assert_json_max_depth",
    ),
    "T-021": (
        "Rejeição fail-closed de chaves JSON duplicadas em objetos aninhados e listas",
        "F0.1: DUPLICATE_JSON_KEY_REJECTED recursivo via object_pairs_hook",
    ),
    "T-022": (
        "Rejeição fail-closed de surrogates UTF-8 inválidos em str e NaN/Infinity em canonical_json",
        "F0.1: codificação UTF-8 estrita e allow_nan=False em canonical_json",
    ),
    "T-023": (
        "Rejeição fail-closed de chaves JSON duplicadas e constantes NaN/Infinity",
        "F0.1 / K1-K24: DUPLICATE_JSON_KEY_REJECTED e NON_JSON_CONSTANT_REJECTED",
    ),
    "T-024": (
        "Rejeição fail-closed de excesso de profundidade e tamanho máximo JSON anti-DoS",
        "F0.1 / K1-K24: JSON_DOS_LIMIT_EXCEEDED (DEFAULT_MAX_JSON_DEPTH/BYTES)",
    ),
    "T-025": (
        "Preservação de chaves/colchetes literais dentro de strings JSON sem falso positivo de profundidade",
        "F0.1: scanner léxico de profundidade ignora delimitadores escapados em strings",
    ),
    "T-026": (
        "Rejeição fail-closed de event_kind desconhecido e evento não-dicionário em apply_event_semantic",
        "Contrato B: KNOWN_EVENT_KINDS e EVENT_MUST_BE_DICT",
    ),
    "T-027": (
        "Rejeição fail-closed de chaves obrigatórias ausentes no schema fechado de evento",
        "Contrato B: MISSING_EVENT_KEYS contra EVENT_ALLOWED_KEYS_BY_KIND",
    ),
    "T-028": (
        "Rejeição fail-closed de linha em branco e ausência de nova linha final em replay_v0616",
        "F0.1 / Contrato B: EMPTY_LINE_FORBIDDEN e MISSING_TRAILING_NEWLINE",
    ),
    "T-029": (
        "Rejeição fail-closed de chave duplicada e NaN dentro de linha JSONL no replay_v0616",
        "F0.1: strict_json_loads aplicado em todas as linhas de replay_v0616",
    ),
    "T-030": (
        "Rejeição fail-closed de chave extra fora do schema fechado de eventos e policy_version",
        "Contrato B: EVENT_ALLOWED_KEYS_BY_KIND e POLICY_VERSION",
    ),
    "T-031": (
        "Rejeição fail-closed de symlink em destino ou ancestral e fuga de allowed_root",
        "H-160 / H-169: SYMLINK_COMPONENT_REJECTED e PATH_OUTSIDE_ALLOWED_ROOT",
    ),
    "T-032": (
        "Rejeição fail-closed de caminho relativo, vazio ou contendo byte NUL em assert_safe_path_no_symlinks",
        "H-160: PATH_MUST_BE_ABSOLUTE e INVALID_PATH_STRING",
    ),
    "T-033": (
        "Rejeição fail-closed de symlink em diretório intermediário ancestral",
        "H-160: varredura completa de prefixos ancestrais em assert_safe_path_no_symlinks",
    ),
    "T-034": (
        "Rejeição fail-closed de allowed_root relativo ou contendo symlink",
        "H-160: ALLOWED_ROOT_MUST_BE_ABSOLUTE e SYMLINK_IN_ALLOWED_ROOT",
    ),
    "T-035": (
        "Contenção real de KernelFileLock e bloqueio fail-closed de NFS/SMB/CIFS",
        "H-143 / G3: LOCK_BUSY e NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED",
    ),
    "T-036": (
        "Detecção fail-closed de colisão de caminhos em assert_distinct_paths",
        "H-169: PATH_COLLISION_DETECTED para caminhos canônicos equivalentes",
    ),
    "T-037": (
        "Publicação exclusiva atômica via write_atomic_exclusive_link sem sobrescrever alvo existente",
        "H-168: criação exclusiva crash-atomic com os.link e rejeição de symlink",
    ),
    "T-038": (
        "Bloqueio fail-closed de escape de allowed_root e byte NUL em write_append_fsync",
        "H-160: PATH_OUTSIDE_ALLOWED_ROOT e INVALID_PATH_STRING em anexação durável",
    ),
    "T-039": (
        "Injeção determinística de falha parcial e erro de fsync em write_append_fsync",
        "H-168: FaultInjectedError em inject_partial_write e inject_fsync_error",
    ),
    "T-040": (
        "Rejeição fail-closed de fs_type_detector não chamável em KernelFileLock",
        "H-143 / G3: FS_TYPE_DETECTOR_MUST_BE_CALLABLE",
    ),
    "T-041": (
        "Detecção fail-closed de substituição do arquivo de trava durante posse em KernelFileLock",
        "H-143: LOCK_REPLACED_WHILE_HELD por verificação de (st_dev, st_ino)",
    ),
    "T-042": (
        "Ordenação canônica e rollback automático em contenção parcial de MultiKernelFileLock",
        "H-143 / G5: prevenção de deadlock e liberação reversa em falha",
    ),
    "T-043": (
        "Rejeição fail-closed de symlink como lock_path em KernelFileLock",
        "H-143 / H-160: SYMLINK_COMPONENT_REJECTED antes da abertura da trava",
    ),
    "T-044": (
        "Rejeição fail-closed de prefixos de filesystem de rede adicionais (smb, smb2, smbfs, nfs4)",
        "G3: BLOCKED_NETWORK_FILESYSTEM_TYPES em assert_local_durable_filesystem",
    ),
    "T-045": (
        "Contrato fail-closed de disjunção de diretórios em assert_disjoint_directories",
        "V617-I13: WITNESS_DIRECTORY_NOT_DISJOINT para diretórios iguais, ancestrais ou NUL",
    ),
    "T-046": (
        "Rejeição fail-closed de event_id duplicado, previous_event_digest divergente e event_digest adulterado",
        "Contrato B: integridade de encadeamento e unicidade em apply_event_semantic",
    ),
    "T-047": (
        "Rejeição fail-closed de evidence_id duplicado e namespace de evidência não autorizado",
        "Contrato B / C: DUPLICATE_EVIDENCE_ID e UNAUTHORIZED_NAMESPACE",
    ),
    "T-048": (
        "Rejeição fail-closed de status inicial fora de UNQUALIFIED/PENDING e envelope inconsistente",
        "Contrato B: INITIAL_STATUS_MUST_BE_UNQUALIFIED_PENDING e EVIDENCE_ENVELOPE_MISMATCH",
    ),
    "T-049": (
        "Rejeição fail-closed de transição de adjudicação proibida e par (qual, adj) inconsistente",
        "Contrato C: FORBIDDEN_ADJ_TRANSITION e INCONSISTENT_QUAL_ADJ_PAIR",
    ),
    "T-050": (
        "Bloqueio fail-closed de M4 com CONTRADICT ativo, digest adulterado ou papel indevido",
        "Contrato C / M4: compute_m4_pass e AdjudicationError",
    ),
    "T-051": (
        "Regras fail-closed de SUPERSEDED exigindo substituto válido na mesma hipótese",
        "Contrato C: SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE e hipótese correspondente",
    ),
    "T-052": (
        "Validação fail-closed de compute_m4_pass contra duplicatas, referência ausente e namespace sintético",
        "Contrato C / M4: DUPLICATE_EVIDENCE_IDS_IN_M4_LIST, MISSING_EVIDENCE_REFERENCE e SYNTHETIC_PIPELINE_CHECK",
    ),
    "T-053": (
        "Aprovação M4 após descarte qualificado de CONTRADICT e bloqueio com receipt adulterado",
        "Contrato C / M4: RECEIPT_ALL_PASS_SEMANTIC_MISMATCH e RECEIPT_SNAPSHOT_MISMATCH",
    ),
    "T-054": (
        "Bloqueio fail-closed de ciclo em dependências e fechamento indevido de investigação",
        "Contrato B: aciclicidade de DEPENDENCY_REGISTERED e integridade de investigações",
    ),
    "T-055": (
        "Bloqueio fail-closed de auto-dependência, dependência duplicada e fechamento inexistente",
        "Contrato B: DEPENDENCY_CYCLE_REJECTED, DUPLICATE_OPEN_DEPENDENCY e CLOSING_NONEXISTENT_DEPENDENCY",
    ),
    "T-056": (
        "Bloqueio fail-closed de ARCHIVE com investigação obrigatória aberta ou dependência pendente",
        "Contrato B: MANDATORY_INVESTIGATION_OPEN e PENDING_DEPENDENTS_BLOCK_ARCHIVE",
    ),
    "T-057": (
        "Bloqueio fail-closed de continuidade de versão e transição de hipótese inválida",
        "Contrato B: VERSION_CONTINUITY_VIOLATION e INVALID_TRANSITION",
    ),
    "T-058": (
        "Bloqueio fail-closed de RESOLVE sem recibo M4 válido ou com recibo obsoleto",
        "Contrato B / M4: INVALID_OR_STALE_RECEIPT e UNEXPECTED_RECEIPT_ON_NON_RESOLVE",
    ),
    "T-059": (
        "Bloqueio fail-closed de reason_code inválido e duplicação de investigação obrigatória",
        "Contrato B: INVALID_REASON_CODE e INVESTIGATION_ALREADY_OPEN",
    ),
    "T-060": (
        "Ciclo completo ARCHIVE->REACTIVATE e RESOLVE->REOPEN com sequência determinística de episódios",
        "Contrato B: EPISODE_ID_SEQUENCE_MISMATCH e continuidade de estado de hipótese",
    ),
    "T-061": (
        "Reserva e ativação fail-closed de ledger via reserve_new_ledger e activate_reserved_ledger",
        "H-166: ciclo RESERVED->REGISTERED_CLEAN e bloqueio de reserva duplicada",
    ),
    "T-062": (
        "Rejeição fail-closed de schema, policy_version ou chaves inválidas em anchor_registry.json",
        "H-166: schema fechado ANCHOR_ROOT_KEYS em load_verified_unlocked",
    ),
    "T-063": (
        "Detecção de rollback de âncora abaixo da testemunha e obrigatoriedade em NCA_001_CONTROLLED",
        "G2 / G10: ANCHOR_ROLLBACK_DETECTED e WITNESS_REQUIRED_FOR_NCA001_CONTROLLED",
    ),
    "T-064": (
        "Detecção fail-closed de divergência de trust_store_digest no anchor_registry.json",
        "H-166 / I-5: vinculação criptográfica entre âncora e AuthorityTrustStore",
    ),
    "T-065": (
        "Validação de schema fechado de entrada de âncora RESERVED e REGISTERED_CLEAN",
        "H-165 / H-166: campos proibidos em validate_anchor_entry_v0616",
    ),
    "T-066": (
        "Validação de schema fechado de entrada de âncora PENDING, CLEAN_VERIFIED e APPROVED",
        "H-165 / H-167: approval_digest obrigatório em APPROVED e proibido em PENDING/CLEAN_VERIFIED",
    ),
    "T-067": (
        "Rejeição fail-closed de testemunha monotônica que recua época (WITNESS_NON_MONOTONIC)",
        "G2: monotonicidade estrita da testemunha em disco",
    ),
    "T-068": (
        "Veredito contratual TESTED_FAIL/NOT_APPROVED em modo LOCAL_DEV_ONLY sem testemunha",
        "G2 / G10: NCA001AntiRollbackGateResult sem promoção indevida",
    ),
    "T-069": (
        "Bloqueio fail-closed de AnchorAuthorityService em NCA_001_CONTROLLED com testemunha inválida",
        "G2 / G10: validação de MonotonicEpochWitnessProtocol na inicialização",
    ),
    "T-070": (
        "Rotação real de segmento via rotate_segment() com SegmentCheckpoint assinado e replay contínuo",
        "V617: encadeamento causal de segmentos com verificação Ed25519",
    ),
    "T-071": (
        "Detecção fail-closed de adulteração de state_digest e assinatura em SegmentCheckpoint",
        "V617: V0617_SEGMENT_CHAIN_MISMATCH em checkpoint corrompido",
    ),
    "T-072": (
        "Detecção fail-closed de adulteração do anchor_registry.json e entries_digest",
        "H-166: integridade Ed25519 e entries_digest no AnchorAuthorityService",
    ),
    "T-073": (
        "Limite de eventos por segmento e rejeição de truncamento/substituição abaixo da âncora",
        "P0-01: SEGMENT_EVENT_LIMIT_EXCEEDED e SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR",
    ),
    "T-074": (
        "Detecção fail-closed de lacuna (gap) na sequência de segmentos arquivados",
        "V617: V0617_SEGMENT_CHAIN_MISMATCH em ARCHIVED_SEGMENT_SEQUENCE_GAP",
    ),
    "T-075": (
        "Detecção fail-closed de rollback em segment_id/base_sequence/anchor_epoch de checkpoint",
        "V617: V0617_SEGMENT_ROLLBACK em metadados não positivos de SegmentCheckpoint",
    ),
    "T-076": (
        "Validação fail-closed de tx_intent com transição de contagem, digest e evento divergentes",
        "P1-02: validate_tx_intent_v0617 fail-closed para desvios de schema e digest",
    ),
    "T-077": (
        "Validação fail-closed de recovery_op com IDs, caminhos relativos, retenção e fase inválidos",
        "P1-03: validate_recovery_op_v0617 fail-closed",
    ),
    "T-078": (
        "Validação fail-closed de approval_op com digests fora de hex64 e fase inválida",
        "P1-07: validate_approval_op_v0617 fail-closed",
    ),
    "T-079": (
        "Classificação fechada de variantes QUARANTINED_SUPERSEDED (REGISTERED_CLEAN vs RECOVERED)",
        "P1-05: classify_quarantined_superseded_variant_v0617 e rejeição de violações",
    ),
    "T-080": (
        "Validação de schema fechado de journals e rejeição de variantes híbridas QUARANTINED_SUPERSEDED",
        "P1-02 / P1-03 / P1-05 / P1-07: schemas fechados de journals e quarentena",
    ),
    "T-081": (
        "Validação fail-closed de manifesto de recuperação (chaves, schema, hashes e divergência original/quarentena)",
        "H-169: validate_manifest_v0616",
    ),
    "T-082": (
        "Validação fail-closed de política de retenção e waiver no manifesto de recuperação",
        "H-169: WAIVER_FORBIDDEN_WHEN_RETENTION_REQUIRED e WAIVER_REQUIRED_WHEN_NOT_RETAINED",
    ),
    "T-083": (
        "Validação fail-closed de flags de cauda corrompida, stop_reason e colisão de caminhos no manifesto",
        "H-169: coerência de tail_integrity_failed, recovery_status e assert_distinct_paths",
    ),
    "T-084": (
        "Bloqueio fail-closed de quarentena sobre ledger em status RESERVED, PENDING ou QUARANTINED_SUPERSEDED",
        "P0-01: QUARANTINE_BLOCKED_SOURCE_STATUSES em quarantine_and_recover_segment",
    ),
    "T-085": (
        "Recuperação limpa CLEAN_VERIFIED sem cauda corrompida preserva continuidade gravável",
        "P0-01 / H-167: recovery_status=RECOVERY_VERIFIED e escrita pós-recuperação",
    ),
    "T-086": (
        "Recuperação idempotente após falha injetada em AFTER_QUARANTINE",
        "H-168 / I-4: retomada de crash na fase QUARANTINE_PUBLISHED",
    ),
    "T-087": (
        "Recuperação idempotente após falha injetada em AFTER_RECOVERED",
        "H-168 / I-4: retomada de crash na fase RECOVERED_PUBLISHED",
    ),
    "T-088": (
        "Recuperação idempotente após falha injetada em AFTER_MANIFEST",
        "H-168 / I-4: retomada de crash na fase MANIFEST_PUBLISHED",
    ),
    "T-089": (
        "Recuperação idempotente após falha injetada em AFTER_PENDING",
        "H-168 / I-4: retomada de crash na fase PENDING_PUBLISHED",
    ),
    "T-090": (
        "Recuperação idempotente após falha injetada em AFTER_ANCHOR_COMMIT",
        "H-168 / I-4: retomada de crash na fase ANCHOR_COMMITTED",
    ),
    "T-091": (
        "Rejeição explícita (approved=False) em resume_from_recovery mantém segmento bloqueado",
        "H-165 / I-2: reprovação mantém portão de escrita fechado",
    ),
    "T-092": (
        "Quarentena e recuperação de cauda corrompida com bloqueio de escrita enquanto PENDING",
        "H-168 / I-4: quarantine_and_recover_segment e portão PENDING fail-closed",
    ),
    "T-093": (
        "Retomada idempotente de resume_from_recovery após falhas em AFTER_APPROVAL_JOURNAL e AFTER_APPROVAL_FILE",
        "H-168 / I-4: máquina de fases de aprovação até APPROVED",
    ),
    "T-094": (
        "Reconciliação fail-closed de transação em voo (reconcile_in_flight_tx) após falhas em _run_tx",
        "H-168 / I-4: AFTER_TX_INTENT, AFTER_APPEND e AFTER_ANCHOR_COMMIT",
    ),
    "T-095": (
        "Rejeição de aprovação por principal revogado/rogue e divergência no ramo APPROVED",
        "P0-04 / H-165: APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH e assinatura Ed25519",
    ),
    "T-096": (
        "Rejeição fail-closed de perfil de implantação inválido e testemunha inválida em NCA001LedgerAdapter",
        "G7 / G10: ALLOWED_NCA001_DEPLOYMENT_PROFILES e MonotonicEpochWitnessProtocol",
    ),
    "T-097": (
        "Execução real ponta a ponta de NCA001LedgerAdapter.run_controlled_cycle em disco sem mocks",
        "G7: ciclo controlado NCA-001 completo com recibos M4 e auditorias RO/WR",
    ),
    "T-098": (
        "Veredito anti-rollback G2=PASS e G10=APPROVED no perfil NCA_001_CONTROLLED com testemunha ativa",
        "G2 / G10: evaluate_anti_rollback_gate_verdict no modo controlado",
    ),
    "T-099": (
        "Validação fail-closed de contrato SignedPlatformAttestation (schema, OS, commit_sha, passed sem executed)",
        "G3: invariantes estruturais de SignedPlatformAttestation",
    ),
    "T-100": (
        "Validação fail-closed de verify_platform_attestation (trust_store ausente, OS divergente, assinatura forjada)",
        "G3: verificação Ed25519 em domínio dedicado PLATFORM_ATTESTATION_SIGN_DOMAIN",
    ),
    "T-101": (
        "Promoção de G3=PASS com atestação Windows assinada válida e G3=FAIL com atestação reprovada",
        "G3: evaluate_platform_lock_matrix com atestação Ed25519 verificada",
    ),
    "T-102": (
        "Rejeição fail-closed de papel não autorizado na assinatura de SignedPlatformAttestation",
        "G3 / I-5: SIGN_PLATFORM_ATTESTATION restrito a m4_gate/anchor_authority",
    ),
    "T-103": (
        "Bloqueio fail-closed de G3=PASS em NCA001SignedGateReport sem matriz POSIX+Windows+NFS completa",
        "G3 / G8: G3_CANNOT_PASS_WITHOUT_BOTH_PLATFORMS_AND_NFS_NEGATIVE",
    ),
    "T-104": (
        "Bloqueio fail-closed de promoção ALL_P0_RESOLVED/FROZEN quando qualquer check H-173..H-184 falha",
        "G8: EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS",
    ),
    "T-105": (
        "Matriz de travas G3=PARTIAL explícito sem Windows assinado e rejeição de atestação inválida",
        "G3: evaluate_platform_lock_matrix e verify_platform_attestation",
    ),
    "T-106": (
        "Emissão e verificação criptográfica de NCA001SignedGateReport via emit_signed_gate_report",
        "G8: verify_signed_nca001_report e MANIFEST.sha256 do relatório assinado",
    ),
    "T-107": (
        "Detecção fail-closed de adulteração de report_sha256, payload ou assinatura em verify_signed_nca001_report",
        "G8: NCA001_REPORT_SHA256_MISMATCH e ED25519_SIGNATURE_INVALID",
    ),
    "T-108": (
        "Verificação fail-closed de MANIFEST.sha256 ausente, vazio ou com linha malformada",
        "G8: V0617_MANIFEST_MISSING, V0617_MANIFEST_EMPTY e V0617_MANIFEST_MALFORMED_LINE",
    ),
    "T-109": (
        "Verificação fail-closed de MANIFEST.sha256 com hex inválido, caminho absoluto, duplicata ou arquivo ausente",
        "G8: validações de entrada em verify_v0617_sha256_manifest",
    ),
    "T-110": (
        "Detecção de arquivos extras não manifestados (unmanifested_files) e symlink em MANIFEST.sha256",
        "G8 / H-160: rastreio de unmanifested_files e SYMLINK_COMPONENT_REJECTED",
    ),
    "T-111": (
        "Bloqueio de auto-aprovação em G12 na matriz de homologação G0-G12",
        "G12: proibição de auto-aprovação (approver_id == author_id ou executor_id)",
    ),
    "T-112": (
        "Bloqueio epistêmico de evidência declared_only e de promoção FROZEN sem pré-requisitos G0-G11",
        "G0 / G12: separação IMPLEMENTED != TESTED_PASS != HOMOLOGATED != FROZEN",
    ),
    "T-113": (
        "Invariante epistêmico imutável AGI=NOT_DEMONSTRATED em HomologationMatrixReport",
        "G0: AGI_EPISTEMIC_BOUNDARY_VIOLATION em homologation.py",
    ),
    "T-114": (
        "Verificação fail-closed de MANIFEST.sha256 e bloqueio epistêmico de promoção prematura",
        "G8: verify_v0617_sha256_manifest e NCA001SignedGateReport",
    ),
    "T-115": (
        "Bloqueio de promoção de filesystem de rede (NFS/SMB/CIFS) na matriz G9 de homologação",
        "G9: NETWORK_FILESYSTEM_NOT_ESTABLISHED e 4 plataformas obrigatórias",
    ),
}

_PRIORITY_SET: frozenset[str] = frozenset(PRIORITY_SUITE_I_IDS)


def _domain_for_index(idx: int) -> tuple[str, str]:
    for start, end, domain, default_invariant in _DOMAIN_RANGES:
        if start <= idx <= end:
            return domain, default_invariant
    raise IntegrityError(f"ADVERSARIAL_INDEX_OUT_OF_RANGE ({idx})")


def build_adversarial_catalog() -> dict[str, AdversarialTestCase]:
    """Constrói índice `O(1)` imutável por `test_id` com todos os 115 casos em `NOT_STARTED`."""
    catalog: dict[str, AdversarialTestCase] = {}
    for idx in range(1, ADVERSARIAL_CATALOG_TOTAL_CASES + 1):
        test_id = f"T-{idx:03d}"
        domain, default_invariant = _domain_for_index(idx)
        explicit = _EXPLICIT_CASE_SPECS.get(test_id)
        if explicit is not None:
            title, target_invariant = explicit
        else:
            title = f"Cenário adversarial {test_id} do domínio {domain} (pendente de implementação)"
            target_invariant = default_invariant
        catalog[test_id] = AdversarialTestCase(
            test_id=test_id,
            domain=domain,
            title=title,
            target_invariant=target_invariant,
            priority_checklist_i=(test_id in _PRIORITY_SET),
            initial_state=AdversarialTestState.NOT_STARTED,
        )
    return catalog


ADVERSARIAL_CATALOG: dict[str, AdversarialTestCase] = build_adversarial_catalog()


def get_adversarial_test_case(
    test_id: str,
    *,
    catalog: Mapping[str, AdversarialTestCase] | None = None,
) -> AdversarialTestCase:
    """Consulta `O(1)` por `test_id` no catálogo adversarial, falhando fechado se ausente."""
    valid_id = _validate_test_id(test_id)
    source = ADVERSARIAL_CATALOG if catalog is None else catalog
    case = source.get(valid_id)
    if case is None:
        raise IntegrityError(f"ADVERSARIAL_UNKNOWN_TEST_ID ({valid_id})")
    return case


def _validate_catalog_mapping(
    catalog: Mapping[str, AdversarialTestCase],
) -> None:
    if not isinstance(catalog, Mapping):
        raise IntegrityError("ADVERSARIAL_CATALOG_MUST_BE_MAPPING")
    if len(catalog) != ADVERSARIAL_CATALOG_TOTAL_CASES or set(catalog.keys()) != set(
        ADVERSARIAL_CATALOG_IDS
    ):
        raise IntegrityError(
            f"ADVERSARIAL_CATALOG_INCOMPLETE_OR_EXTRA (len={len(catalog)}, expected={ADVERSARIAL_CATALOG_TOTAL_CASES})"
        )
    for test_id, case in catalog.items():
        if not isinstance(case, AdversarialTestCase):
            raise IntegrityError(f"INVALID_ADVERSARIAL_CATALOG_ENTRY ({test_id!r})")
        if case.test_id != test_id:
            raise IntegrityError(
                f"ADVERSARIAL_CATALOG_KEY_MISMATCH (key={test_id!r}, case={case.test_id!r})"
            )
        if case.initial_state is not AdversarialTestState.NOT_STARTED:
            raise IntegrityError(f"ADVERSARIAL_CATALOG_CASE_MUST_START_NOT_STARTED ({test_id})")


def evaluate_adversarial_coverage(
    results: Iterable[AdversarialExecutionResult],
    *,
    catalog: Mapping[str, AdversarialTestCase] | None = None,
    epistemic_boundary: str = ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY,
) -> AdversarialCoverageReport:
    """Calcula a cobertura real fail-closed sobre os 115 casos `T-001..T-115` em tempo `O(N + R)`.

    Garante:
      - Catálogo completo com exatamente 115 IDs únicos (`T-001..T-115`) iniciados em `NOT_STARTED`.
      - Indexação `O(1)` por `test_id` sem varreduras quadráticas.
      - Rejeição fail-closed de IDs desconhecidos, duplicados ou resultados fora de contrato.
      - Casos não executados permanecem explicitamente em `NOT_STARTED` (zero falsos positivos).
      - Digest determinístico `report_sha256` sobre o payload canônico.
    """
    source_catalog = ADVERSARIAL_CATALOG if catalog is None else catalog
    _validate_catalog_mapping(source_catalog)

    if not isinstance(epistemic_boundary, str) or not epistemic_boundary.strip():
        raise IntegrityError("INVALID_ADVERSARIAL_EPISTEMIC_BOUNDARY")

    observed: dict[str, AdversarialExecutionResult] = {}
    for item in results:
        if not isinstance(item, AdversarialExecutionResult):
            raise IntegrityError(f"INVALID_ADVERSARIAL_EXECUTION_RESULT ({type(item).__name__})")
        if item.test_id not in source_catalog:
            raise IntegrityError(f"ADVERSARIAL_UNKNOWN_TEST_ID ({item.test_id})")
        if item.test_id in observed:
            raise IntegrityError(f"ADVERSARIAL_DUPLICATE_RESULT_ID ({item.test_id})")
        observed[item.test_id] = item

    results_by_id: dict[str, AdversarialTestState] = {}
    passed_list: list[str] = []
    failed_list: list[str] = []
    blocked_list: list[str] = []
    not_started_list: list[str] = []
    priority_total = 0
    priority_pass = 0

    for test_id in ADVERSARIAL_CATALOG_IDS:
        case = source_catalog[test_id]
        if case.priority_checklist_i:
            priority_total += 1
        exec_result = observed.get(test_id)
        state = AdversarialTestState.NOT_STARTED if exec_result is None else exec_result.state
        results_by_id[test_id] = state
        if state is AdversarialTestState.TESTED_PASS:
            passed_list.append(test_id)
            if case.priority_checklist_i:
                priority_pass += 1
        elif state is AdversarialTestState.TESTED_FAIL:
            failed_list.append(test_id)
        elif state is AdversarialTestState.BLOCKED:
            blocked_list.append(test_id)
        else:
            not_started_list.append(test_id)

    executed_real_count = len(passed_list) + len(failed_list)
    coverage_ratio = round(len(passed_list) / ADVERSARIAL_CATALOG_TOTAL_CASES, 6)

    unsigned_payload = {
        "schema": ADVERSARIAL_CATALOG_SCHEMA,
        "policy_version": POLICY_VERSION,
        "total_catalog_cases": ADVERSARIAL_CATALOG_TOTAL_CASES,
        "executed_real_count": executed_real_count,
        "tested_pass_count": len(passed_list),
        "tested_fail_count": len(failed_list),
        "blocked_count": len(blocked_list),
        "not_started_count": len(not_started_list),
        "priority_total_count": priority_total,
        "priority_pass_count": priority_pass,
        "passed_ids": passed_list,
        "failed_ids": failed_list,
        "blocked_ids": blocked_list,
        "not_started_ids": not_started_list,
        "results_by_id": {tid: results_by_id[tid].value for tid in ADVERSARIAL_CATALOG_IDS},
        "coverage_ratio": coverage_ratio,
        "epistemic_boundary": epistemic_boundary,
    }
    report_sha256 = sha256_json(unsigned_payload)

    return AdversarialCoverageReport(
        total_catalog_cases=ADVERSARIAL_CATALOG_TOTAL_CASES,
        executed_real_count=executed_real_count,
        tested_pass_count=len(passed_list),
        tested_fail_count=len(failed_list),
        blocked_count=len(blocked_list),
        not_started_count=len(not_started_list),
        priority_total_count=priority_total,
        priority_pass_count=priority_pass,
        results_by_id=results_by_id,
        passed_ids=tuple(passed_list),
        failed_ids=tuple(failed_list),
        blocked_ids=tuple(blocked_list),
        not_started_ids=tuple(not_started_list),
        coverage_ratio=coverage_ratio,
        report_sha256=report_sha256,
        epistemic_boundary=epistemic_boundary,
    )


def validate_scenario_dispatch_table(
    runners: Mapping[str, Callable[..., AdversarialExecutionResult]],
    *,
    expected_ids: Iterable[str] | None = None,
) -> tuple[str, ...]:
    """Valida em tempo `O(N)` um mapa de despacho `O(1)` (`dict[str, Callable]`) por `test_id`."""
    if not isinstance(runners, Mapping):
        raise IntegrityError("ADVERSARIAL_DISPATCH_TABLE_MUST_BE_MAPPING")
    validated_keys: list[str] = []
    for test_id, fn in runners.items():
        valid_id = _validate_test_id(test_id)
        if not callable(fn):
            raise IntegrityError(f"ADVERSARIAL_DISPATCH_ENTRY_NOT_CALLABLE ({valid_id})")
        validated_keys.append(valid_id)
    sorted_keys = tuple(sorted(validated_keys))
    if expected_ids is not None:
        expected_tuple = tuple(sorted(_validate_test_id(tid) for tid in expected_ids))
        if sorted_keys != expected_tuple:
            missing = sorted(set(expected_tuple) - set(sorted_keys))
            extra = sorted(set(sorted_keys) - set(expected_tuple))
            raise IntegrityError(
                f"ADVERSARIAL_DISPATCH_TABLE_MISMATCH (missing={missing}, extra={extra})"
            )
    return sorted_keys


__all__ = [
    "ADVERSARIAL_CATALOG",
    "ADVERSARIAL_CATALOG_IDS",
    "ADVERSARIAL_CATALOG_SCHEMA",
    "ADVERSARIAL_CATALOG_TOTAL_CASES",
    "ADVERSARIAL_DEFAULT_EPISTEMIC_BOUNDARY",
    "COMPLEMENTARY_BOUNDARY_IDS",
    "PRIORITY_SUITE_I_IDS",
    "SUITE_I_CORE_BATCH_IDS",
    "SUITE_I_DOMAIN_IDS",
    "SUITE_I_EXT_BATCH_IDS",
    "SUITE_I_IMPLEMENTED_IDS",
    "AdversarialCoverageReport",
    "AdversarialExecutionResult",
    "AdversarialTestCase",
    "AdversarialTestState",
    "build_adversarial_catalog",
    "evaluate_adversarial_coverage",
    "get_adversarial_test_case",
    "validate_scenario_dispatch_table",
]
