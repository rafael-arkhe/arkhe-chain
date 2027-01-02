"""Primitivas executáveis e verificadores fail-closed do AEMA-001/P30.

Implementa os contratos definidos em `arkhe_runtime.aema_p30_contracts`,
reaproveitando os helpers canônicos de `StrictJSON` e `JCS` (RFC 8785) de
`arkhe_runtime.experiment_contract` sem duplicação de parsers:

- Validação contra os 10 JSON Schemas Draft 2020-12 (`validate_aema_schema`);
- `ValidateClassifyInputs`, `VerifyIrrelevanceProof` e `ClassifyVerdict` (`V45-01`–`V45-05`);
- `StrictJSON -> JCS` (RFC 8785) + `O0-I15` (`P_r`, `F(r)`, `TransformationCorrectness`);
- Handshake `HKDF-SHA256` + `confirm_init_hex`/`confirm_resp_hex` + ML-KEM FIPS 203;
- Classificação de estado de auditoria `O0-I17` (`classify_audit_state`).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from arkhe_runtime.aema_p30_contracts import (
    CONFIRM_INIT_DOMAIN,
    CONFIRM_INIT_ROLE,
    CONFIRM_RESP_DOMAIN,
    CONFIRM_RESP_ROLE,
    HKDF_INFO_C2S,
    HKDF_INFO_S2C,
    IDEMPOTENCY_FINGERPRINT_DOMAIN,
    IDEMPOTENCY_FINGERPRINT_VERSION,
    MLKEM_768_CIPHERTEXT_BYTES,
    MLKEM_768_PUBLIC_KEY_BYTES,
    SHA256_HEX_PATTERN,
    STRICT_JSON_MAX_BYTES,
    STRICT_JSON_MAX_DEPTH,
    AemaP30Error,
    AemaStrictJsonError,
    AuditState,
    AuditStateClassificationResult,
    AuditStateSignals,
    AuthorizedTransformation,
    CheckInput,
    ClassifyVerdictResult,
    ErrorClass,
    EvidenceStatus,
    EvidenceValidationResult,
    HandshakeConfirmTags,
    HandshakeDerivedKeys,
    HistoricalEvidence,
    IrrelevanceProofResolverProtocol,
    IrrelevanceProofVerificationResult,
    IrrelevanceSignatureVerifierProtocol,
    KeyPermission,
    KeyRegistryEntry,
    KeyRegistrySnapshotModel,
    KeyStatus,
    ProofResolutionStatus,
    TransformationApplierProtocol,
    TransformationArtifactResolverProtocol,
    TransformationCorrectnessResult,
    TransformationDecision,
    TransformationRequest,
    TransformationStatus,
    TriBool,
    Verdict,
    get_aema_schema,
)
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
    strict_json_loads,
)

_SHA256_RE = re.compile(SHA256_HEX_PATTERN)
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_SEMVER_CONSTRAINT_RE = re.compile(r"^(>=|<=|>|<|==|=|\^|~)?\s*(\d+)\.(\d+)\.(\d+)$")


# =============================================================================
# Validação dos 10 JSON Schemas Draft 2020-12
# =============================================================================


def build_strict_format_checker() -> FormatChecker:
    """Constrói `FormatChecker` estrito para timestamps RFC 3339 UTC (`Z`)."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_utc_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("date-time deve ser estritamente UTC com sufixo 'Z'.")
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    return checker


def _parse_utc_timestamp(value: str) -> datetime:
    """Analisa timestamp RFC 3339 UTC estrito com sufixo `Z`."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise AemaP30Error(
            f"Timestamp UTC inválido (esperado sufixo 'Z'): {value!r}.",
            reason_code="INVALID_UTC_TIMESTAMP",
        )
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AemaP30Error(
            f"Timestamp UTC malformado: {value!r}.",
            reason_code="INVALID_UTC_TIMESTAMP",
        ) from exc


def validate_aema_schema(schema_name: str, instance: Any) -> None:
    """Valida instância contra um dos 10 JSON Schemas fechados AEMA-001/P30 (Draft 2020-12)."""
    schema = get_aema_schema(schema_name)
    validator = Draft202012Validator(schema, format_checker=build_strict_format_checker())
    validator.validate(instance)


# =============================================================================
# `ValidateClassifyInputs`, `VerifyIrrelevanceProof` e `ClassifyVerdict` (`V45-01`–`V45-05`)
# =============================================================================


def _malformed_input_result(reason_code: str = "MALFORMED_INPUT") -> ClassifyVerdictResult:
    return ClassifyVerdictResult(
        verdict=Verdict.REJECT,
        reason_code=reason_code,
        error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
        internal_fault=False,
        failed_checks=(),
        unavailable_checks=(),
    )


def validate_classify_inputs(
    checks: Sequence[CheckInput] | None,
    historical_status: HistoricalEvidence | Any,
    validation_results: Mapping[str, EvidenceValidationResult] | None,
) -> ClassifyVerdictResult | None:
    """Valida entradas de `ClassifyVerdict` de modo fail-closed.

    Retorna `None` quando todas as entradas satisfazem o contrato; caso contrário,
    retorna `ClassifyVerdictResult(REJECT, MALFORMED_INPUT, DETERMINISTIC_INPUT_VIOLATION)`.
    """
    if (
        checks is None
        or isinstance(checks, (str, bytes, bytearray))
        or not isinstance(checks, Sequence)
    ):
        return _malformed_input_result()
    if len(checks) == 0:
        return _malformed_input_result()

    if not isinstance(historical_status, HistoricalEvidence):
        return _malformed_input_result()

    if validation_results is None or not isinstance(validation_results, Mapping):
        return _malformed_input_result()

    seen_ids: set[str] = set()
    for item in checks:
        if not isinstance(item, CheckInput):
            return _malformed_input_result()
        if not isinstance(item.check_id, str) or not item.check_id.strip():
            return _malformed_input_result()
        if item.check_id in seen_ids:
            return _malformed_input_result()
        seen_ids.add(item.check_id)

        if not isinstance(item.result, TriBool):
            return _malformed_input_result()
        if type(item.evidence_required) is not bool:
            return _malformed_input_result()
        if not isinstance(item.evidence_status, EvidenceStatus):
            return _malformed_input_result()
        if item.evidence_ref is not None and not isinstance(item.evidence_ref, str):
            return _malformed_input_result()
        if item.irrelevance_proof_ref is not None and not isinstance(
            item.irrelevance_proof_ref, str
        ):
            return _malformed_input_result()

    for key, val in validation_results.items():
        if not isinstance(key, str) or key not in seen_ids:
            return _malformed_input_result()
        if not isinstance(val, EvidenceValidationResult):
            return _malformed_input_result()
        for field_val in (
            val.resolved,
            val.content_hash_matched,
            val.bound_to_check_id,
            val.issuer_authorized,
            val.signature_valid,
            val.not_expired,
        ):
            if not isinstance(field_val, TriBool):
                return _malformed_input_result()

    return None


def _find_issuer_key(
    snapshot: KeyRegistrySnapshotModel,
    *,
    key_id: str,
    issuer_id: str,
) -> KeyRegistryEntry | None:
    for entry in snapshot.entries:
        if entry.key_id == key_id and entry.signer_id == issuer_id:
            return entry
    return None


def verify_irrelevance_proof(
    proof_ref: str | None,
    check: CheckInput,
    now_utc: str,
    snapshot: KeyRegistrySnapshotModel | None,
    proof_resolver: IrrelevanceProofResolverProtocol,
    sig_verifier: IrrelevanceSignatureVerifierProtocol,
) -> IrrelevanceProofVerificationResult:
    """Verifica `OptionalIrrelevanceProof` de forma estritamente fail-closed (`V45-01`–`V45-05`).

    Regras normativas:
    - Isenta exclusivamente `check.evidence_required is False and check.evidence_status == UNAVAILABLE`;
    - Nunca isenta `check.result == UNAVAILABLE`;
    - Exige `proof_ref` SHA-256 (`^[a-f0-9]{64}$`), resolução determinística, conformidade
      com `OptionalIrrelevanceProof`, vínculo `proof.check_id == check.check_id`, janela
      `issued_at_utc <= now_utc <= expires_at_utc`, emissor `ACTIVE` com permissão
      `IRRELEVANCE_ATTESTER` em `KeyRegistrySnapshot` e assinatura aceita (`ACCEPT`).
    """
    if check.evidence_required is not False or check.evidence_status != EvidenceStatus.UNAVAILABLE:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="IRRELEVANCE_PROOF_SCOPE_VIOLATION",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if not isinstance(proof_ref, str) or not _SHA256_RE.fullmatch(proof_ref):
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="INVALID_PROOF_REF",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    try:
        now_dt = _parse_utc_timestamp(now_utc)
    except AemaP30Error:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="INVALID_NOW_UTC",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    try:
        resolution = proof_resolver(proof_ref)
    except Exception:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.BLOCKED,
            reason_code="PROOF_RESOLVER_INTERNAL_ERROR",
            error_class=ErrorClass.UNKNOWN_OR_INTERNAL_ERROR,
            internal_fault=True,
        )

    if resolution.status == ProofResolutionStatus.UNAVAILABLE:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.BLOCKED,
            reason_code="PROOF_RESOLVER_UNAVAILABLE",
            error_class=ErrorClass.DEPENDENCY_UNAVAILABLE_NON_INFRA,
            internal_fault=False,
        )

    if resolution.status == ProofResolutionStatus.MISSING or resolution.proof is None:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="PROOF_NOT_FOUND",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    proof = dict(resolution.proof)
    try:
        validate_aema_schema("OptionalIrrelevanceProof", proof)
    except ValidationError:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="INVALID_PROOF_SCHEMA",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if proof["check_id"] != check.check_id:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="PROOF_CHECK_ID_MISMATCH",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    try:
        issued_dt = _parse_utc_timestamp(proof["issued_at_utc"])
        expires_dt = _parse_utc_timestamp(proof["expires_at_utc"])
    except AemaP30Error:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="INVALID_PROOF_TIMESTAMP",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if not (issued_dt <= now_dt <= expires_dt):
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="PROOF_EXPIRED_OR_NOT_YET_VALID",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if snapshot is None:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.BLOCKED,
            reason_code="KEY_REGISTRY_UNAVAILABLE",
            error_class=ErrorClass.DEPENDENCY_UNAVAILABLE_NON_INFRA,
            internal_fault=False,
        )

    key_entry = _find_issuer_key(
        snapshot,
        key_id=proof["key_id"],
        issuer_id=proof["issuer_id"],
    )
    if key_entry is None:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="ISSUER_KEY_NOT_FOUND",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if key_entry.status != KeyStatus.ACTIVE:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="ISSUER_KEY_NOT_ACTIVE",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if KeyPermission.IRRELEVANCE_ATTESTER not in key_entry.permissions:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.REJECT,
            reason_code="ISSUER_MISSING_IRRELEVANCE_ATTESTER_PERMISSION",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    try:
        sig_verdict = sig_verifier(proof, key_entry)
    except Exception:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.BLOCKED,
            reason_code="SIG_VERIFIER_INTERNAL_ERROR",
            error_class=ErrorClass.UNKNOWN_OR_INTERNAL_ERROR,
            internal_fault=True,
        )

    if sig_verdict == Verdict.ACCEPT:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.ACCEPT,
            reason_code="IRRELEVANCE_PROOF_ACCEPTED",
            error_class=ErrorClass.NONE,
            internal_fault=False,
        )
    if sig_verdict == Verdict.BLOCKED:
        return IrrelevanceProofVerificationResult(
            verdict=Verdict.BLOCKED,
            reason_code="SIG_VERIFIER_UNAVAILABLE",
            error_class=ErrorClass.DEPENDENCY_UNAVAILABLE_NON_INFRA,
            internal_fault=False,
        )
    return IrrelevanceProofVerificationResult(
        verdict=Verdict.REJECT,
        reason_code="INVALID_PROOF_SIGNATURE",
        error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
        internal_fault=False,
    )


def _evaluate_valid_evidence_symmetry(
    check: CheckInput,
    validation_results: Mapping[str, EvidenceValidationResult],
) -> TriBool:
    """Aplica validação simétrica dos 6 campos `TriBool` para evidência `VALID`."""
    if not isinstance(check.evidence_ref, str) or not check.evidence_ref.strip():
        return TriBool.FALSE
    result = validation_results.get(check.check_id)
    if result is None:
        return TriBool.FALSE

    fields = (
        result.resolved,
        result.content_hash_matched,
        result.bound_to_check_id,
        result.issuer_authorized,
        result.signature_valid,
        result.not_expired,
    )
    if any(field_val == TriBool.FALSE for field_val in fields):
        return TriBool.FALSE
    if any(field_val == TriBool.UNAVAILABLE for field_val in fields):
        return TriBool.UNAVAILABLE
    return TriBool.TRUE


def classify_verdict(
    checks: Sequence[CheckInput] | None,
    historical_status: HistoricalEvidence | Any,
    validation_results: Mapping[str, EvidenceValidationResult] | None,
    *,
    now_utc: str | None = None,
    snapshot: KeyRegistrySnapshotModel | None = None,
    proof_resolver: IrrelevanceProofResolverProtocol | None = None,
    sig_verifier: IrrelevanceSignatureVerifierProtocol | None = None,
    infra_transient_error: bool = False,
) -> ClassifyVerdictResult:
    """Classifica o veredito final (`ACCEPT`, `REJECT`, `BLOCKED`, `INCONCLUSIVE`).

    Preserva estritamente:
    - Validação de entrada fail-closed (`validate_classify_inputs`);
    - Simetria dos 6 campos `EvidenceValidationResult` para `evidence_status == VALID`
      (obrigatória ou opcional);
    - `VerifyIrrelevanceProof` sem nunca isentar `check.result == UNAVAILABLE`;
    - `failed_checks` e `unavailable_checks` ordenados, sem duplicatas e mutuamente
      exclusivos (`failed_checks` prevalece);
    - Separação estrita entre `(verdict, error_class, internal_fault)`.
    """
    invalid_input = validate_classify_inputs(checks, historical_status, validation_results)
    if invalid_input is not None:
        return invalid_input

    if checks is None:
        raise ValueError("checks não pode ser None após validate_classify_inputs")
    if validation_results is None:
        raise ValueError("validation_results não pode ser None após validate_classify_inputs")
    if not isinstance(historical_status, HistoricalEvidence):
        raise TypeError(
            "historical_status deve ser HistoricalEvidence após validate_classify_inputs"
        )

    failed_set: set[str] = set()
    unavailable_set: set[str] = set()
    invalid_optional_state = False
    blocked_error_class: ErrorClass = (
        ErrorClass.KNOWN_TRANSIENT_INFRA_ERROR
        if infra_transient_error
        else ErrorClass.DEPENDENCY_UNAVAILABLE_NON_INFRA
    )
    blocked_reason = "DEPENDENCY_UNAVAILABLE"

    for check in checks:
        # 1. Resultado do check: FALSE -> failed_checks; UNAVAILABLE -> unavailable_checks (jamais isentado)
        if check.result == TriBool.FALSE:
            failed_set.add(check.check_id)
        elif check.result == TriBool.UNAVAILABLE:
            unavailable_set.add(check.check_id)

        # 2. Validação simétrica para qualquer evidência com evidence_status == VALID
        if check.evidence_status == EvidenceStatus.VALID:
            sym = _evaluate_valid_evidence_symmetry(check, validation_results)
            if sym == TriBool.FALSE:
                failed_set.add(check.check_id)
            elif sym == TriBool.UNAVAILABLE:
                unavailable_set.add(check.check_id)
            continue

        # 3. Evidência obrigatória não-VALID
        if check.evidence_required is True:
            if check.evidence_status in (
                EvidenceStatus.INVALID,
                EvidenceStatus.MISSING,
                EvidenceStatus.NOT_REQUIRED,
            ):
                failed_set.add(check.check_id)
            elif check.evidence_status == EvidenceStatus.UNAVAILABLE:
                unavailable_set.add(check.check_id)
            continue

        # 4. Evidência opcional (`evidence_required is False`) não-VALID
        if check.evidence_status in (EvidenceStatus.INVALID, EvidenceStatus.MISSING):
            failed_set.add(check.check_id)
            invalid_optional_state = True
        elif check.evidence_status == EvidenceStatus.NOT_REQUIRED:
            continue
        elif check.evidence_status == EvidenceStatus.UNAVAILABLE:
            if check.irrelevance_proof_ref is None:
                unavailable_set.add(check.check_id)
            elif now_utc is None or proof_resolver is None or sig_verifier is None:
                unavailable_set.add(check.check_id)
                blocked_reason = "IRRELEVANCE_PROOF_VERIFIER_UNAVAILABLE"
            else:
                proof_res = verify_irrelevance_proof(
                    check.irrelevance_proof_ref,
                    check,
                    now_utc,
                    snapshot,
                    proof_resolver,
                    sig_verifier,
                )
                if proof_res.verdict == Verdict.ACCEPT:
                    # Isenta exclusivamente a indisponibilidade de evidência opcional;
                    # check.result == UNAVAILABLE permanece em unavailable_set.
                    continue
                if proof_res.verdict == Verdict.REJECT:
                    failed_set.add(check.check_id)
                else:
                    unavailable_set.add(check.check_id)
                    if proof_res.error_class == ErrorClass.UNKNOWN_OR_INTERNAL_ERROR:
                        blocked_error_class = ErrorClass.UNKNOWN_OR_INTERNAL_ERROR
                        blocked_reason = proof_res.reason_code
                    elif blocked_error_class != ErrorClass.UNKNOWN_OR_INTERNAL_ERROR:
                        blocked_error_class = proof_res.error_class
                        blocked_reason = proof_res.reason_code

    failed_checks = tuple(sorted(failed_set))
    unavailable_checks = tuple(sorted(unavailable_set - failed_set))

    if failed_checks or historical_status == HistoricalEvidence.FALSE:
        if invalid_optional_state:
            reason_code = "INVALID_OPTIONAL_STATE"
        elif failed_checks:
            reason_code = "CHECK_OR_EVIDENCE_FAILED"
        else:
            reason_code = "HISTORICAL_EVIDENCE_FALSE"
        return ClassifyVerdictResult(
            verdict=Verdict.REJECT,
            reason_code=reason_code,
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
            failed_checks=failed_checks,
            unavailable_checks=unavailable_checks,
        )

    if unavailable_checks or historical_status == HistoricalEvidence.UNAVAILABLE:
        return ClassifyVerdictResult(
            verdict=Verdict.BLOCKED,
            reason_code=blocked_reason,
            error_class=blocked_error_class,
            internal_fault=(blocked_error_class == ErrorClass.UNKNOWN_OR_INTERNAL_ERROR),
            failed_checks=failed_checks,
            unavailable_checks=unavailable_checks,
        )

    if historical_status == HistoricalEvidence.INSUFFICIENT:
        return ClassifyVerdictResult(
            verdict=Verdict.INCONCLUSIVE,
            reason_code="HISTORICAL_EVIDENCE_INSUFFICIENT",
            error_class=ErrorClass.NONE,
            internal_fault=False,
            failed_checks=(),
            unavailable_checks=(),
        )

    return ClassifyVerdictResult(
        verdict=Verdict.ACCEPT,
        reason_code="ALL_CHECKS_PASSED",
        error_class=ErrorClass.NONE,
        internal_fault=False,
        failed_checks=(),
        unavailable_checks=(),
    )


# =============================================================================
# `StrictJSON -> JCS` (RFC 8785) + `O0-I15` (`P_r`, `F(r)`, `TransformationCorrectness`)
# =============================================================================


def _normalize_and_validate_json_tree(
    value: Any,
    *,
    depth: int,
    max_depth: int,
) -> Any:
    """Normaliza strings para Unicode NFC, rejeita `\\u0000` e impõe `max_depth`."""
    if isinstance(value, str):
        if "\x00" in value:
            raise AemaStrictJsonError(
                "Caractere NUL (\\u0000) proibido em StrictJSON AEMA.",
                reason_code="FORBIDDEN_NUL_CHARACTER",
            )
        return unicodedata.normalize("NFC", value)

    if isinstance(value, list):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise AemaStrictJsonError(
                f"Profundidade máxima StrictJSON excedida ({next_depth} > {max_depth}).",
                reason_code="MAX_DEPTH_EXCEEDED",
            )
        return [
            _normalize_and_validate_json_tree(item, depth=next_depth, max_depth=max_depth)
            for item in value
        ]

    if isinstance(value, dict):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise AemaStrictJsonError(
                f"Profundidade máxima StrictJSON excedida ({next_depth} > {max_depth}).",
                reason_code="MAX_DEPTH_EXCEEDED",
            )
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if "\x00" in key:
                raise AemaStrictJsonError(
                    "Caractere NUL (\\u0000) proibido em chave StrictJSON AEMA.",
                    reason_code="FORBIDDEN_NUL_CHARACTER",
                )
            norm_key = unicodedata.normalize("NFC", key)
            if norm_key in normalized:
                raise AemaStrictJsonError(
                    f"Colisão de chaves após normalização NFC: {norm_key!r}.",
                    reason_code="DUPLICATE_KEY_NFC",
                )
            normalized[norm_key] = _normalize_and_validate_json_tree(
                item,
                depth=next_depth,
                max_depth=max_depth,
            )
        return normalized

    return value


def strict_json_loads_aema(
    raw: str | bytes,
    *,
    max_depth: int = STRICT_JSON_MAX_DEPTH,
    max_bytes: int = STRICT_JSON_MAX_BYTES,
) -> Any:
    """Parser `StrictJSON` AEMA-001 acoplado ao `strict_json_loads` canônico de `experiment_contract`.

    Rejeita deterministicamente:
    - payload excedendo `max_bytes` (padrão 1 MiB);
    - UTF-8 inválido ou lone surrogates;
    - caractere literal `\\x00` ou sequência escapada `\\u0000`;
    - chaves duplicadas (exatas ou após normalização NFC);
    - constantes não finitas (`NaN`, `Infinity`, `-Infinity`);
    - profundidade estrutural `> max_depth` (padrão 32).
    """
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise AemaStrictJsonError(
                f"Payload StrictJSON excede limite de {max_bytes} bytes ({len(raw)}).",
                reason_code="MAX_BYTES_EXCEEDED",
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AemaStrictJsonError(
                f"Bytes UTF-8 inválidos em StrictJSON: {exc}.",
                reason_code="INVALID_UTF8",
            ) from exc
    elif isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise AemaStrictJsonError(
                f"String contém surrogates isolados proibidos em StrictJSON: {exc}.",
                reason_code="LONE_SURROGATE",
            ) from exc
        if len(encoded) > max_bytes:
            raise AemaStrictJsonError(
                f"Payload StrictJSON excede limite de {max_bytes} bytes ({len(encoded)}).",
                reason_code="MAX_BYTES_EXCEEDED",
            )
        text = raw
    else:
        raise AemaStrictJsonError(
            f"Entrada StrictJSON deve ser str ou bytes, recebido {type(raw).__name__}.",
            reason_code="INVALID_INPUT_TYPE",
        )

    if "\x00" in text:
        raise AemaStrictJsonError(
            "Caractere NUL literal (\\x00) proibido em StrictJSON AEMA.",
            reason_code="FORBIDDEN_NUL_CHARACTER",
        )

    try:
        parsed = strict_json_loads(text)
    except ExperimentContractError as exc:
        raise AemaStrictJsonError(str(exc), reason_code=exc.reason.upper()) from exc
    except RecursionError as exc:
        raise AemaStrictJsonError(
            f"Profundidade máxima StrictJSON excedida (> {max_depth}).",
            reason_code="MAX_DEPTH_EXCEEDED",
        ) from exc

    return _normalize_and_validate_json_tree(parsed, depth=0, max_depth=max_depth)


def jcs_canonicalize_aema(payload: Any, *, max_depth: int = STRICT_JSON_MAX_DEPTH) -> bytes:
    """Serializa payload em UTF-8 canônico JCS (RFC 8785) via `experiment_contract.jcs_canonical_bytes`."""
    normalized = _normalize_and_validate_json_tree(payload, depth=0, max_depth=max_depth)
    try:
        return jcs_canonical_bytes(normalized)
    except ExperimentContractError as exc:
        raise AemaStrictJsonError(str(exc), reason_code=exc.reason.upper()) from exc


def build_idempotency_payload_pr(
    *,
    authenticated_tenant_id: str,
    subject_id: str,
    action_type: str,
    target_ref: str,
    authorized_arguments: Mapping[str, Any],
    execution_arguments: Mapping[str, Any],
    transformation_ref: str,
    adapter_id: str,
    adapter_version: str,
) -> dict[str, Any]:
    """Constrói o envelope canônico `P_r` (`O0-I15`) validado contra o JSON Schema fechado."""
    payload_pr: dict[str, Any] = {
        "domain": IDEMPOTENCY_FINGERPRINT_DOMAIN,
        "version": IDEMPOTENCY_FINGERPRINT_VERSION,
        "canonical_payload": {
            "authenticated_tenant_id": authenticated_tenant_id,
            "subject_id": subject_id,
            "action_type": action_type,
            "target_ref": target_ref,
            "authorized_arguments": dict(authorized_arguments),
            "execution_arguments": dict(execution_arguments),
            "transformation_ref": transformation_ref,
            "adapter_id": adapter_id,
            "adapter_version": adapter_version,
        },
    }
    normalized = _normalize_and_validate_json_tree(
        payload_pr,
        depth=0,
        max_depth=STRICT_JSON_MAX_DEPTH,
    )
    validate_aema_schema("IdempotencyCanonicalPayloadPr", normalized)
    return normalized


def compute_idempotency_fingerprint(payload_pr: Mapping[str, Any]) -> str:
    """Calcula `F(r) = lower_hex(SHA256(UTF8(JCS(P_r))))` (`O0-I15`)."""
    normalized = _normalize_and_validate_json_tree(
        dict(payload_pr),
        depth=0,
        max_depth=STRICT_JSON_MAX_DEPTH,
    )
    validate_aema_schema("IdempotencyCanonicalPayloadPr", normalized)
    try:
        return sha256_jcs_canonical(normalized)
    except ExperimentContractError as exc:
        raise AemaStrictJsonError(str(exc), reason_code=exc.reason.upper()) from exc


def _parse_semver(version: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.fullmatch(version.strip())
    if match is None:
        raise AemaP30Error(
            f"Versão SemVer inválida: {version!r}.",
            reason_code="INVALID_SEMVER",
        )
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def semver_satisfies(version: str, version_range: str) -> bool:
    """Avalia compatibilidade SemVer (`>=`, `<=`, `>`, `<`, `==`, `=`, `^`, `~`) fail-closed."""
    try:
        v = _parse_semver(version)
    except AemaP30Error:
        return False

    raw_tokens = [tok.strip() for tok in re.split(r"[,\s]+", version_range.strip()) if tok.strip()]
    if not raw_tokens:
        return False

    for token in raw_tokens:
        match = _SEMVER_CONSTRAINT_RE.fullmatch(token)
        if match is None:
            return False
        op = match.group(1) or "=="
        target = (int(match.group(2)), int(match.group(3)), int(match.group(4)))

        if op in ("==", "="):
            if v != target:
                return False
        elif op == ">=":
            if v < target:
                return False
        elif op == "<=":
            if v > target:
                return False
        elif op == ">":
            if v <= target:
                return False
        elif op == "<":
            if v >= target:
                return False
        elif op == "^":
            major, minor, _patch = target
            if major > 0:
                upper = (major + 1, 0, 0)
            elif minor > 0:
                upper = (0, minor + 1, 0)
            else:
                upper = (0, 0, target[2] + 1)
            if not (target <= v < upper):
                return False
        elif op == "~":
            upper = (target[0], target[1] + 1, 0)
            if not (target <= v < upper):
                return False
        else:
            return False

    return True


def verify_transformation_correctness(
    request: TransformationRequest,
    decision: TransformationDecision,
    allowlist: Sequence[AuthorizedTransformation],
    artifact_resolver: TransformationArtifactResolverProtocol,
    transform_applier: TransformationApplierProtocol,
) -> TransformationCorrectnessResult:
    """Executa `TransformationCorrectness(r, d)` (`O0-I15`) de modo estritamente fail-closed."""
    matching_entry: AuthorizedTransformation | None = None
    for entry in allowlist:
        if entry.transformation_ref == request.transformation_ref:
            matching_entry = entry
            break

    if matching_entry is None:
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_NOT_IN_ALLOWLIST",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if matching_entry.status != TransformationStatus.ACTIVE:
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_NOT_ACTIVE",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if matching_entry.allowlist_version != decision.allowlist_version:
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="ALLOWLIST_VERSION_MISMATCH",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if not semver_satisfies(
        matching_entry.transformation_version,
        decision.required_transformation_range,
    ):
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_SEMVER_INCOMPATIBLE",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    artifact_bytes = artifact_resolver(request.transformation_ref)
    if artifact_bytes is None:
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_ARTIFACT_MISSING",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    observed_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
    if not _SHA256_RE.fullmatch(matching_entry.transformation_sha256) or not hmac.compare_digest(
        observed_sha256,
        matching_entry.transformation_sha256,
    ):
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_SHA256_MISMATCH",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    try:
        computed_exec_args = transform_applier(
            request.transformation_ref,
            request.authorized_arguments,
        )
        computed_jcs = jcs_canonicalize_aema(dict(computed_exec_args))
        expected_jcs = jcs_canonicalize_aema(dict(request.execution_arguments))
    except Exception:
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="TRANSFORMATION_EXECUTION_FAILED",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    if not hmac.compare_digest(computed_jcs, expected_jcs):
        return TransformationCorrectnessResult(
            verdict=Verdict.REJECT,
            reason_code="EXECUTION_ARGUMENTS_MISMATCH",
            error_class=ErrorClass.DETERMINISTIC_INPUT_VIOLATION,
            internal_fault=False,
        )

    return TransformationCorrectnessResult(
        verdict=Verdict.ACCEPT,
        reason_code="TRANSFORMATION_VERIFIED",
        error_class=ErrorClass.NONE,
        internal_fault=False,
    )


# =============================================================================
# Handshake `HKDF-SHA256` + `confirm_init_hex` / `confirm_resp_hex` + ML-KEM FIPS 203
# =============================================================================


def derive_handshake_keys(ikm: bytes, salt: bytes) -> HandshakeDerivedKeys:
    """Deriva chaves direcionais `K_c2s` e `K_s2c` (32 bytes) via `HKDF-SHA256` (RFC 5869)."""
    if not isinstance(ikm, bytes) or len(ikm) == 0:
        raise AemaP30Error("IKM deve ser bytes não vazio.", reason_code="INVALID_HKDF_IKM")
    if not isinstance(salt, bytes) or len(salt) == 0:
        raise AemaP30Error("Salt deve ser bytes não vazio.", reason_code="INVALID_HKDF_SALT")

    k_c2s = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO_C2S,
    ).derive(ikm)
    k_s2c = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO_S2C,
    ).derive(ikm)
    return HandshakeDerivedKeys(k_c2s=k_c2s, k_s2c=k_s2c)


def compute_handshake_confirm_tags(
    keys: HandshakeDerivedKeys,
    session_nonce_hex: str,
    t_unsigned: Mapping[str, Any],
) -> HandshakeConfirmTags:
    """Calcula `confirm_init_hex` e `confirm_resp_hex` via `HMAC-SHA256` sobre `JCS(T_unsigned)`."""
    if not isinstance(session_nonce_hex, str) or not _SHA256_RE.fullmatch(session_nonce_hex):
        raise AemaP30Error(
            "session_nonce_hex deve ser hexadecimal SHA-256 minúsculo de 64 caracteres.",
            reason_code="INVALID_SESSION_NONCE",
        )

    nonce_bytes = bytes.fromhex(session_nonce_hex)
    transcript_jcs = jcs_canonicalize_aema(dict(t_unsigned))
    transcript_digest = hashlib.sha256(transcript_jcs).digest()

    init_msg = CONFIRM_INIT_DOMAIN + nonce_bytes + CONFIRM_INIT_ROLE + transcript_digest
    resp_msg = CONFIRM_RESP_DOMAIN + nonce_bytes + CONFIRM_RESP_ROLE + transcript_digest

    confirm_init_hex = hmac.new(keys.k_c2s, init_msg, hashlib.sha256).hexdigest()
    confirm_resp_hex = hmac.new(keys.k_s2c, resp_msg, hashlib.sha256).hexdigest()

    return HandshakeConfirmTags(
        confirm_init_hex=confirm_init_hex,
        confirm_resp_hex=confirm_resp_hex,
        transcript_digest_sha256=transcript_digest.hex(),
    )


def verify_handshake_confirm_tag(expected_hex: str, candidate_hex: str) -> bool:
    """Verifica tag HMAC-SHA256 em tempo constante usando `hmac.compare_digest`."""
    if not isinstance(expected_hex, str) or not isinstance(candidate_hex, str):
        return False
    if not _SHA256_RE.fullmatch(expected_hex) or not _SHA256_RE.fullmatch(candidate_hex):
        return False
    return hmac.compare_digest(expected_hex, candidate_hex)


def validate_mlkem_fips203_lengths(public_key: bytes, ciphertext: bytes) -> None:
    """Valida estruturalmente comprimentos ML-KEM-768 FIPS 203 (`len(pk)==1184`, `len(ct)==1088`)."""
    if not isinstance(public_key, bytes) or len(public_key) != MLKEM_768_PUBLIC_KEY_BYTES:
        raise AemaP30Error(
            f"Chave pública ML-KEM-768 inválida: esperado {MLKEM_768_PUBLIC_KEY_BYTES} bytes, "
            f"recebido {len(public_key) if isinstance(public_key, bytes) else type(public_key).__name__}.",
            reason_code="INVALID_MLKEM_PK_LENGTH",
        )
    if not isinstance(ciphertext, bytes) or len(ciphertext) != MLKEM_768_CIPHERTEXT_BYTES:
        raise AemaP30Error(
            f"Ciphertext ML-KEM-768 inválido: esperado {MLKEM_768_CIPHERTEXT_BYTES} bytes, "
            f"recebido {len(ciphertext) if isinstance(ciphertext, bytes) else type(ciphertext).__name__}.",
            reason_code="INVALID_MLKEM_CT_LENGTH",
        )


# =============================================================================
# Tabela Verdade Total `O0-I17` (`classify_audit_state`)
# =============================================================================


def classify_audit_state(signals: AuditStateSignals) -> AuditStateClassificationResult:
    """Classifica o estado de auditoria `O0-I17` sob precedência total estrita.

    Precedência normativa:
    `1. CORRUPT > 2. UNAVAILABLE > 3. HISTORY_INCOMPLETE > 4. RESTORE_PENDING > 5. INCONSISTENT > 6. TOMBSTONE | FULL | ABSENT`

    Cobre todas as 10 linhas da tabela verdade total, incluindo `tombstone_seq >= snapshot_seq -> TOMBSTONE`.
    """
    if signals.integrity_corrupt:
        return AuditStateClassificationResult(
            state=AuditState.CORRUPT,
            precedence_rank=1,
            reason_code="AUDIT_INTEGRITY_CORRUPT",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.storage_unavailable:
        return AuditStateClassificationResult(
            state=AuditState.UNAVAILABLE,
            precedence_rank=2,
            reason_code="AUDIT_STORAGE_UNAVAILABLE",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.history_incomplete:
        return AuditStateClassificationResult(
            state=AuditState.HISTORY_INCOMPLETE,
            precedence_rank=3,
            reason_code="AUDIT_HISTORY_INCOMPLETE",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.restore_pending:
        return AuditStateClassificationResult(
            state=AuditState.RESTORE_PENDING,
            precedence_rank=4,
            reason_code="AUDIT_RESTORE_PENDING",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.state_inconsistent:
        return AuditStateClassificationResult(
            state=AuditState.INCONSISTENT,
            precedence_rank=5,
            reason_code="AUDIT_STATE_INCONSISTENT",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    # Nível 6: TOMBSTONE | FULL | ABSENT (falha fechada para INCONSISTENT se metadados de seq ausentes)
    if signals.has_tombstone and signals.has_snapshot:
        if signals.tombstone_seq is None or signals.snapshot_seq is None:
            return AuditStateClassificationResult(
                state=AuditState.INCONSISTENT,
                precedence_rank=5,
                reason_code="AUDIT_MISSING_SEQUENCE_FOR_COMPARISON",
                snapshot_seq=signals.snapshot_seq,
                tombstone_seq=signals.tombstone_seq,
            )
        if signals.tombstone_seq >= signals.snapshot_seq:
            return AuditStateClassificationResult(
                state=AuditState.TOMBSTONE,
                precedence_rank=6,
                reason_code="AUDIT_TOMBSTONE_DOMINATES_SNAPSHOT",
                snapshot_seq=signals.snapshot_seq,
                tombstone_seq=signals.tombstone_seq,
            )
        return AuditStateClassificationResult(
            state=AuditState.FULL,
            precedence_rank=6,
            reason_code="AUDIT_SNAPSHOT_SUPERSEDES_TOMBSTONE",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.has_tombstone:
        return AuditStateClassificationResult(
            state=AuditState.TOMBSTONE,
            precedence_rank=6,
            reason_code="AUDIT_TOMBSTONE_ONLY",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    if signals.has_snapshot:
        return AuditStateClassificationResult(
            state=AuditState.FULL,
            precedence_rank=6,
            reason_code="AUDIT_SNAPSHOT_FULL",
            snapshot_seq=signals.snapshot_seq,
            tombstone_seq=signals.tombstone_seq,
        )

    return AuditStateClassificationResult(
        state=AuditState.ABSENT,
        precedence_rank=6,
        reason_code="AUDIT_RECORD_ABSENT",
        snapshot_seq=signals.snapshot_seq,
        tombstone_seq=signals.tombstone_seq,
    )


__all__ = [
    "build_idempotency_payload_pr",
    "build_strict_format_checker",
    "classify_audit_state",
    "classify_verdict",
    "compute_handshake_confirm_tags",
    "compute_idempotency_fingerprint",
    "derive_handshake_keys",
    "jcs_canonicalize_aema",
    "semver_satisfies",
    "strict_json_loads_aema",
    "validate_aema_schema",
    "validate_classify_inputs",
    "validate_mlkem_fips203_lengths",
    "verify_handshake_confirm_tag",
    "verify_irrelevance_proof",
    "verify_transformation_correctness",
]
