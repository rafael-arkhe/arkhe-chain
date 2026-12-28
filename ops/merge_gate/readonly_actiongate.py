"""ActionGate somente leitura e fail-closed para AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft (F4 hardened).

Garantias:
  - Estritamente puro/somente leitura: nunca executa merge, delete, archive ou mutacao em Git/GitHub.
  - Defaults restritivos: MERGE_AUTHORIZED=false, DELETE_AUTHORIZED=false, ARCHIVE_AUTHORIZED=false.
  - Separacao tripla de papeis: autor, revisor e autorizador devem ser 3 identidades distintas.
  - Escopo de autorizacao estritamente vinculado a repository, target_branch, source_branch e candidate_sha.
  - Invariantes AFFECTED exigem review_status == VERIFIED e evidence_reference valida.
  - Exclusao de branches usa allowlist fechada (ELIGIBLE_DELETE_CATEGORIES).
  - signature_valid e explicitamente rotulado como DECLARATION_ONLY_NOT_CRYPTOGRAPHICALLY_VERIFIED.
  - Resultado separa elegibilidade, aprovacao humana e execucao (executes_merge=False, capability_promotion=False).
"""
from __future__ import annotations

import decimal
import hashlib
import json
import math
import re
import unicodedata
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from jsonschema.exceptions import SchemaError
except ImportError:  # pragma: no cover - fallback stdlib fail-closed quando jsonschema esta ausente
    Draft202012Validator = None  # type: ignore[assignment,misc]
    FormatChecker = None  # type: ignore[assignment,misc]
    SchemaError = ValueError  # type: ignore[assignment,misc]

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas" / "merge-protocol"
SCHEMA_FILES = {
    "manifest": "merge-readiness-manifest.schema.json",
    "invariant_matrix": "invariant-impact-matrix.schema.json",
    "authorization": "authorization-record.schema.json",
    "decision": "merge-decision-record.schema.json",
}
DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
REQUIRED_GATES = tuple(f"AG-{i:02d}" for i in range(1, 11))
VALID_AUTH_TYPES = ("MERGE_AUTHORIZED", "DELETE_AUTHORIZED", "ARCHIVE_AUTHORIZED")
# Blocker 4: strict positive closed allowlist for branch deletion
ELIGIBLE_DELETE_CATEGORIES = frozenset({"MERGED_AND_RETAINED", "STALE_NO_UNIQUE_COMMITS"})
CANONICALIZATION_PROFILE = "AACA-F0.1-B27-NFC-JCS-SHA256"
JCS_MAX_SAFE_INT = 9_007_199_254_740_991


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        norm_key = unicodedata.normalize("NFC", key)
        if norm_key in result:
            raise ValueError(f"chave JSON duplicada ou colisao NFC rejeitada (fail-closed): {norm_key!r}")
        result[norm_key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"constante JSON nao finita rejeitada (fail-closed): {token!r}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"literal float JSON nao finito rejeitado (fail-closed): {token!r}")
    return val


def strict_json_loads(raw: str) -> Any:
    """Carrega JSON em modo fail-closed rejeitando chaves duplicadas, colisoes NFC, NaN/Infinity e overflow float."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
    )


@lru_cache(maxsize=len(SCHEMA_FILES))
def _load_merge_protocol_schema(name: str) -> dict[str, Any]:
    """Carrega schema oficial do protocolo de merge em modo estrito (Draft 2020-12)."""
    filename = SCHEMA_FILES.get(name)
    if filename is None:
        raise ValueError(f"schema de protocolo de merge desconhecido: {name!r}")
    schema_path = SCHEMA_DIR / filename
    schema = strict_json_loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(schema, dict):
        raise ValueError(f"schema {name!r} deve ser um objeto JSON")
    if schema.get("$schema") != DRAFT_2020_12_URI:
        raise ValueError(f"schema {name!r} deve declarar $schema Draft 2020-12")
    if (
        schema.get("type") != "object"
        or not isinstance(schema.get("properties"), dict)
        or not isinstance(schema.get("required"), list)
    ):
        raise ValueError(f"schema {name!r} com estrutura de objeto raiz invalida")
    return schema


@lru_cache(maxsize=len(SCHEMA_FILES))
def _merge_protocol_validator(name: str) -> Any:
    if Draft202012Validator is None or FormatChecker is None:
        return None
    schema = _load_merge_protocol_schema(name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _json_equals(left: Any, right: Any) -> bool:
    if isinstance(left, bool) is not isinstance(right, bool):
        return False
    return bool(left == right)


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    if expected == "null":
        return value is None
    return False


def _validate_schema_node_stdlib(instance: Any, schema: dict[str, Any], label: str, path: str = "$") -> list[str]:
    """Validador stdlib fail-closed para schemas Draft 2020-12 do protocolo de merge."""
    errors: list[str] = []

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed = expected_type if isinstance(expected_type, list) else [expected_type]
        if not all(isinstance(t, str) for t in allowed):
            return [f"{label}:{path}:schema invalido em type"]
        if not any(_matches_json_type(instance, t) for t in allowed):
            return [f"{label}:{path}:tipo invalido"]

    if "const" in schema and not _json_equals(instance, schema["const"]):
        errors.append(f"{label}:{path}:valor deve ser {schema['const']!r}")

    if "enum" in schema:
        enum_values = schema["enum"]
        if not isinstance(enum_values, list):
            errors.append(f"{label}:{path}:schema invalido em enum")
        elif not any(_json_equals(instance, opt) for opt in enum_values):
            errors.append(f"{label}:{path}:valor fora do enum permitido")

    if isinstance(instance, dict):
        properties = schema.get("properties")
        required = schema.get("required")
        if properties is not None and not isinstance(properties, dict):
            return [f"{label}:{path}:schema invalido em properties"]
        if required is not None and not isinstance(required, list):
            return [f"{label}:{path}:schema invalido em required"]

        if schema.get("additionalProperties") is False:
            allowed_keys = set(properties) if isinstance(properties, dict) else set()
            extra_keys = sorted(set(instance) - allowed_keys)
            if extra_keys:
                errors.append(f"{label}:{path}:propriedades adicionais nao permitidas: {extra_keys}")

        if isinstance(required, list):
            for req_key in required:
                if req_key not in instance:
                    errors.append(f"{label}:{path}:campo obrigatorio ausente: {req_key}")

        if isinstance(properties, dict):
            for key, value in instance.items():
                prop_spec = properties.get(key)
                if isinstance(prop_spec, dict):
                    errors.extend(_validate_schema_node_stdlib(value, prop_spec, label, f"{path}.{key}"))

    if isinstance(instance, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and not isinstance(min_items, bool) and len(instance) < min_items:
            errors.append(f"{label}:{path}:quantidade minima de itens {min_items} violada")
        item_spec = schema.get("items")
        if isinstance(item_spec, dict):
            for idx, item in enumerate(instance):
                errors.extend(_validate_schema_node_stdlib(item, item_spec, label, f"{path}[{idx}]"))

    if isinstance(instance, str):
        min_length = schema.get("minLength")
        if isinstance(min_length, int) and not isinstance(min_length, bool) and len(instance) < min_length:
            errors.append(f"{label}:{path}:comprimento minimo {min_length} violado")
        pattern = schema.get("pattern")
        if isinstance(pattern, str):
            trailing_nl_bypass = pattern.endswith("$") and not pattern.endswith(r"\$") and instance.endswith("\n")
            if trailing_nl_bypass or re.search(pattern, instance) is None:
                errors.append(f"{label}:{path}:padrao regex violado")
        if schema.get("format") == "date-time" and _parse_iso_utc(instance) is None:
            errors.append(f"{label}:{path}:formato date-time ISO-8601 invalido")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and not isinstance(minimum, bool) and instance < minimum:
            errors.append(f"{label}:{path}:valor abaixo do minimo {minimum}")
        maximum = schema.get("maximum")
        if isinstance(maximum, (int, float)) and not isinstance(maximum, bool) and instance > maximum:
            errors.append(f"{label}:{path}:valor acima do maximo {maximum}")

    if "allOf" in schema:
        clauses = schema["allOf"]
        if not isinstance(clauses, list):
            errors.append(f"{label}:{path}:schema invalido em allOf")
        else:
            for clause in clauses:
                if not isinstance(clause, dict):
                    errors.append(f"{label}:{path}:clausula allOf invalida")
                    continue
                if "if" in clause:
                    if not isinstance(clause["if"], dict):
                        errors.append(f"{label}:{path}:clausula if invalida em allOf")
                        continue
                    cond_errors = _validate_schema_node_stdlib(instance, clause["if"], label, path)
                    if not cond_errors and "then" in clause:
                        if isinstance(clause["then"], dict):
                            errors.extend(_validate_schema_node_stdlib(instance, clause["then"], label, path))
                        else:
                            errors.append(f"{label}:{path}:clausula then invalida em allOf")
                    elif cond_errors and "else" in clause:
                        if isinstance(clause["else"], dict):
                            errors.extend(_validate_schema_node_stdlib(instance, clause["else"], label, path))
                        else:
                            errors.append(f"{label}:{path}:clausula else invalida em allOf")
                else:
                    errors.extend(_validate_schema_node_stdlib(instance, clause, label, path))

    return errors


def _validate_against_merge_protocol_schema(instance: Any, schema_name: str, label: str) -> list[str]:
    try:
        if Draft202012Validator is not None and FormatChecker is not None:
            validator = _merge_protocol_validator(schema_name)
            return [f"{label}:{error.json_path}:{error.message}" for error in validator.iter_errors(instance)]
        return _validate_schema_node_stdlib(instance, _load_merge_protocol_schema(schema_name), label)
    except (OSError, json.JSONDecodeError, ValueError, KeyError, SchemaError) as exc:
        return [f"erro ao carregar schema {label}: {type(exc).__name__}"]


def validate_merge_readiness_manifest(manifest: dict[str, Any]) -> list[str]:
    """Valida manifesto contra schemas/merge-protocol/merge-readiness-manifest.schema.json (fail-closed)."""
    return _validate_against_merge_protocol_schema(manifest, "manifest", "merge-readiness-manifest")


def validate_invariant_impact_matrix(invariant_matrix: dict[str, Any]) -> list[str]:
    """Valida matriz de invariantes contra schemas/merge-protocol/invariant-impact-matrix.schema.json (fail-closed)."""
    return _validate_against_merge_protocol_schema(invariant_matrix, "invariant_matrix", "invariant-impact-matrix")


def validate_authorization_record(authorization: dict[str, Any]) -> list[str]:
    """Valida registro de autorizacao contra schemas/merge-protocol/authorization-record.schema.json (fail-closed)."""
    return _validate_against_merge_protocol_schema(authorization, "authorization", "authorization-record")


def _normalize_nfc(value: Any) -> Any:
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("valores float nao finitos nao sao permitidos em F0.1 B27 / JCS")
        return 0 if value == 0.0 else value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [_normalize_nfc(item) for item in value]
    if isinstance(value, dict):
        normalized_dict: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("chaves de objeto JSON devem ser strings")
            norm_key = unicodedata.normalize("NFC", key)
            if norm_key in normalized_dict:
                raise ValueError(f"colisao de chave apos normalizacao NFC: {norm_key!r}")
            normalized_dict[norm_key] = _normalize_nfc(item)
        return normalized_dict
    raise TypeError(f"tipo nao serializavel em F0.1 B27 / JCS: {type(value).__name__}")


def _jcs_encode_float(value: float) -> str:
    """Serializa float finito segundo ECMAScript Number::toString (RFC 8785 §3.2.2.3)."""
    if not math.isfinite(value):
        raise ValueError("valores float nao finitos nao sao permitidos em RFC 8785 JCS")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise ValueError("valores float nao finitos nao sao permitidos em RFC 8785 JCS")
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _jcs_encode(value: Any) -> str:
    """Serializa valor ja normalizado em NFC segundo RFC 8785 JCS (UTF-8 literal, chaves ordenadas em UTF-16)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > JCS_MAX_SAFE_INT:
            raise ValueError(f"inteiro fora da faixa segura IEEE-754 (±{JCS_MAX_SAFE_INT}) em RFC 8785 JCS: {value!r}")
        return str(value)
    if isinstance(value, float):
        return _jcs_encode_float(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        ordered_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        pairs = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode(value[k])}"
            for k in ordered_keys
        ]
        return "{" + ",".join(pairs) + "}"
    raise TypeError(f"tipo nao serializavel em RFC 8785 JCS: {type(value).__name__}")


def canonical_sha256(obj: dict[str, Any], exclude_key: str) -> str:
    """Calcula SHA-256 canonico conforme F0.1 B27 (Unicode NFC -> RFC 8785 JCS -> SHA-256)."""
    if not isinstance(obj, dict):
        raise TypeError("canonical_sha256 exige um objeto JSON (dict)")
    norm_exclude = unicodedata.normalize("NFC", exclude_key)
    normalized = _normalize_nfc(obj)
    stripped = {k: v for k, v in normalized.items() if k != norm_exclude}
    raw = _jcs_encode(stripped).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None or dt.utcoffset() is None:
            return None
        return dt.astimezone(UTC)
    except ValueError:
        return None


def evaluate_merge_gate(
    *,
    manifest: dict[str, Any] | None,
    invariant_matrix: dict[str, Any] | None,
    gates: dict[str, dict[str, Any]],
    independent_review: dict[str, Any],
    authorization: dict[str, Any] | None,
    current_base_sha: str,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Avalia de forma fail-closed a elegibilidade de um PR para integracao humana."""
    now = now_utc or datetime.now(UTC)
    reasons: list[str] = []
    failed_gates: list[str] = []
    not_run_gates: list[str] = []
    inconclusive_gates: list[str] = []

    if manifest is None:
        return {
            "decision": "BLOCKED_INSUFFICIENT_EVIDENCE",
            "eligible_for_human_merge": False,
            "human_approval_verified": False,
            "executes_merge": False,
            "signature_verification_mode": "NOT_EVALUATED",
            "reasons": ["manifesto Merge Readiness ausente"],
            "failed_gates": ["AG-03"],
            "not_run_gates": [],
            "inconclusive_gates": [],
            "capability_promotion": False,
        }

    manifest_schema_errors = validate_merge_readiness_manifest(manifest)
    if not isinstance(manifest, dict):
        return {
            "decision": "BLOCKED",
            "eligible_for_human_merge": False,
            "human_approval_verified": False,
            "executes_merge": False,
            "signature_verification_mode": "NOT_EVALUATED",
            "reasons": manifest_schema_errors or ["manifesto Merge Readiness invalido"],
            "failed_gates": ["AG-03"],
            "not_run_gates": [],
            "inconclusive_gates": [],
            "capability_promotion": False,
        }
    if manifest_schema_errors:
        reasons.extend(manifest_schema_errors)
        failed_gates.append("AG-03")

    # Check manifest digest integrity
    try:
        expected_m_sha = canonical_sha256(manifest, "manifest_digest")
    except (TypeError, ValueError) as exc:
        reasons.append(f"erro de canonizacao em manifest: {type(exc).__name__}")
        failed_gates.append("AG-03")
        expected_m_sha = None
    if expected_m_sha is not None and manifest.get("manifest_digest") != expected_m_sha:
        reasons.append("hash divergente em manifest_digest")
        failed_gates.append("AG-03")

    candidate_sha = manifest.get("candidate_sha")
    if manifest.get("base_sha") != current_base_sha:
        reasons.append("branch-base alterada apos validacao")
        failed_gates.append("AG-10")

    # Blocker 5: explicit declaration-only provenance boundary
    raw_prov = manifest.get("provenance")
    prov = raw_prov if isinstance(raw_prov, dict) else {}
    if prov.get("signature_valid") is not True:
        reasons.append("assinatura invalida ou ausente")
        failed_gates.append("AG-01")
    if prov.get("commit_sha") != candidate_sha:
        reasons.append("proveniencia nao corresponde ao commit candidato")
        failed_gates.append("AG-02")

    # Blocker 6: Invariant Impact Matrix enforcement (AFFECTED + UNKNOWN)
    if invariant_matrix is None:
        reasons.append("Invariant Impact Matrix ausente")
        failed_gates.append("AG-04")
    else:
        matrix_schema_errors = validate_invariant_impact_matrix(invariant_matrix)
        if matrix_schema_errors:
            reasons.extend(matrix_schema_errors)
            failed_gates.append("AG-04")
        if isinstance(invariant_matrix, dict):
            try:
                expected_im_sha = canonical_sha256(invariant_matrix, "matrix_digest")
            except (TypeError, ValueError) as exc:
                reasons.append(f"erro de canonizacao em invariant_matrix: {type(exc).__name__}")
                failed_gates.append("AG-04")
                expected_im_sha = None
            if expected_im_sha is not None and invariant_matrix.get("matrix_digest") != expected_im_sha:
                reasons.append("hash divergente em matrix_digest")
                failed_gates.append("AG-04")
            if manifest.get("invariant_matrix_digest") != invariant_matrix.get("matrix_digest"):
                reasons.append("manifesto aponta para digest diferente da Invariant Impact Matrix")
                failed_gates.append("AG-04")
            if invariant_matrix.get("candidate_sha") != candidate_sha:
                reasons.append("Invariant Impact Matrix refere-se a candidate_sha diferente do manifesto")
                failed_gates.append("AG-04")
            entries = invariant_matrix.get("entries", [])
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    app = entry.get("applicability")
                    inv_id = entry.get("invariant_id")
                    if app == "UNKNOWN" and entry.get("material_risk", True):
                        reasons.append(f"invariante {inv_id} em estado UNKNOWN")
                        inconclusive_gates.append("AG-04")
                    elif app == "AFFECTED":
                        if entry.get("review_status") != "VERIFIED":
                            reasons.append(f"invariante AFFECTED {inv_id} exige review_status=VERIFIED")
                            failed_gates.append("AG-04")
                        if not str(entry.get("evidence_reference") or "").strip():
                            reasons.append(f"invariante AFFECTED {inv_id} exige evidence_reference valida")
                            failed_gates.append("AG-04")

    # Rollback vs containment check for persistent effects
    raw_rec = manifest.get("recovery_plan")
    rec = raw_rec if isinstance(raw_rec, dict) else {}
    if rec.get("has_persistent_effects") is True:
        if rec.get("strategy") == "ROLLBACK" or not rec.get("containment_plan_ref"):
            reasons.append("efeitos persistentes exigem estrategia de contencao (nao apenas rollback simples)")
            failed_gates.append("AG-09")

    # Automated gates AG-01..AG-10
    for gid in REQUIRED_GATES:
        g = gates.get(gid)
        if not isinstance(g, dict):
            not_run_gates.append(gid)
            reasons.append(f"gate obrigatorio {gid} ausente")
            continue
        st = g.get("status")
        if st == "VERIFIED":
            continue
        if st == "NOT_APPLICABLE":
            if not str(g.get("not_applicable_rationale") or "").strip():
                failed_gates.append(gid)
                reasons.append(f"gate {gid} marcado NOT_APPLICABLE sem justificativa")
            continue
        if st == "NOT_RUN":
            not_run_gates.append(gid)
            reasons.append(f"gate obrigatorio {gid} em NOT_RUN")
        elif st == "INCONCLUSIVE":
            inconclusive_gates.append(gid)
            reasons.append(f"gate obrigatorio {gid} em INCONCLUSIVE")
        else:
            failed_gates.append(gid)
            reasons.append(f"gate obrigatorio {gid} nao verificado (status={st!r})")

    # Blocker 3: 3-way actor separation (author != reviewer != authorized_by)
    reviewer = independent_review.get("reviewer_identity")
    author = manifest.get("author_identity")
    if not reviewer or reviewer == author:
        reasons.append("revisor ausente ou nao independente do autor")
        failed_gates.append("I-05")
    if independent_review.get("reviewed_sha") != candidate_sha:
        reasons.append("aprovacao referente a SHA diferente do commit candidato")
        failed_gates.append("AC-05")
    review_approved = independent_review.get("decision") == "APPROVE"
    if not review_approved:
        reasons.append(f"decisao de revisao independente nao aprovada: {independent_review.get('decision')!r}")

    # Blocker 2 & 3: Explicit MERGE_AUTHORIZED tightly bound to repo/branches/SHA and distinct actor
    if not isinstance(authorization, dict):
        reasons.append("autorizacao MERGE_AUTHORIZED ausente")
    else:
        auth_schema_errors = validate_authorization_record(authorization)
        if auth_schema_errors:
            reasons.extend(auth_schema_errors)
            failed_gates.append("I-04")
        auth_by = authorization.get("authorized_by")
        if not auth_by:
            reasons.append("autorizacao sem authorized_by")
            failed_gates.append("I-01")
        else:
            if auth_by == author:
                reasons.append("autor nao pode emitir a propria autorizacao (I-01)")
                failed_gates.append("I-01")
            if reviewer and auth_by == reviewer:
                reasons.append("autorizador nao pode ser o mesmo ator que o revisor (I-01/I-05)")
                failed_gates.append("I-01")
        if authorization.get("authorization_type") != "MERGE_AUTHORIZED":
            reasons.append("tipo de autorizacao invalido para merge (esperado MERGE_AUTHORIZED)")
        if authorization.get("explicit_approval") is not True:
            reasons.append("explicit_approval deve ser true")
        if authorization.get("revocation_status") != "ACTIVE":
            reasons.append(f"autorizacao nao ativa: {authorization.get('revocation_status')!r}")
        auth_at = _parse_iso_utc(authorization.get("authorized_at"))
        if auth_at is None or auth_at > now:
            reasons.append("authorized_at ausente, invalido ou no futuro")
        exp = _parse_iso_utc(authorization.get("expiration"))
        if exp is None or exp <= now:
            reasons.append("autorizacao ausente ou expirada")
        # Scope binding checks (repository, target_branch, source_branch, candidate_sha)
        if authorization.get("repository") != manifest.get("repository"):
            reasons.append("scope.repository divergente do manifesto")
            failed_gates.append("I-04")
        if authorization.get("target_branch") != manifest.get("target_branch"):
            reasons.append("scope.target_branch divergente do manifesto")
            failed_gates.append("I-04")
        if authorization.get("source_branch") != manifest.get("source_branch"):
            reasons.append("scope.source_branch divergente do manifesto")
            failed_gates.append("I-04")
        if authorization.get("candidate_sha") != candidate_sha:
            reasons.append("scope.candidate_sha divergente do manifesto")
            failed_gates.append("I-04")

    failed_u = sorted(set(failed_gates))
    not_run_u = sorted(set(not_run_gates))
    inconc_u = sorted(set(inconclusive_gates))
    eligible = not reasons and not failed_u and not not_run_u and not inconc_u

    # Blocker 7: unambiguous state separation (never executes merge or claims APPROVED)
    decision = "ELIGIBLE_PENDING_EXECUTION" if eligible else "BLOCKED"
    if not eligible and (not_run_u or inconc_u) and not failed_u:
        decision = "BLOCKED_INSUFFICIENT_EVIDENCE"

    return {
        "decision": decision,
        "eligible_for_human_merge": eligible,
        "human_approval_verified": bool(review_approved and eligible),
        "executes_merge": False,
        "signature_verification_mode": "DECLARATION_ONLY_NOT_CRYPTOGRAPHICALLY_VERIFIED",
        "reasons": reasons,
        "failed_gates": failed_u,
        "not_run_gates": not_run_u,
        "inconclusive_gates": inconc_u,
        "capability_promotion": False,  # I-08 invariant: never promotes AGI capability
    }


def evaluate_delete_gate(
    *,
    branch_category: str,
    ahead_by_main: int | None,
    authorization: dict[str, Any] | None,
    repository: str,
    branch_name: str,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Avalia elegibilidade fail-closed para exclusao de branch via allowlist positiva fechada."""
    now = now_utc or datetime.now(UTC)
    reasons: list[str] = []

    if branch_category not in ELIGIBLE_DELETE_CATEGORIES:
        reasons.append(f"categoria {branch_category!r} fora da allowlist fechada de exclusao")
    if isinstance(ahead_by_main, bool) or not isinstance(ahead_by_main, int) or ahead_by_main != 0:
        reasons.append("ahead_by_main deve ser inteiro estrito (nao bool) igual a zero")
    if not isinstance(repository, str) or not repository.strip():
        reasons.append("repository obrigatorio e nao pode ser vazio para exclusao")
    if not isinstance(branch_name, str) or not branch_name.strip():
        reasons.append("branch_name obrigatorio e nao pode ser vazio para exclusao")

    if not isinstance(authorization, dict):
        reasons.append("autorizacao DELETE_AUTHORIZED ausente")
    else:
        auth_schema_errors = validate_authorization_record(authorization)
        if auth_schema_errors:
            reasons.extend(auth_schema_errors)
        if authorization.get("authorization_type") != "DELETE_AUTHORIZED":
            reasons.append("autorizacao incorreta: DELETE exige DELETE_AUTHORIZED (MERGE/ARCHIVE nao autorizam delete)")
        if authorization.get("explicit_approval") is not True or authorization.get("revocation_status") != "ACTIVE":
            reasons.append("autorizacao DELETE_AUTHORIZED inativa ou sem aprovacao explicita")
        auth_at = _parse_iso_utc(authorization.get("authorized_at"))
        if auth_at is None or auth_at > now:
            reasons.append("autorizacao DELETE_AUTHORIZED com authorized_at ausente, invalido ou no futuro")
        exp = _parse_iso_utc(authorization.get("expiration"))
        if exp is None or exp <= now:
            reasons.append("autorizacao DELETE_AUTHORIZED expirada ou invalida")
        if not isinstance(repository, str) or not repository.strip() or authorization.get("repository") != repository:
            reasons.append("autorizacao DELETE_AUTHORIZED com repository divergente")
        if not isinstance(branch_name, str) or not branch_name.strip() or authorization.get("source_branch") != branch_name:
            reasons.append("autorizacao DELETE_AUTHORIZED com branch divergente")

    return {
        "eligible_for_human_delete": not reasons,
        "executes_delete": False,
        "decision": "ELIGIBLE_PENDING_EXECUTION" if not reasons else "BLOCKED",
        "reasons": reasons,
    }
