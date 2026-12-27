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

import hashlib
import json
import re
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


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"constante JSON nao permitida no schema: {value!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave duplicada no schema JSON: {key!r}")
        obj[key] = value
    return obj


@lru_cache(maxsize=len(SCHEMA_FILES))
def _load_merge_protocol_schema(name: str) -> dict[str, Any]:
    """Carrega schema oficial do protocolo de merge em modo estrito (Draft 2020-12)."""
    filename = SCHEMA_FILES.get(name)
    if filename is None:
        raise ValueError(f"schema de protocolo de merge desconhecido: {name!r}")
    schema_path = SCHEMA_DIR / filename
    schema = json.loads(
        schema_path.read_text(encoding="utf-8"),
        parse_constant=_reject_json_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )
    if not isinstance(schema, dict):
        raise ValueError(f"schema {name!r} deve ser um objeto JSON")
    if schema.get("$schema") != DRAFT_2020_12_URI:
        raise ValueError(f"schema {name!r} deve declarar $schema Draft 2020-12")
    if schema.get("type") != "object" or not isinstance(schema.get("properties"), dict) or not isinstance(schema.get("required"), list):
        raise ValueError(f"schema {name!r} com estrutura de objeto raiz invalida")
    return schema


@lru_cache(maxsize=len(SCHEMA_FILES))
def _merge_protocol_validator(name: str) -> Any:
    if Draft202012Validator is None or FormatChecker is None:
        return None
    schema = _load_merge_protocol_schema(name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _validate_authorization_record_stdlib(authorization: Any, schema: dict[str, Any]) -> list[str]:
    """Validador stdlib fail-closed equivalente a authorization-record.schema.json."""
    if not isinstance(authorization, dict):
        return ["authorization-record:$:registro de autorizacao deve ser um objeto JSON"]

    errors: list[str] = []
    properties = schema.get("properties")
    required = schema.get("required")
    if not isinstance(properties, dict) or not isinstance(required, list):
        return ["authorization-record:$:schema authorization-record invalido"]

    if schema.get("additionalProperties") is False:
        extra_keys = sorted(set(authorization) - set(properties))
        if extra_keys:
            errors.append(f"authorization-record:$:propriedades adicionais nao permitidas: {extra_keys}")

    for req_key in required:
        if req_key not in authorization:
            errors.append(f"authorization-record:$:campo obrigatorio ausente: {req_key}")

    if authorization.get("authorization_type") == "MERGE_AUTHORIZED":
        for cond_key in ("target_branch", "candidate_sha"):
            if cond_key not in authorization:
                errors.append(f"authorization-record:$:campo obrigatorio para MERGE_AUTHORIZED ausente: {cond_key}")

    for key, value in authorization.items():
        prop_spec = properties.get(key)
        if not isinstance(prop_spec, dict):
            continue
        if "const" in prop_spec and value != prop_spec["const"]:
            errors.append(f"authorization-record:$.{key}:valor deve ser {prop_spec['const']!r}")
        if "enum" in prop_spec and value not in prop_spec["enum"]:
            errors.append(f"authorization-record:$.{key}:valor fora do enum permitido")
        expected_type = prop_spec.get("type")
        if expected_type is not None:
            allowed = expected_type if isinstance(expected_type, list) else [expected_type]
            type_ok = False
            for t in allowed:
                if t == "string" and isinstance(value, str):
                    type_ok = True
                elif t == "boolean" and isinstance(value, bool):
                    type_ok = True
                elif t == "null" and value is None:
                    type_ok = True
            if not type_ok:
                errors.append(f"authorization-record:$.{key}:tipo invalido")
                continue
        if isinstance(value, str):
            min_length = prop_spec.get("minLength")
            if isinstance(min_length, int) and len(value) < min_length:
                errors.append(f"authorization-record:$.{key}:comprimento minimo {min_length} violado")
            pattern = prop_spec.get("pattern")
            if isinstance(pattern, str) and re.search(pattern, value) is None:
                errors.append(f"authorization-record:$.{key}:padrao regex violado")
            if prop_spec.get("format") == "date-time" and _parse_iso_utc(value) is None:
                errors.append(f"authorization-record:$.{key}:formato date-time ISO-8601 invalido")

    return errors


def validate_merge_readiness_manifest(manifest: dict[str, Any]) -> list[str]:
    """Valida manifesto contra schemas/merge-protocol/merge-readiness-manifest.schema.json (fail-closed)."""
    try:
        if Draft202012Validator is not None and FormatChecker is not None:
            validator = _merge_protocol_validator("manifest")
            return [
                f"merge-readiness-manifest:{error.json_path}:{error.message}"
                for error in validator.iter_errors(manifest)
            ]
        _load_merge_protocol_schema("manifest")
        return ["merge-readiness-manifest:$:validador stdlib pendente de implementacao"]
    except (OSError, json.JSONDecodeError, ValueError, SchemaError) as exc:
        return [f"erro ao carregar schema merge-readiness-manifest: {type(exc).__name__}"]


def validate_invariant_impact_matrix(invariant_matrix: dict[str, Any]) -> list[str]:
    """Valida matriz contra schemas/merge-protocol/invariant-impact-matrix.schema.json (fail-closed)."""
    try:
        if Draft202012Validator is not None and FormatChecker is not None:
            validator = _merge_protocol_validator("invariant_matrix")
            return [
                f"invariant-impact-matrix:{error.json_path}:{error.message}"
                for error in validator.iter_errors(invariant_matrix)
            ]
        _load_merge_protocol_schema("invariant_matrix")
        return ["invariant-impact-matrix:$:validador stdlib pendente de implementacao"]
    except (OSError, json.JSONDecodeError, ValueError, SchemaError) as exc:
        return [f"erro ao carregar schema invariant-impact-matrix: {type(exc).__name__}"]


def validate_authorization_record(authorization: dict[str, Any]) -> list[str]:
    """Valida registro de autorizacao contra schemas/merge-protocol/authorization-record.schema.json (fail-closed)."""
    try:
        if Draft202012Validator is not None and FormatChecker is not None:
            validator = _merge_protocol_validator("authorization")
            return [
                f"authorization-record:{error.json_path}:{error.message}"
                for error in validator.iter_errors(authorization)
            ]
        return _validate_authorization_record_stdlib(authorization, _load_merge_protocol_schema("authorization"))
    except (OSError, json.JSONDecodeError, ValueError, SchemaError) as exc:
        return [f"erro ao carregar schema authorization-record: {type(exc).__name__}"]


def canonical_sha256(obj: dict[str, Any], exclude_key: str) -> str:
    stripped = {k: v for k, v in obj.items() if k != exclude_key}
    raw = json.dumps(stripped, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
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

    # Check manifest digest integrity
    expected_m_sha = canonical_sha256(manifest, "manifest_digest")
    if manifest.get("manifest_digest") != expected_m_sha:
        reasons.append("hash divergente em manifest_digest")
        failed_gates.append("AG-03")

    candidate_sha = manifest.get("candidate_sha")
    if manifest.get("base_sha") != current_base_sha:
        reasons.append("branch-base alterada apos validacao")
        failed_gates.append("AG-10")

    # Blocker 5: explicit declaration-only provenance boundary
    prov = manifest.get("provenance") or {}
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
        expected_im_sha = canonical_sha256(invariant_matrix, "matrix_digest")
        if invariant_matrix.get("matrix_digest") != expected_im_sha:
            reasons.append("hash divergente em matrix_digest")
            failed_gates.append("AG-04")
        if manifest.get("invariant_matrix_digest") != invariant_matrix.get("matrix_digest"):
            reasons.append("manifesto aponta para digest diferente da Invariant Impact Matrix")
            failed_gates.append("AG-04")
        if invariant_matrix.get("candidate_sha") != candidate_sha:
            reasons.append("Invariant Impact Matrix refere-se a candidate_sha diferente do manifesto")
            failed_gates.append("AG-04")
        for entry in invariant_matrix.get("entries", []):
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
    rec = manifest.get("recovery_plan") or {}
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
