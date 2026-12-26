"""ActionGate somente leitura e fail-closed para AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft (F4).

Garantias:
  - Estritamente puro/somente leitura: nunca executa merge, delete, archive ou mutacao em Git/GitHub.
  - Defaults restritivos: MERGE_AUTHORIZED=false, DELETE_AUTHORIZED=false, ARCHIVE_AUTHORIZED=false.
  - Nenhuma decisao de merge altera estados de competencia AGI (I-08).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

REQUIRED_GATES = tuple(f"AG-{i:02d}" for i in range(1, 11))
VALID_AUTH_TYPES = ("MERGE_AUTHORIZED", "DELETE_AUTHORIZED", "ARCHIVE_AUTHORIZED")


def canonical_sha256(obj: dict[str, Any], exclude_key: str) -> str:
    stripped = {k: v for k, v in obj.items() if k != exclude_key}
    raw = json.dumps(stripped, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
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
    """Avalia de forma fail-closed se um PR satisfaz todos os criterios para aprovacao."""
    now = now_utc or datetime.now(timezone.utc)
    reasons: list[str] = []
    failed_gates: list[str] = []
    not_run_gates: list[str] = []
    inconclusive_gates: list[str] = []

    if manifest is None:
        return {
            "decision": "BLOCKED_INSUFFICIENT_EVIDENCE",
            "can_merge": False,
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

    # Provenance & signature
    prov = manifest.get("provenance") or {}
    if prov.get("signature_valid") is not True:
        reasons.append("assinatura invalida ou ausente")
        failed_gates.append("AG-01")
    if prov.get("commit_sha") != candidate_sha:
        reasons.append("proveniencia nao corresponde ao commit candidato")
        failed_gates.append("AG-02")

    # Invariant Impact Matrix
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
        for entry in invariant_matrix.get("entries", []):
            if entry.get("applicability") == "UNKNOWN" and entry.get("material_risk", True):
                reasons.append(f"invariante {entry.get('invariant_id')} em estado UNKNOWN")
                inconclusive_gates.append("AG-04")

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

    # Independent review & SHA binding
    reviewer = independent_review.get("reviewer_identity")
    author = manifest.get("author_identity")
    if not reviewer or reviewer == author:
        reasons.append("revisor ausente ou nao independente do autor")
        failed_gates.append("I-05")
    if independent_review.get("reviewed_sha") != candidate_sha:
        reasons.append("aprovacao referente a SHA diferente do commit candidato")
        failed_gates.append("AC-05")
    if independent_review.get("decision") != "APPROVE":
        reasons.append(f"decisao de revisao independente nao aprovada: {independent_review.get('decision')!r}")

    # Explicit MERGE_AUTHORIZED record
    if not isinstance(authorization, dict):
        reasons.append("autorizacao MERGE_AUTHORIZED ausente")
    else:
        if authorization.get("authorization_type") != "MERGE_AUTHORIZED":
            reasons.append("tipo de autorizacao invalido para merge (esperado MERGE_AUTHORIZED)")
        if authorization.get("explicit_approval") is not True:
            reasons.append("explicit_approval deve ser true")
        if authorization.get("revocation_status") != "ACTIVE":
            reasons.append(f"autorizacao nao ativa: {authorization.get('revocation_status')!r}")
        exp = _parse_iso_utc(authorization.get("expiration"))
        if exp is None or exp <= now:
            reasons.append("autorizacao ausente ou expirada")

    failed_u = sorted(set(failed_gates))
    not_run_u = sorted(set(not_run_gates))
    inconc_u = sorted(set(inconclusive_gates))
    can_merge = not reasons and not failed_u and not not_run_u and not inconc_u
    decision = "APPROVED" if can_merge else "BLOCKED"
    if not can_merge and (not_run_u or inconc_u) and not failed_u:
        decision = "BLOCKED_INSUFFICIENT_EVIDENCE"

    return {
        "decision": decision,
        "can_merge": can_merge,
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
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Avalia elegibilidade fail-closed para exclusao de branch (processo separado do merge)."""
    now = now_utc or datetime.now(timezone.utc)
    reasons: list[str] = []

    if branch_category == "UNKNOWN_REQUIRES_REVIEW":
        reasons.append("branch classificada como UNKNOWN_REQUIRES_REVIEW nao pode ser excluida")
    if branch_category == "ACTIVE_WITH_OPEN_PR":
        reasons.append("branch associada a PR aberto nao pode ser excluida")
    if branch_category == "PROTECTED_OR_SPECIAL":
        reasons.append("branch protegida ou especial nao pode ser excluida")
    if ahead_by_main is None or ahead_by_main > 0:
        reasons.append("branch possui commits exclusivos ou comparacao ausente/nao reconciliada")

    if not isinstance(authorization, dict):
        reasons.append("autorizacao DELETE_AUTHORIZED ausente")
    else:
        if authorization.get("authorization_type") != "DELETE_AUTHORIZED":
            reasons.append("autorizacao incorreta: DELETE exige DELETE_AUTHORIZED (MERGE/ARCHIVE nao autorizam delete)")
        if authorization.get("explicit_approval") is not True or authorization.get("revocation_status") != "ACTIVE":
            reasons.append("autorizacao DELETE_AUTHORIZED inativa ou sem aprovacao explicita")
        exp = _parse_iso_utc(authorization.get("expiration"))
        if exp is None or exp <= now:
            reasons.append("autorizacao DELETE_AUTHORIZED expirada ou invalida")

    return {
        "can_delete": not reasons,
        "decision": "ELIGIBLE" if not reasons else "BLOCKED",
        "reasons": reasons,
    }
