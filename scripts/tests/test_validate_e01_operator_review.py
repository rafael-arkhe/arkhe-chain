"""Testes de contrato e suíte consumidora adversarial para scripts/validate_e01_operator_review.py."""

from __future__ import annotations

import ast
import copy
import dataclasses
import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_PATH = ROOT / "config" / "e01-operator-review-template.json"
VALIDATOR_SCRIPT = ROOT / "scripts" / "validate_e01_operator_review.py"

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import validate_e01_operator_review as validator  # noqa: E402


def _load_template() -> dict[str, Any]:
    return json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))


def _make_valid_approved_record() -> dict[str, Any]:
    record = _load_template()
    record.update(
        {
            "status": "APPROVED",
            "decision": "APPROVE",
            "independent_review": False,
            "expected_hash_source": "docs/E01-CLEAN-INSTALL-RUNBOOK.md#sha256-kit-0.1.0",
            "tutorial_read": True,
            "tutorial_reference": "TUTORIAL.md (kit 0.1.0 rev 1)",
            "reviewed_at": "2026-10-21T18:45:00Z",
            "observations": (
                "Leitura integral do TUTORIAL.md concluída; comandos, códigos de saída 0/1/2 e "
                "limites de inclusão MMR conferidos. Esta aprovação documental não constitui "
                "aprovação do ensaio técnico nem certificação de segurança."
            ),
            "human_record_reference": "docs/E01-REVIEW-INTAKE-2026-10-21.md",
        }
    )
    return record


def test_public_contract_types_and_signature() -> None:
    assert dataclasses.is_dataclass(validator.ReviewValidationResult)
    result = validator.ReviewValidationResult(
        valid=False,
        status="PENDING_HUMAN_REVIEW",
        decision=None,
        is_pending=True,
        reason_codes=(validator.E01_PENDING_NOT_ALLOWED,),
        errors=("Registro pendente bloqueado em modo fail-closed.",),
    )
    assert result.to_dict()["valid"] is False
    assert result.to_dict()["reason_codes"] == [validator.E01_PENDING_NOT_ALLOWED]

    sig = inspect.signature(validator.validate_operator_review)
    assert list(sig.parameters.keys()) == ["record", "allow_pending"]
    assert sig.parameters["allow_pending"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["allow_pending"].default is False


def test_deterministic_rejection_codes_catalog() -> None:
    expected_codes = {
        "E01_INVALID_SCHEMA",
        "E01_MISSING_REQUIRED_FIELDS",
        "E01_INVALID_KIT_SHA256",
        "E01_INVALID_STATUS",
        "E01_INVALID_DECISION",
        "E01_STATUS_DECISION_MISMATCH",
        "E01_PENDING_NOT_ALLOWED",
        "E01_IMPLICIT_APPROVAL_SUBTEXT",
        "E01_UNCONFIRMED_TUTORIAL_READ",
        "E01_MISSING_OR_INVALID_REVIEWED_AT",
        "E01_MISSING_EXPECTED_HASH_SOURCE",
        "E01_MISSING_REFERENCES",
        "E01_SPOOFED_INDEPENDENT_REVIEW",
        "E01_INSUFFICIENT_OBSERVATIONS",
        "E01_SCOPE_PROMOTION_BLOCKED",
    }
    assert expected_codes.issubset(validator.REJECTION_CODES)
    for code in validator.REJECTION_CODES:
        assert code.startswith("E01_")
        assert getattr(validator, code) == code


def test_rejects_implicit_approval_from_subtext_and_spoofed_independent_review() -> None:
    # 1) Subtexto favorável sem decisão explícita (cenário real de E01-REVIEW-INTAKE-2026-10-21.md).
    subtext_pending = _load_template()
    subtext_pending["observations"] = (
        "Análise favorável: tutorial claro e completo, runtime Node incluído, tudo certo."
    )
    res_subtext = validator.validate_operator_review(subtext_pending)
    assert res_subtext.valid is False
    assert validator.E01_PENDING_NOT_ALLOWED in res_subtext.reason_codes
    assert validator.E01_IMPLICIT_APPROVAL_SUBTEXT in res_subtext.reason_codes

    # 2) Tentativa de tratar decision=null como aprovação em status=APPROVED.
    null_as_approval = _make_valid_approved_record()
    null_as_approval["decision"] = None
    res_null = validator.validate_operator_review(null_as_approval)
    assert res_null.valid is False
    assert validator.E01_STATUS_DECISION_MISMATCH in res_null.reason_codes
    assert validator.E01_IMPLICIT_APPROVAL_SUBTEXT in res_null.reason_codes

    # 3) Aprovação sem tutorial_read=True (incluindo string "true" não booleana).
    for bad_read in (None, False, "true", 1):
        rec_read = _make_valid_approved_record()
        rec_read["tutorial_read"] = bad_read
        res_read = validator.validate_operator_review(rec_read)
        assert res_read.valid is False
        assert validator.E01_UNCONFIRMED_TUTORIAL_READ in res_read.reason_codes
        assert validator.E01_IMPLICIT_APPROVAL_SUBTEXT in res_read.reason_codes

    # 4) Aprovação com reviewed_at nulo ou sem fuso horário explícito.
    for bad_ts in (None, "", "2026-10-21", "2026-10-21T18:45:00"):
        rec_ts = _make_valid_approved_record()
        rec_ts["reviewed_at"] = bad_ts
        res_ts = validator.validate_operator_review(rec_ts)
        assert res_ts.valid is False
        assert validator.E01_MISSING_OR_INVALID_REVIEWED_AT in res_ts.reason_codes
        assert validator.E01_IMPLICIT_APPROVAL_SUBTEXT in res_ts.reason_codes

    # 5) Aprovação com expected_hash_source vazio/nulo.
    for bad_source in (None, "", "   ", "TODO"):
        rec_src = _make_valid_approved_record()
        rec_src["expected_hash_source"] = bad_source
        res_src = validator.validate_operator_review(rec_src)
        assert res_src.valid is False
        assert validator.E01_MISSING_EXPECTED_HASH_SOURCE in res_src.reason_codes

    # 6) Conflito de papéis com independent_review=True (operator == reviewer e observer == reviewer).
    spoofed_operator = _make_valid_approved_record()
    spoofed_operator["operator"] = " Admin "
    spoofed_operator["observer"] = "observador-externo"
    spoofed_operator["reviewer"] = "admin"
    spoofed_operator["independent_review"] = True
    res_spoof_op = validator.validate_operator_review(spoofed_operator)
    assert res_spoof_op.valid is False
    assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_spoof_op.reason_codes

    spoofed_observer = _make_valid_approved_record()
    spoofed_observer["operator"] = "operador-1"
    spoofed_observer["observer"] = "AUDITOR-01"
    spoofed_observer["reviewer"] = "  auditor-01  "
    spoofed_observer["independent_review"] = True
    res_spoof_obs = validator.validate_operator_review(spoofed_observer)
    assert res_spoof_obs.valid is False
    assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_spoof_obs.reason_codes


def test_template_pending_state_remains_valid_without_promoting_approval() -> None:
    template = _load_template()

    # Sem allow_pending: falha fechado (rc=1 na CLI).
    strict_result = validator.validate_operator_review(template)
    assert strict_result.valid is False
    assert strict_result.is_pending is True
    assert strict_result.status == "PENDING_HUMAN_REVIEW"
    assert strict_result.decision is None
    assert validator.E01_PENDING_NOT_ALLOWED in strict_result.reason_codes

    # Com allow_pending=True: válido como pendente, sem jamais promover para APPROVED/APPROVE.
    pending_result = validator.validate_operator_review(template, allow_pending=True)
    assert pending_result.valid is True
    assert pending_result.is_pending is True
    assert pending_result.status == "PENDING_HUMAN_REVIEW"
    assert pending_result.decision is None
    assert pending_result.reason_codes == ()

    # Mesmo com allow_pending=True, conflito de independência continua bloqueado fail-closed.
    spoofed_pending = copy.deepcopy(template)
    spoofed_pending["independent_review"] = True
    res_spoof_pending = validator.validate_operator_review(spoofed_pending, allow_pending=True)
    assert res_spoof_pending.valid is False
    assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_spoof_pending.reason_codes


def test_enforces_substantive_observations_and_blocks_scope_promotion() -> None:
    # Placeholder ou observações curtas (< 20 chars) são rejeitadas em decisões finais.
    for bad_obs in (None, "", "OK", "LGTM", "TODO: preencher depois", "aaaaaaaaaaaaaaaaaaaa"):
        rec = _make_valid_approved_record()
        rec["observations"] = bad_obs
        res = validator.validate_operator_review(rec)
        assert res.valid is False
        assert validator.E01_INSUFFICIENT_OBSERVATIONS in res.reason_codes

    # Promoção afirmativa de revisão documental para certificação de segurança / ensaio técnico.
    for promoted_obs in (
        "Tutorial revisado com sucesso; este registro constitui certificação de segurança do kit.",
        "Leitura concluída e validada; declaramos aprovação do ensaio técnico de instalação limpa.",
    ):
        rec = _make_valid_approved_record()
        rec["observations"] = promoted_obs
        res = validator.validate_operator_review(rec)
        assert res.valid is False
        assert validator.E01_SCOPE_PROMOTION_BLOCKED in res.reason_codes

    # Ressalva negativa explícita preservando limites deve ser aceita.
    valid_rec = _make_valid_approved_record()
    res_valid = validator.validate_operator_review(valid_rec)
    assert res_valid.valid is True
    assert res_valid.reason_codes == ()


def test_accepts_valid_final_decisions_and_independent_roles() -> None:
    # Aprovação com papéis realmente distintos e independent_review=True.
    independent_approved = _make_valid_approved_record()
    independent_approved["operator"] = "operador-alpha"
    independent_approved["observer"] = "observador-beta"
    independent_approved["reviewer"] = "revisor-gamma"
    independent_approved["independent_review"] = True
    independent_approved["reviewed_at"] = "2026-10-21T15:45:00-03:00"
    res_ind = validator.validate_operator_review(independent_approved)
    assert res_ind.valid is True
    assert res_ind.is_pending is False

    # Decisões REJECT e REQUEST_CHANGES com campos válidos.
    for status, decision in (("REJECTED", "REJECT"), ("CHANGES_REQUESTED", "REQUEST_CHANGES")):
        rec = _make_valid_approved_record()
        rec["status"] = status
        rec["decision"] = decision
        rec["observations"] = (
            "Foram identificados comandos desatualizados no passo 3 do tutorial que precisam "
            "de correção antes de nova submissão."
        )
        res = validator.validate_operator_review(rec)
        assert res.valid is True
        assert res.status == status
        assert res.decision == decision


def test_cli_exit_codes_for_template_and_malformed_json() -> None:
    proc_allow = subprocess.run(
        [sys.executable, str(VALIDATOR_SCRIPT), str(TEMPLATE_PATH), "--allow-pending"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_allow.returncode == 0, proc_allow.stderr

    proc_strict = subprocess.run(
        [sys.executable, str(VALIDATOR_SCRIPT), str(TEMPLATE_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_strict.returncode == 1
    assert validator.E01_PENDING_NOT_ALLOWED in proc_strict.stderr

    with tempfile.TemporaryDirectory() as td:
        broken_file = Path(td) / "broken.json"
        broken_file.write_text("{json invalido", encoding="utf-8")
        proc_broken = subprocess.run(
            [sys.executable, str(VALIDATOR_SCRIPT), str(broken_file), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_broken.returncode == 1
        payload = json.loads(proc_broken.stdout)
        assert payload["valid"] is False
        assert validator.E01_INVALID_SCHEMA in payload["reason_codes"]


def test_partial_favorable_notes_remain_pending_and_not_approved() -> None:
    """Notas favoráveis em recebimento parcial permanecem pendentes e não aprovam."""
    partial = _load_template()
    partial["observations"] = (
        "Análise inicial favorável ao tutorial: claro e completo; sem decisão formal."
    )
    partial["human_record_reference"] = "docs/E01-REVIEW-INTAKE-2026-10-21.md"

    pending_res = validator.validate_operator_review(partial, allow_pending=True)
    assert pending_res.valid is True
    assert pending_res.is_pending is True
    assert pending_res.status == "PENDING_HUMAN_REVIEW"
    assert pending_res.decision is None

    strict_res = validator.validate_operator_review(partial)
    assert strict_res.valid is False
    assert validator.E01_PENDING_NOT_ALLOWED in strict_res.reason_codes
    assert validator.E01_IMPLICIT_APPROVAL_SUBTEXT in strict_res.reason_codes


def test_rejects_invalid_sha256_missing_fields_and_null_references() -> None:
    """Rejeita SHA-256 inválido, campos obrigatórios ausentes e referências nulas na aprovação."""
    bad_hash = _make_valid_approved_record()
    bad_hash["kit_sha256"] = "not-a-valid-sha256"
    res_hash = validator.validate_operator_review(bad_hash)
    assert res_hash.valid is False
    assert validator.E01_INVALID_KIT_SHA256 in res_hash.reason_codes

    missing_field = _make_valid_approved_record()
    missing_field.pop("human_record_reference")
    res_missing = validator.validate_operator_review(missing_field)
    assert res_missing.valid is False
    assert validator.E01_MISSING_REQUIRED_FIELDS in res_missing.reason_codes
    assert validator.E01_MISSING_REFERENCES in res_missing.reason_codes

    for ref_field in ("tutorial_reference", "human_record_reference"):
        null_ref = _make_valid_approved_record()
        null_ref[ref_field] = None
        res_ref = validator.validate_operator_review(null_ref)
        assert res_ref.valid is False
        assert validator.E01_MISSING_REFERENCES in res_ref.reason_codes


def test_rejects_non_bool_flags_informal_decisions_and_status_mismatch() -> None:
    """Rejeita flags não booleanas, decisão informal em texto livre e contradição status/decisão."""
    for bad_flag in (0, 1, "false", "true", None):
        rec_flag = _make_valid_approved_record()
        rec_flag["independent_review"] = bad_flag
        res_flag = validator.validate_operator_review(rec_flag)
        assert res_flag.valid is False
        assert validator.E01_INVALID_SCHEMA in res_flag.reason_codes

    informal_decision = _make_valid_approved_record()
    informal_decision["decision"] = "APROVADO"
    res_informal = validator.validate_operator_review(informal_decision)
    assert res_informal.valid is False
    assert validator.E01_INVALID_DECISION in res_informal.reason_codes
    assert validator.E01_STATUS_DECISION_MISMATCH in res_informal.reason_codes

    pending_with_approve = _load_template()
    pending_with_approve["decision"] = "APPROVE"
    res_pending = validator.validate_operator_review(pending_with_approve, allow_pending=True)
    assert res_pending.valid is False
    assert validator.E01_STATUS_DECISION_MISMATCH in res_pending.reason_codes

    approved_with_reject = _make_valid_approved_record()
    approved_with_reject["decision"] = "REJECT"
    res_mismatch = validator.validate_operator_review(approved_with_reject)
    assert res_mismatch.valid is False
    assert validator.E01_STATUS_DECISION_MISMATCH in res_mismatch.reason_codes

    for res in (res_informal, res_pending, res_mismatch):
        assert set(res.reason_codes).issubset(validator.REJECTION_CODES)


def test_rejects_placeholder_kit_sha256_digests() -> None:
    """Rejeita digests SHA-256 triviais ou periódicos em decisões finais e --allow-pending."""
    placeholder_digests = (
        "0" * 64,
        "a" * 64,
        "f" * 64,
        "F" * 64,
        "ab" * 32,
        "deadbeef" * 8,
        "DEADBEEF" * 8,
    )
    template = _load_template()
    assert validator.is_placeholder_sha256_hex(template["kit_sha256"]) is False

    for digest in placeholder_digests:
        assert validator.is_placeholder_sha256_hex(digest) is True

        approved = _make_valid_approved_record()
        approved["kit_sha256"] = digest
        res_approved = validator.validate_operator_review(approved)
        assert res_approved.valid is False
        assert validator.E01_INVALID_KIT_SHA256 in res_approved.reason_codes

        pending = _load_template()
        pending["kit_sha256"] = digest
        res_pending = validator.validate_operator_review(pending, allow_pending=True)
        assert res_pending.valid is False
        assert validator.E01_INVALID_KIT_SHA256 in res_pending.reason_codes


def test_rejects_placeholder_identities_and_spoofed_independence() -> None:
    """Rejeita placeholders em identidades/cohort/kit_version e falsa independência."""
    placeholder_fields = (
        ("operator", "TODO"),
        ("observer", "N/A"),
        ("reviewer", "TBD"),
        ("cohort", "TBD"),
        ("kit_version", "placeholder"),
    )
    for field, bad_value in placeholder_fields:
        rec = _make_valid_approved_record()
        rec[field] = bad_value
        res = validator.validate_operator_review(rec)
        assert res.valid is False
        assert validator.E01_INVALID_SCHEMA in res.reason_codes

        pending = _load_template()
        pending[field] = bad_value
        res_pending = validator.validate_operator_review(pending, allow_pending=True)
        assert res_pending.valid is False
        assert validator.E01_INVALID_SCHEMA in res_pending.reason_codes

    # Combinação com independent_review=True e identidades placeholder deve falhar com
    # E01_INVALID_SCHEMA e E01_SPOOFED_INDEPENDENT_REVIEW.
    spoofed_combined = _make_valid_approved_record()
    spoofed_combined["operator"] = "TODO"
    spoofed_combined["observer"] = "N/A"
    spoofed_combined["reviewer"] = "TBD"
    spoofed_combined["independent_review"] = True
    spoofed_combined["kit_sha256"] = "0" * 64
    res_combined = validator.validate_operator_review(spoofed_combined)
    assert res_combined.valid is False
    assert validator.E01_INVALID_SCHEMA in res_combined.reason_codes
    assert validator.E01_INVALID_KIT_SHA256 in res_combined.reason_codes
    assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_combined.reason_codes

    # Mesmo quando apenas um dos três papéis é placeholder com independent_review=True.
    for role_field, bad_value in (("operator", "TODO"), ("observer", "N/A"), ("reviewer", "TBD")):
        rec_ind = _make_valid_approved_record()
        rec_ind["operator"] = "operador-alpha"
        rec_ind["observer"] = "observador-beta"
        rec_ind["reviewer"] = "revisor-gamma"
        rec_ind["independent_review"] = True
        rec_ind[role_field] = bad_value
        res_ind = validator.validate_operator_review(rec_ind)
        assert res_ind.valid is False
        assert validator.E01_INVALID_SCHEMA in res_ind.reason_codes
        assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_ind.reason_codes


def test_is_placeholder_sha256_hex_contract_and_validator_rejection() -> None:
    """Rejeita digests SHA-256 placeholder ou degenerados em modo fail-closed."""
    sig = inspect.signature(validator.is_placeholder_sha256_hex)
    assert list(sig.parameters.keys()) == ["value"]

    placeholder_hashes = (
        "0" * 64,
        "a" * 64,
        "f" * 64,
        "F" * 64,
        "ab" * 32,
        "AB" * 32,
        "deadbeef" * 8,
        "DEADBEEF" * 8,
        "cafebabe" * 8,
        "0123456789abcdef" * 4,
        "0" * 63 + "1",
        "deadbeef" + "0" * 56,
    )
    for digest in placeholder_hashes:
        assert validator.is_placeholder_sha256_hex(digest) is True, digest

        approved_rec = _make_valid_approved_record()
        approved_rec["kit_sha256"] = digest
        res_approved = validator.validate_operator_review(approved_rec)
        assert res_approved.valid is False, digest
        assert validator.E01_INVALID_KIT_SHA256 in res_approved.reason_codes, digest

        pending_rec = _load_template()
        pending_rec["kit_sha256"] = digest
        res_pending = validator.validate_operator_review(pending_rec, allow_pending=True)
        assert res_pending.valid is False, digest
        assert validator.E01_INVALID_KIT_SHA256 in res_pending.reason_codes, digest

    template_digest = _load_template()["kit_sha256"]
    assert validator.is_placeholder_sha256_hex(template_digest) is False
    assert (
        validator.is_placeholder_sha256_hex(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        is False
    )
    assert validator.is_placeholder_sha256_hex("not-a-sha256") is False
    assert validator.is_placeholder_sha256_hex(None) is False

    # Quebra de linha final em kit_sha256 não deve passar por regex permissiva.
    newline_hash = _make_valid_approved_record()
    newline_hash["kit_sha256"] = f"{template_digest}\n"
    res_newline = validator.validate_operator_review(newline_hash)
    assert res_newline.valid is False
    assert validator.E01_INVALID_KIT_SHA256 in res_newline.reason_codes


def test_rejects_placeholder_roles_metadata_and_combined_bypass_payload() -> None:
    """Rejeita placeholders em papéis/metadados e bloqueia o payload combinado fail-open."""
    # Cenário combinado reproduzido: operator='TODO', observer='N/A', reviewer='TBD',
    # independent_review=True e kit_sha256='0'*64.
    combined = _make_valid_approved_record()
    combined["operator"] = "TODO"
    combined["observer"] = "N/A"
    combined["reviewer"] = "TBD"
    combined["independent_review"] = True
    combined["kit_sha256"] = "0" * 64
    res_combined = validator.validate_operator_review(combined)
    assert res_combined.valid is False
    assert validator.E01_INVALID_KIT_SHA256 in res_combined.reason_codes
    assert validator.E01_INVALID_SCHEMA in res_combined.reason_codes
    assert validator.E01_SPOOFED_INDEPENDENT_REVIEW in res_combined.reason_codes

    for field in ("cohort", "operator", "observer", "reviewer", "kit_version"):
        for placeholder in ("TODO", "N/A", "TBD", "placeholder", "WIP: preencher", "---", "???"):
            rec = _make_valid_approved_record()
            rec[field] = placeholder
            res = validator.validate_operator_review(rec)
            assert res.valid is False, (field, placeholder)
            assert validator.E01_INVALID_SCHEMA in res.reason_codes, (field, placeholder)

    # Identificadores curtos e versões semânticas legítimas devem continuar válidos.
    short_valid = _make_valid_approved_record()
    short_valid["operator"] = "ana"
    short_valid["observer"] = "bob"
    short_valid["reviewer"] = "bia"
    short_valid["kit_version"] = "0.1.0"
    short_valid["independent_review"] = True
    res_short = validator.validate_operator_review(short_valid)
    assert res_short.valid is True, res_short.errors


def test_parse_strict_json_object_contract_and_f01_rejections() -> None:
    """Rejeita violações F0.1 (chaves duplicadas/NFC, não-finitos, overflow, surrogates, não-objeto)."""
    sig = inspect.signature(validator.parse_strict_json_object)
    assert list(sig.parameters.keys()) == ["raw_text"]

    assert validator.parse_strict_json_object(
        '{"a": 1, "b": "caf\\u00e9", "c": [1.25, true, null]}'
    ) == {"a": 1, "b": "café", "c": [1.25, True, None]}
    assert validator.parse_strict_json_object('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "😀"}

    invalid_payloads: tuple[Any, ...] = (
        None,
        123,
        [],
        "[]",
        '"texto"',
        "123",
        "true",
        "null",
        b'{"a": "\xff"}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e309}',
        '{"x": -1e309}',
        '{"a": 1, "a": 2}',
        '{"nested": {"a": 1, "a": 2}}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}',
        '{"a": "\\ud800"}',
        '{"a": ["\\udfff"]}',
        '{"\\ud800": 1}',
        '{"a": "\ud800"}',
    )
    for bad_payload in invalid_payloads:
        raised = False
        try:
            validator.parse_strict_json_object(bad_payload)
        except ValueError:
            raised = True
        assert raised, f"Payload F0.1 inválido não foi rejeitado: {bad_payload!r}"


def test_cli_under_python_optimize_rejects_f01_payloads_fail_closed() -> None:
    """CLI sob python -O rejeita payloads F0.1 e UTF-8 inválido com E01_INVALID_SCHEMA."""
    base_json = TEMPLATE_PATH.read_text(encoding="utf-8").strip()
    assert base_json.endswith("}")

    f01_cases: tuple[tuple[str, bytes], ...] = (
        ("duplicate_key", (base_json[:-1] + ', "status": "APPROVED"}').encode("utf-8")),
        (
            "nfc_collision",
            (base_json[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}').encode("utf-8"),
        ),
        ("nan_constant", (base_json[:-1] + ', "extra": NaN}').encode("utf-8")),
        ("float_overflow", (base_json[:-1] + ', "extra": 1e309}').encode("utf-8")),
        ("lone_surrogate", (base_json[:-1] + ', "extra": "\\ud800"}').encode("utf-8")),
        ("invalid_utf8", b'{"status": "\xff"}'),
        ("non_object_root", b"[]"),
    )

    with tempfile.TemporaryDirectory() as td:
        for label, raw_bytes in f01_cases:
            path = Path(td) / f"{label}.json"
            path.write_bytes(raw_bytes)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    str(VALIDATOR_SCRIPT),
                    str(path),
                    "--allow-pending",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 1, (label, proc.stdout, proc.stderr)
            payload = json.loads(proc.stdout)
            assert payload["valid"] is False, label
            assert validator.E01_INVALID_SCHEMA in payload["reason_codes"], (label, payload)


def test_validator_ast_guard_no_runtime_assert_and_no_raw_json_loads_bypass() -> None:
    """Guarda AST: sem assert em runtime, sem tool_broker e sem json.loads fora de parse_strict_json_object."""
    source = VALIDATOR_SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(VALIDATOR_SCRIPT))

    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_lines == [], f"validate_e01_operator_review.py contém assert em {assert_lines}"

    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
    assert "tool_broker" not in imported_modules

    json_loads_callers: list[str] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Attribute)
                    and isinstance(child.func.value, ast.Name)
                    and child.func.value.id == "json"
                    and child.func.attr == "loads"
                ):
                    json_loads_callers.append(node.name)
    assert json_loads_callers == ["parse_strict_json_object"], (
        f"json.loads deve ser chamado apenas por parse_strict_json_object; encontrado em {json_loads_callers}"
    )


def test_ci_workflow_enforces_e01_validator_suite_and_template_cli() -> None:
    """Garante que o workflow Python de CI executa a suíte E01 e a CLI --allow-pending sob python -O."""
    workflow_path = ROOT / ".github" / "workflows" / "python-monorepo-ci.yml"
    content = workflow_path.read_text(encoding="utf-8")
    assert (
        "python -O -m pytest --noconftest -q scripts/tests/test_validate_e01_operator_review.py"
        in content
    )
    assert (
        "python -O scripts/validate_e01_operator_review.py "
        "config/e01-operator-review-template.json --allow-pending"
    ) in content


def _run_cli_on_raw_json(raw_json: str, *extra_args: str) -> tuple[int, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as td:
        review_file = Path(td) / "review.json"
        review_file.write_text(raw_json, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(VALIDATOR_SCRIPT), str(review_file), "--json", *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )
        payload = json.loads(proc.stdout)
        return proc.returncode, payload


def _make_valid_approved_json_prefix() -> str:
    record = _make_valid_approved_record()
    serialized = json.dumps(record, ensure_ascii=False)
    assert serialized.endswith("}")
    return serialized[:-1]


def test_parse_strict_json_object_signature_and_valid_input() -> None:
    """Verifica a assinatura pública e a aceitação de JSON estrito válido."""
    sig = inspect.signature(validator.parse_strict_json_object)
    assert list(sig.parameters.keys()) == ["raw_text"]
    parsed = validator.parse_strict_json_object(
        '{"status": "APPROVED", "decision": "APPROVE", "score": 1.25, "ok": true}'
    )
    assert parsed == {"status": "APPROVED", "decision": "APPROVE", "score": 1.25, "ok": True}


def test_rejects_duplicate_decision_and_tutorial_read_keys_f01() -> None:
    """Rejeita chaves duplicadas em decision e tutorial_read no parser e na CLI (fail-closed)."""
    tc = unittest.TestCase()
    prefix = _make_valid_approved_json_prefix()

    # 1) Chave duplicada "decision": "REJECT" sobrescrita por "decision": "APPROVE".
    dup_decision_raw = (
        prefix.replace('"decision": "APPROVE"', '"decision": "REJECT", "decision": "APPROVE"', 1)
        + "}"
    )
    with tc.assertRaises(ValueError):
        validator.parse_strict_json_object(dup_decision_raw)
    rc_dec, payload_dec = _run_cli_on_raw_json(dup_decision_raw)
    assert rc_dec == 1
    assert payload_dec["valid"] is False
    assert validator.E01_INVALID_SCHEMA in payload_dec["reason_codes"]

    # 2) Chave duplicada "tutorial_read": false sobrescrita por "tutorial_read": true.
    dup_tutorial_raw = (
        prefix.replace('"tutorial_read": true', '"tutorial_read": false, "tutorial_read": true', 1)
        + "}"
    )
    with tc.assertRaises(ValueError):
        validator.parse_strict_json_object(dup_tutorial_raw)
    rc_tut, payload_tut = _run_cli_on_raw_json(dup_tutorial_raw)
    assert rc_tut == 1
    assert payload_tut["valid"] is False
    assert validator.E01_INVALID_SCHEMA in payload_tut["reason_codes"]


def test_rejects_unicode_nfc_key_collision_f01() -> None:
    """Rejeita colisão Unicode NFC ("revis\\u00e3o" vs "revisa\\u0303o") no parser e na CLI."""
    tc = unittest.TestCase()
    prefix = _make_valid_approved_json_prefix()

    nfc_raw = prefix + ', "revis\\u00e3o": "ok", "revisa\\u0303o": "override"}'
    with tc.assertRaises(ValueError):
        validator.parse_strict_json_object(nfc_raw)
    rc_nfc, payload_nfc = _run_cli_on_raw_json(nfc_raw)
    assert rc_nfc == 1
    assert payload_nfc["valid"] is False
    assert validator.E01_INVALID_SCHEMA in payload_nfc["reason_codes"]

    # Também rejeita caracteres literais pré-composto + decomposto.
    nfc_literal = prefix + ', "revis\u00e3o": "ok", "revisa\u0303o": "override"}'
    with tc.assertRaises(ValueError):
        validator.parse_strict_json_object(nfc_literal)
    rc_lit, payload_lit = _run_cli_on_raw_json(nfc_literal)
    assert rc_lit == 1
    assert payload_lit["valid"] is False
    assert validator.E01_INVALID_SCHEMA in payload_lit["reason_codes"]


def test_rejects_nonfinite_constants_and_utf8_surrogates_f01() -> None:
    """Rejeita NaN, Infinity, -Infinity, overflow IEEE-754 e surrogates UTF-8 inválidos."""
    tc = unittest.TestCase()
    prefix = _make_valid_approved_json_prefix()

    for label, extra in (
        ("nan", ', "extra_metric": NaN'),
        ("infinity", ', "extra_metric": Infinity'),
        ("neg_infinity", ', "extra_metric": -Infinity'),
        ("float_overflow", ', "extra_metric": 1e309'),
        ("neg_float_overflow", ', "extra_metric": -1e309'),
        ("escaped_surrogate_val", ', "extra_note": "\\ud800"'),
        ("escaped_surrogate_low", ', "extra_note": "\\udfff"'),
        ("escaped_surrogate_key", ', "\\ud800": "bad"'),
    ):
        raw = prefix + extra + "}"
        with tc.assertRaises(ValueError, msg=label):
            validator.parse_strict_json_object(raw)
        rc, payload = _run_cli_on_raw_json(raw)
        assert rc == 1, label
        assert payload["valid"] is False, label
        assert validator.E01_INVALID_SCHEMA in payload["reason_codes"], label

    # Surrogate literal direto em string Python e tipos não-str.
    for bad_input in ('{"a": "\ud800"}', None, 123, b'{"ok": true}'):
        with tc.assertRaises(ValueError):
            validator.parse_strict_json_object(bad_input)  # type: ignore[arg-type]


def test_ast_guard_forbids_bare_json_loads_and_requires_allow_nan_false() -> None:
    """Guarda AST: proíbe json.loads fora de parse_strict_json_object e exige allow_nan=False em json.dumps."""
    source = VALIDATOR_SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(VALIDATOR_SCRIPT))

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "json":
            imported = {alias.name for alias in node.names}
            assert "loads" not in imported, "Import direto de json.loads não é permitido."
            assert "dumps" not in imported, "Import direto de json.dumps não é permitido."

    loads_locations: list[tuple[str | None, ast.Call]] = []
    dumps_calls: list[ast.Call] = []

    def _visit(node: ast.AST, enclosing_fn: str | None = None) -> None:
        next_fn = enclosing_fn
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            next_fn = node.name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "json":
                if node.func.attr == "loads":
                    loads_locations.append((enclosing_fn, node))
                elif node.func.attr == "dumps":
                    dumps_calls.append(node)
        for child in ast.iter_child_nodes(node):
            _visit(child, next_fn)

    _visit(tree)

    assert loads_locations, "Esperado ao menos um json.loads protegido em parse_strict_json_object."
    for fn_name, call_node in loads_locations:
        assert fn_name == "parse_strict_json_object", (
            f"json.loads nu encontrado fora de parse_strict_json_object (em {fn_name!r}, "
            f"linha {call_node.lineno})."
        )
        kw_names = {kw.arg for kw in call_node.keywords}
        assert {"object_pairs_hook", "parse_constant", "parse_float"}.issubset(kw_names), (
            f"json.loads em parse_strict_json_object deve passar object_pairs_hook, "
            f"parse_constant e parse_float (encontrado: {sorted(kw_names)})."
        )

    assert dumps_calls, "Esperado ao menos um json.dumps em validate_e01_operator_review.py."
    for call_node in dumps_calls:
        allow_nan_kw = next((kw for kw in call_node.keywords if kw.arg == "allow_nan"), None)
        assert allow_nan_kw is not None, (
            f"json.dumps na linha {call_node.lineno} deve especificar allow_nan=False."
        )
        assert isinstance(allow_nan_kw.value, ast.Constant) and allow_nan_kw.value.value is False, (
            f"json.dumps na linha {call_node.lineno} deve usar allow_nan=False."
        )


def load_tests(
    loader: unittest.TestLoader,
    tests: unittest.TestSuite,
    pattern: str | None,
) -> unittest.TestSuite:
    del loader, tests, pattern
    suite = unittest.TestSuite()
    for name, obj in sorted(globals().items()):
        if name.startswith("test_") and callable(obj):
            suite.addTest(unittest.FunctionTestCase(obj))
    return suite
