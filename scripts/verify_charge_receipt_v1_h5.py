#!/usr/bin/env python3
"""Verificador externo independente de recibos V1/H5 do Walking Skeleton "Cobrar R$ 1,00".

Utiliza exclusivamente a biblioteca padrão do Python (``argparse``, ``hashlib``, ``hmac``,
``json``, ``pathlib``, ``re``, ``sys``, ``unittest``), sem importar ``arkhe-platform`` nem
``arkhe-runtime``. Opera em modo estritamente *fail-closed*: qualquer divergência de esquema,
gate de pricing/coorte/grandfathering, integridade ``V1/H5``, atestação ``Ring 6`` ou decisão
``G0`` resulta em veredito ``FAIL_CLOSED`` e código de saída ``1``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

CHARGE_RECEIPT_V1_H5_SCHEMA = "arkhe-charge-receipt-v1-h5/v1"
PRICING_GATE_DECISION_SCHEMA = "arkhe-pricing-gate-decision/v1"
EXTERNAL_VERDICT_SCHEMA = "arkhe-charge-receipt-verification-verdict/v1"
MAX_RECEIPT_BYTES = 1_048_576

RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]"
V1_H5_RECONCILIATION_ROUTE = "FS -> R6 -> H5 + L5 + V1"

DOMAIN_V1_LOG = b"ARKHE:CHARGE:V1_LOG:v1\0"
DOMAIN_H5_ANCHOR = b"ARKHE:CHARGE:H5_ANCHOR:v1\0"
DOMAIN_RECEIPT_V1_H5 = b"ARKHE:CHARGE:RECEIPT_V1_H5:v1\0"

VALID_PSP_RAILS = frozenset({"stripe", "pix_automatico_med2"})
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ISO4217_RE = re.compile(r"^[A-Z]{3}$")
PIX_E2E_RE = re.compile(r"^E[A-Za-z0-9]{31}$")

RECEIPT_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "receipt_id",
        "candidate_act_digest",
        "single_use_nonce_hex",
        "tenant_id",
        "psp_rail",
        "amount_minor",
        "currency",
        "pricing_gate",
        "settlement",
        "fs_state",
        "v1_log_digest",
        "h5_anchor_digest",
        "ring6",
        "g0_decision",
        "issued_at_unix",
        "receipt_digest_sha256",
    }
)
PRICING_GATE_REQUIRED_KEYS = frozenset(
    {
        "schema",
        "verdict",
        "tenant_id",
        "plan_tier",
        "cohort_id",
        "price_book_version",
        "currency",
        "authorized_amount_minor",
        "grandfathered",
        "evaluated_at_unix",
    }
)
PRICING_GATE_ALLOWED_KEYS = PRICING_GATE_REQUIRED_KEYS | {"denial_reason"}
SETTLEMENT_REQUIRED_KEYS = frozenset(
    {
        "psp_rail",
        "provider_tx_id",
        "amount_minor",
        "currency",
        "settled_at_unix",
        "simulated",
    }
)
SETTLEMENT_ALLOWED_KEYS = SETTLEMENT_REQUIRED_KEYS | {
    "pix_end_to_end_id",
    "med2_dispute_id",
}
RING6_REQUIRED_KEYS = frozenset(
    {
        "escalation_path",
        "reconciliation_route",
        "verdict",
        "policy_epoch",
        "safety_plane_epoch",
    }
)
SIGNUP_DATE_PREDICATE_MARKERS = (
    "=",
    "<",
    ">",
    "signup_date",
    "signup_at",
    "created_at",
    "registered_at",
    "data_cadastro",
)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_ascii_token(value: Any, max_len: int) -> bool:
    if not isinstance(value, str) or not (1 <= len(value) <= max_len):
        return False
    return all(33 <= ord(ch) <= 126 for ch in value)


def _looks_like_signup_date_predicate(cohort_id: str) -> bool:
    lower = cohort_id.lower()
    return any(marker in lower for marker in SIGNUP_DATE_PREDICATE_MARKERS)


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _assert_no_lone_surrogates(value: Any) -> None:
    """Rejeita surrogates UTF-16 isolados (U+D800..U+DFFF) em travessia iterativa O(N)."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_lone_surrogate(current):
                raise ValueError("surrogate UTF-16 isolado (U+D800..U+DFFF) rejeitado")
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    if _has_lone_surrogate(key):
                        raise ValueError("surrogate UTF-16 isolado (U+D800..U+DFFF) rejeitado")
                elif isinstance(key, (dict, list, tuple)):
                    stack.append(key)
                if isinstance(item, str):
                    if _has_lone_surrogate(item):
                        raise ValueError("surrogate UTF-16 isolado (U+D800..U+DFFF) rejeitado")
                elif isinstance(item, (dict, list, tuple)):
                    stack.append(item)
        elif isinstance(current, (list, tuple)):
            for item in current:
                if isinstance(item, str):
                    if _has_lone_surrogate(item):
                        raise ValueError("surrogate UTF-16 isolado (U+D800..U+DFFF) rejeitado")
                elif isinstance(item, (dict, list, tuple)):
                    stack.append(item)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa JSON canônico UTF-8 compacto com chaves ordenadas lexicograficamente."""
    _assert_no_lone_surrogates(payload)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_domain_hex(domain: bytes, payload: Any) -> str:
    """Calcula SHA-256 separado por domínio sobre o JSON canônico."""
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(canonical_json_bytes(payload))
    return hasher.hexdigest()


def compute_v1_log_digest(
    candidate_act_digest: str,
    single_use_nonce_hex: str,
    settlement: dict[str, Any],
    issued_at_unix: int,
) -> str:
    payload = {
        "candidate_act_digest": candidate_act_digest,
        "issued_at_unix": issued_at_unix,
        "settlement": settlement,
        "single_use_nonce_hex": single_use_nonce_hex,
    }
    return sha256_domain_hex(DOMAIN_V1_LOG, payload)


def compute_h5_anchor_digest(
    v1_log_digest: str,
    single_use_nonce_hex: str,
    policy_epoch: int,
    safety_plane_epoch: int,
) -> str:
    payload = {
        "fs_state": "consumed",
        "policy_epoch": policy_epoch,
        "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
        "safety_plane_epoch": safety_plane_epoch,
        "single_use_nonce_hex": single_use_nonce_hex,
        "v1_log_digest": v1_log_digest,
    }
    return sha256_domain_hex(DOMAIN_H5_ANCHOR, payload)


def compute_receipt_digest(receipt: dict[str, Any]) -> str:
    payload = {
        "amount_minor": receipt["amount_minor"],
        "candidate_act_digest": receipt["candidate_act_digest"],
        "currency": receipt["currency"],
        "fs_state": receipt["fs_state"],
        "h5_anchor_digest": receipt["h5_anchor_digest"],
        "issued_at_unix": receipt["issued_at_unix"],
        "pricing_gate": receipt["pricing_gate"],
        "psp_rail": receipt["psp_rail"],
        "ring6": receipt["ring6"],
        "schema": receipt["schema"],
        "settlement": receipt["settlement"],
        "single_use_nonce_hex": receipt["single_use_nonce_hex"],
        "tenant_id": receipt["tenant_id"],
        "v1_log_digest": receipt["v1_log_digest"],
    }
    return sha256_domain_hex(DOMAIN_RECEIPT_V1_H5, payload)


def _fail_verdict(
    errors: list[str],
    checks_passed: list[str],
    receipt_schema: str | None = None,
    receipt_digest_sha256: str | None = None,
) -> dict[str, Any]:
    verdict: dict[str, Any] = {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "FAIL_CLOSED",
        "checks_passed": checks_passed,
        "errors": errors,
    }
    if receipt_schema is not None:
        verdict["receipt_schema"] = receipt_schema
    if receipt_digest_sha256 is not None:
        verdict["receipt_digest_sha256"] = receipt_digest_sha256
    return verdict


def verify_receipt_dict(receipt: Any) -> dict[str, Any]:
    """Verifica de forma independente e fail-closed um recibo V1/H5 deserializado."""
    checks_passed: list[str] = []
    errors: list[str] = []

    try:
        _assert_no_lone_surrogates(receipt)
    except ValueError as exc:
        return _fail_verdict(
            [f"FAIL_CLOSED: JSON inválido na entrada do recibo: {exc}"],
            [],
        )

    if not isinstance(receipt, dict):
        return _fail_verdict(["FAIL_CLOSED: raiz do recibo deve ser um objeto JSON"], [])

    receipt_schema = receipt.get("schema") if isinstance(receipt.get("schema"), str) else None
    receipt_digest = (
        receipt.get("receipt_digest_sha256")
        if isinstance(receipt.get("receipt_digest_sha256"), str)
        else None
    )

    missing_keys = sorted(RECEIPT_ALLOWED_KEYS - set(receipt.keys()))
    extra_keys = sorted(set(receipt.keys()) - RECEIPT_ALLOWED_KEYS)
    if missing_keys:
        errors.append(
            f"FAIL_CLOSED: campos obrigatórios ausentes no recibo: {', '.join(missing_keys)}"
        )
    if extra_keys:
        errors.append(
            f"FAIL_CLOSED: campos desconhecidos proibidos no recibo: {', '.join(extra_keys)}"
        )
    if errors:
        return _fail_verdict(errors, checks_passed, receipt_schema, receipt_digest)

    if receipt["schema"] != CHARGE_RECEIPT_V1_H5_SCHEMA:
        errors.append(
            f"FAIL_CLOSED: schema de recibo inválido '{receipt['schema']}' "
            f"(esperado '{CHARGE_RECEIPT_V1_H5_SCHEMA}')"
        )
    else:
        checks_passed.append("schema_v1_h5")

    if not isinstance(receipt["candidate_act_digest"], str) or not HEX64_RE.match(
        receipt["candidate_act_digest"]
    ):
        errors.append("FAIL_CLOSED: candidate_act_digest deve ter 64 hex minúsculos")
    if not isinstance(receipt["single_use_nonce_hex"], str) or not HEX32_RE.match(
        receipt["single_use_nonce_hex"]
    ):
        errors.append("FAIL_CLOSED: single_use_nonce_hex deve ter 32 hex minúsculos")
    if not _is_valid_ascii_token(receipt["tenant_id"], 128):
        errors.append("FAIL_CLOSED: tenant_id inválido")
    if receipt["psp_rail"] not in VALID_PSP_RAILS:
        errors.append(f"FAIL_CLOSED: psp_rail inválido '{receipt['psp_rail']}'")
    if not _is_strict_int(receipt["amount_minor"]) or receipt["amount_minor"] <= 0:
        errors.append("FAIL_CLOSED: amount_minor deve ser inteiro estritamente positivo")
    if not isinstance(receipt["currency"], str) or not ISO4217_RE.match(receipt["currency"]):
        errors.append("FAIL_CLOSED: currency deve seguir ISO-4217 (3 letras maiúsculas)")
    if not _is_strict_int(receipt["issued_at_unix"]) or receipt["issued_at_unix"] < 0:
        errors.append("FAIL_CLOSED: issued_at_unix deve ser inteiro não negativo")
    if receipt["fs_state"] != "consumed":
        errors.append(
            f"FAIL_CLOSED: fs_state deve ser 'consumed' (recebido '{receipt['fs_state']}')"
        )
    else:
        checks_passed.append("finality_sink_consumed")

    # Validação da pré-condição PricingGateDecision (saas_governance)
    pricing_gate = receipt["pricing_gate"]
    if not isinstance(pricing_gate, dict):
        errors.append("FAIL_CLOSED: pricing_gate deve ser um objeto JSON")
    else:
        pg_missing = sorted(PRICING_GATE_REQUIRED_KEYS - set(pricing_gate.keys()))
        pg_extra = sorted(set(pricing_gate.keys()) - PRICING_GATE_ALLOWED_KEYS)
        if pg_missing:
            errors.append(f"FAIL_CLOSED: campos ausentes em pricing_gate: {', '.join(pg_missing)}")
        if pg_extra:
            errors.append(
                f"FAIL_CLOSED: campos desconhecidos em pricing_gate: {', '.join(pg_extra)}"
            )
        if not pg_missing and not pg_extra:
            pg_ok = True
            if pricing_gate["schema"] != PRICING_GATE_DECISION_SCHEMA:
                errors.append(
                    f"FAIL_CLOSED: schema de pricing_gate inválido '{pricing_gate['schema']}'"
                )
                pg_ok = False
            if pricing_gate["verdict"] != "allowed":
                errors.append(
                    f"FAIL_CLOSED: pricing_gate.verdict deve ser 'allowed' "
                    f"(recebido '{pricing_gate['verdict']}')"
                )
                pg_ok = False
            if pricing_gate.get("denial_reason") is not None:
                errors.append("FAIL_CLOSED: pricing_gate autorizado não pode conter denial_reason")
                pg_ok = False
            if pricing_gate["tenant_id"] != receipt["tenant_id"]:
                errors.append("FAIL_CLOSED: pricing_gate.tenant_id diverge do recibo")
                pg_ok = False
            if pricing_gate["currency"] != receipt["currency"]:
                errors.append("FAIL_CLOSED: pricing_gate.currency diverge do recibo")
                pg_ok = False
            if (
                not _is_strict_int(pricing_gate["authorized_amount_minor"])
                or pricing_gate["authorized_amount_minor"] != receipt["amount_minor"]
            ):
                errors.append(
                    "FAIL_CLOSED: pricing_gate.authorized_amount_minor diverge de amount_minor"
                )
                pg_ok = False
            if not _is_valid_ascii_token(pricing_gate["plan_tier"], 64):
                errors.append("FAIL_CLOSED: pricing_gate.plan_tier inválido")
                pg_ok = False
            if not _is_valid_ascii_token(
                pricing_gate["cohort_id"], 64
            ) or _looks_like_signup_date_predicate(pricing_gate["cohort_id"]):
                errors.append("FAIL_CLOSED: pricing_gate.cohort_id inválido")
                pg_ok = False
            if not _is_valid_ascii_token(pricing_gate["price_book_version"], 64):
                errors.append("FAIL_CLOSED: pricing_gate.price_book_version inválido")
                pg_ok = False
            if not isinstance(pricing_gate["grandfathered"], bool):
                errors.append("FAIL_CLOSED: pricing_gate.grandfathered deve ser booleano")
                pg_ok = False
            if (
                not _is_strict_int(pricing_gate["evaluated_at_unix"])
                or pricing_gate["evaluated_at_unix"] < 0
            ):
                errors.append("FAIL_CLOSED: pricing_gate.evaluated_at_unix inválido")
                pg_ok = False
            if pg_ok:
                checks_passed.append("pricing_gate_allowed")

    # Validação da prova de liquidação PSP
    settlement = receipt["settlement"]
    if not isinstance(settlement, dict):
        errors.append("FAIL_CLOSED: settlement deve ser um objeto JSON")
    else:
        st_missing = sorted(SETTLEMENT_REQUIRED_KEYS - set(settlement.keys()))
        st_extra = sorted(set(settlement.keys()) - SETTLEMENT_ALLOWED_KEYS)
        if st_missing:
            errors.append(f"FAIL_CLOSED: campos ausentes em settlement: {', '.join(st_missing)}")
        if st_extra:
            errors.append(f"FAIL_CLOSED: campos desconhecidos em settlement: {', '.join(st_extra)}")
        if not st_missing and not st_extra:
            st_ok = True
            if settlement["psp_rail"] != receipt["psp_rail"]:
                errors.append("FAIL_CLOSED: settlement.psp_rail diverge do recibo")
                st_ok = False
            if settlement["amount_minor"] != receipt["amount_minor"]:
                errors.append("FAIL_CLOSED: settlement.amount_minor diverge do recibo")
                st_ok = False
            if settlement["currency"] != receipt["currency"]:
                errors.append("FAIL_CLOSED: settlement.currency diverge do recibo")
                st_ok = False
            if (
                not isinstance(settlement["provider_tx_id"], str)
                or not settlement["provider_tx_id"].strip()
            ):
                errors.append("FAIL_CLOSED: settlement.provider_tx_id ausente")
                st_ok = False
            if (
                not _is_strict_int(settlement["settled_at_unix"])
                or settlement["settled_at_unix"] < 0
            ):
                errors.append("FAIL_CLOSED: settlement.settled_at_unix inválido")
                st_ok = False
            if not isinstance(settlement["simulated"], bool):
                errors.append("FAIL_CLOSED: settlement.simulated deve ser booleano")
                st_ok = False
            for opt_key in ("pix_end_to_end_id", "med2_dispute_id"):
                if opt_key in settlement and not isinstance(settlement[opt_key], str):
                    errors.append(
                        f"FAIL_CLOSED: settlement.{opt_key} quando presente deve ser string"
                    )
                    st_ok = False
            if receipt["psp_rail"] == "pix_automatico_med2":
                e2e = settlement.get("pix_end_to_end_id")
                med2_id = settlement.get("med2_dispute_id")
                if receipt["currency"] != "BRL":
                    errors.append("FAIL_CLOSED: Pix Automático/MED 2.0 exige moeda BRL")
                    st_ok = False
                if not isinstance(e2e, str) or not PIX_E2E_RE.match(e2e):
                    errors.append(
                        "FAIL_CLOSED: pix_end_to_end_id obrigatório e deve seguir formato BCB (32 chars iniciando em 'E')"
                    )
                    st_ok = False
                if not isinstance(med2_id, str) or not med2_id.strip():
                    errors.append(
                        "FAIL_CLOSED: med2_dispute_id obrigatório para Pix Automático/MED 2.0"
                    )
                    st_ok = False
            if st_ok:
                checks_passed.append("settlement_proof")

    # Validação da atestação Ring 6
    ring6 = receipt["ring6"]
    if not isinstance(ring6, dict):
        errors.append("FAIL_CLOSED: ring6 deve ser um objeto JSON")
    else:
        r6_missing = sorted(RING6_REQUIRED_KEYS - set(ring6.keys()))
        r6_extra = sorted(set(ring6.keys()) - RING6_REQUIRED_KEYS)
        if r6_missing:
            errors.append(f"FAIL_CLOSED: campos ausentes em ring6: {', '.join(r6_missing)}")
        if r6_extra:
            errors.append(f"FAIL_CLOSED: campos desconhecidos em ring6: {', '.join(r6_extra)}")
        if not r6_missing and not r6_extra:
            r6_ok = True
            if ring6["verdict"] != "admitted":
                errors.append(
                    f"FAIL_CLOSED: ring6.verdict deve ser 'admitted' (recebido '{ring6['verdict']}')"
                )
                r6_ok = False
            if ring6["escalation_path"] != RING6_CANONICAL_ESCALATION_PATH:
                errors.append("FAIL_CLOSED: ring6.escalation_path não canônico")
                r6_ok = False
            if ring6["reconciliation_route"] != V1_H5_RECONCILIATION_ROUTE:
                errors.append("FAIL_CLOSED: ring6.reconciliation_route não canônica")
                r6_ok = False
            if not _is_strict_int(ring6["policy_epoch"]) or ring6["policy_epoch"] < 1:
                errors.append("FAIL_CLOSED: ring6.policy_epoch deve ser >= 1")
                r6_ok = False
            if not _is_strict_int(ring6["safety_plane_epoch"]) or ring6["safety_plane_epoch"] < 1:
                errors.append("FAIL_CLOSED: ring6.safety_plane_epoch deve ser >= 1")
                r6_ok = False
            if r6_ok:
                checks_passed.append("ring6_attestation")

    if errors:
        return _fail_verdict(errors, checks_passed, receipt_schema, receipt_digest)

    # Recomputação criptográfica independente de V1, H5 e digest do recibo
    expected_v1 = compute_v1_log_digest(
        receipt["candidate_act_digest"],
        receipt["single_use_nonce_hex"],
        receipt["settlement"],
        receipt["issued_at_unix"],
    )
    if not isinstance(receipt["v1_log_digest"], str) or not hmac.compare_digest(
        receipt["v1_log_digest"], expected_v1
    ):
        errors.append("FAIL_CLOSED: v1_log_digest divergente do cálculo canônico SHA-256")
    else:
        checks_passed.append("v1_log_digest")

    expected_h5 = compute_h5_anchor_digest(
        receipt["v1_log_digest"],
        receipt["single_use_nonce_hex"],
        receipt["ring6"]["policy_epoch"],
        receipt["ring6"]["safety_plane_epoch"],
    )
    if not isinstance(receipt["h5_anchor_digest"], str) or not hmac.compare_digest(
        receipt["h5_anchor_digest"], expected_h5
    ):
        errors.append("FAIL_CLOSED: h5_anchor_digest divergente do cálculo canônico SHA-256")
    else:
        checks_passed.append("h5_anchor_digest")

    expected_digest = compute_receipt_digest(receipt)
    if (
        not isinstance(receipt["receipt_digest_sha256"], str)
        or not isinstance(receipt["receipt_id"], str)
        or not hmac.compare_digest(receipt["receipt_digest_sha256"], expected_digest)
        or not hmac.compare_digest(receipt["receipt_id"], expected_digest)
    ):
        errors.append(
            "FAIL_CLOSED: receipt_digest_sha256 ou receipt_id divergente do cálculo canônico SHA-256"
        )
    else:
        checks_passed.append("receipt_digest_sha256")

    g0 = receipt["g0_decision"]
    if (
        not isinstance(g0, dict)
        or set(g0.keys()) != {"decision", "receipt_digest_sha256"}
        or g0.get("decision") != "allow"
        or not isinstance(g0.get("receipt_digest_sha256"), str)
        or not hmac.compare_digest(g0["receipt_digest_sha256"], expected_digest)
    ):
        errors.append(
            "FAIL_CLOSED: g0_decision ausente, negada ou divergente de receipt_digest_sha256"
        )
    else:
        checks_passed.append("g0_decision_allow")

    if errors:
        return _fail_verdict(errors, checks_passed, receipt_schema, receipt_digest)

    return {
        "schema": EXTERNAL_VERDICT_SCHEMA,
        "status": "PASS",
        "receipt_schema": receipt_schema,
        "receipt_digest_sha256": expected_digest,
        "checks_passed": checks_passed,
        "errors": [],
    }


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada '{key}'")
        obj[key] = value
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {token}")


def _loads_strict_json(raw_json: str) -> Any:
    """Decodifica JSON em modo estrito, rejeitando chaves duplicadas e constantes não-finitas."""
    return json.loads(
        raw_json,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )


def verify_receipt_json_text(raw_json: str) -> dict[str, Any]:
    """Analisa JSON bruto (rejeitando payload acima de MAX_RECEIPT_BYTES, chaves duplicadas, constantes não-finitas e surrogates isolados) e verifica o recibo V1/H5 em modo fail-closed."""
    if len(raw_json.encode("utf-8", errors="surrogatepass")) > MAX_RECEIPT_BYTES:
        return _fail_verdict(
            [
                f"FAIL_CLOSED: entrada excede o limite máximo de {MAX_RECEIPT_BYTES} bytes (MAX_RECEIPT_BYTES)"
            ],
            [],
        )
    try:
        _assert_no_lone_surrogates(raw_json)
        parsed = _loads_strict_json(raw_json)
        _assert_no_lone_surrogates(parsed)
    except (json.JSONDecodeError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        return _fail_verdict(
            [f"FAIL_CLOSED: JSON inválido na entrada do recibo: {detail}"],
            [],
        )
    return verify_receipt_dict(parsed)


def _build_valid_test_receipt(rail: str = "stripe") -> dict[str, Any]:
    now = 1_766_500_000
    candidate_act_digest = "a" * 64
    nonce_hex = "1" * 32
    if rail == "pix_automatico_med2":
        settlement: dict[str, Any] = {
            "psp_rail": "pix_automatico_med2",
            "provider_tx_id": "pix_auto_sim_0123456789abcdef0123",
            "pix_end_to_end_id": "E000000001234567890ABCDEF1234567",
            "med2_dispute_id": "med2_sim_0123456789abcdef",
            "amount_minor": 100,
            "currency": "BRL",
            "settled_at_unix": now,
            "simulated": True,
        }
        grandfathered = True
    else:
        settlement = {
            "psp_rail": "stripe",
            "provider_tx_id": "pi_sim_0123456789abcdef01234567",
            "amount_minor": 100,
            "currency": "BRL",
            "settled_at_unix": now,
            "simulated": True,
        }
        grandfathered = False

    v1_digest = compute_v1_log_digest(candidate_act_digest, nonce_hex, settlement, now)
    h5_digest = compute_h5_anchor_digest(v1_digest, nonce_hex, 11, 5)
    receipt: dict[str, Any] = {
        "schema": CHARGE_RECEIPT_V1_H5_SCHEMA,
        "receipt_id": "",
        "candidate_act_digest": candidate_act_digest,
        "single_use_nonce_hex": nonce_hex,
        "tenant_id": "org-acme-br",
        "psp_rail": rail,
        "amount_minor": 100,
        "currency": "BRL",
        "pricing_gate": {
            "schema": PRICING_GATE_DECISION_SCHEMA,
            "verdict": "allowed",
            "tenant_id": "org-acme-br",
            "plan_tier": "starter",
            "cohort_id": "cohort-founders-2026-br",
            "price_book_version": "pb-2026-v1",
            "currency": "BRL",
            "authorized_amount_minor": 100,
            "grandfathered": grandfathered,
            "evaluated_at_unix": now - 5,
        },
        "settlement": settlement,
        "fs_state": "consumed",
        "v1_log_digest": v1_digest,
        "h5_anchor_digest": h5_digest,
        "ring6": {
            "escalation_path": RING6_CANONICAL_ESCALATION_PATH,
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            "verdict": "admitted",
            "policy_epoch": 11,
            "safety_plane_epoch": 5,
        },
        "g0_decision": {"decision": "allow", "receipt_digest_sha256": ""},
        "issued_at_unix": now,
        "receipt_digest_sha256": "",
    }
    digest = compute_receipt_digest(receipt)
    receipt["receipt_id"] = digest
    receipt["receipt_digest_sha256"] = digest
    receipt["g0_decision"]["receipt_digest_sha256"] = digest
    return receipt


class TestVerifyChargeReceiptV1H5(unittest.TestCase):
    """Testes independentes (positivos e negativos fail-closed) do verificador V1/H5."""

    def test_accepts_valid_stripe_and_pix_med2_receipts(self) -> None:
        for rail in ("stripe", "pix_automatico_med2"):
            receipt = _build_valid_test_receipt(rail)
            verdict = verify_receipt_dict(receipt)
            self.assertEqual(verdict["status"], "PASS", f"rail={rail}: {verdict}")
            self.assertEqual(verdict["errors"], [])
            self.assertEqual(verdict["receipt_digest_sha256"], receipt["receipt_digest_sha256"])

    def test_rejects_tampered_amount_and_digests_fail_closed(self) -> None:
        tampered_amount = _build_valid_test_receipt("stripe")
        tampered_amount["amount_minor"] = 101
        verdict_amount = verify_receipt_dict(tampered_amount)
        self.assertEqual(verdict_amount["status"], "FAIL_CLOSED")
        self.assertTrue(verdict_amount["errors"])

        tampered_v1 = _build_valid_test_receipt("stripe")
        tampered_v1["v1_log_digest"] = "0" * 64
        verdict_v1 = verify_receipt_dict(tampered_v1)
        self.assertEqual(verdict_v1["status"], "FAIL_CLOSED")
        self.assertTrue(any("v1_log_digest" in err for err in verdict_v1["errors"]), verdict_v1)

        tampered_h5 = _build_valid_test_receipt("pix_automatico_med2")
        tampered_h5["h5_anchor_digest"] = "f" * 64
        verdict_h5 = verify_receipt_dict(tampered_h5)
        self.assertEqual(verdict_h5["status"], "FAIL_CLOSED")
        self.assertTrue(any("h5_anchor_digest" in err for err in verdict_h5["errors"]), verdict_h5)

    def test_rejects_denied_pricing_gate_and_invalid_schema(self) -> None:
        denied_pg = _build_valid_test_receipt("stripe")
        denied_pg["pricing_gate"]["verdict"] = "denied"
        denied_pg["pricing_gate"]["denial_reason"] = "plano divergente"
        verdict_pg = verify_receipt_dict(denied_pg)
        self.assertEqual(verdict_pg["status"], "FAIL_CLOSED")
        self.assertTrue(
            any("pricing_gate.verdict" in err for err in verdict_pg["errors"]),
            verdict_pg,
        )

        bad_schema = _build_valid_test_receipt("stripe")
        bad_schema["schema"] = "arkhe.charge-receipt.v1-h5"
        verdict_schema = verify_receipt_dict(bad_schema)
        self.assertEqual(verdict_schema["status"], "FAIL_CLOSED")

        bad_json = verify_receipt_json_text("{json_malformado")
        self.assertEqual(bad_json["status"], "FAIL_CLOSED")

        valid_json = json.dumps(_build_valid_test_receipt("stripe"), allow_nan=False)
        dup_key_json = '{"amount_minor": 999,' + valid_json[1:]
        verdict_dup = verify_receipt_json_text(dup_key_json)
        self.assertEqual(verdict_dup["status"], "FAIL_CLOSED")
        self.assertTrue(any("duplicada" in err for err in verdict_dup["errors"]), verdict_dup)

    def test_rejects_non_finite_json_constants_and_canonical_nan(self) -> None:
        valid_json = json.dumps(_build_valid_test_receipt("stripe"), allow_nan=False)
        for token in ("NaN", "Infinity", "-Infinity"):
            poisoned_json = valid_json.replace('"amount_minor": 100', f'"amount_minor": {token}', 1)
            self.assertNotEqual(poisoned_json, valid_json)
            verdict = verify_receipt_json_text(poisoned_json)
            self.assertEqual(verdict["status"], "FAIL_CLOSED", f"token={token}: {verdict}")
            self.assertEqual(
                verdict["checks_passed"],
                [],
                f"constante não-finita {token} deve falhar na fronteira sintática antes da verificação",
            )
            self.assertTrue(
                any(
                    f"non-finite JSON constant rejected: {token}" in err
                    for err in verdict["errors"]
                ),
                f"token={token}: {verdict}",
            )

        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                canonical_json_bytes({"x": non_finite})

    def test_loads_strict_json_contract(self) -> None:
        self.assertEqual(
            _loads_strict_json('{"a": 1, "b": [true, "ok"]}'), {"a": 1, "b": [True, "ok"]}
        )

        with self.assertRaises(ValueError) as dup_ctx:
            _loads_strict_json('{"a": 1, "a": 2}')
        self.assertIn("duplicada", str(dup_ctx.exception))

        with self.assertRaises(ValueError) as nested_dup_ctx:
            _loads_strict_json('{"outer": {"k": 1, "k": 2}}')
        self.assertIn("duplicada", str(nested_dup_ctx.exception))

        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError) as nf_ctx:
                _loads_strict_json(f'{{"x": {token}}}')
            self.assertIn(f"non-finite JSON constant rejected: {token}", str(nf_ctx.exception))

    def test_rejects_lone_utf16_surrogates_fail_closed(self) -> None:
        import contextlib
        import io
        from unittest import mock

        base_receipt = _build_valid_test_receipt("stripe")
        valid_json = json.dumps(base_receipt, allow_nan=False)
        provider_tx_id = base_receipt["settlement"]["provider_tx_id"]

        # 1. verify_receipt_json_text deve rejeitar escapes \ud800 / \udfff na fronteira sintática.
        for escape in (r"\ud800", r"\udfff"):
            poisoned_json = valid_json.replace(
                f'"provider_tx_id": "{provider_tx_id}"',
                f'"provider_tx_id": "{provider_tx_id}{escape}"',
                1,
            )
            self.assertNotEqual(poisoned_json, valid_json)
            verdict = verify_receipt_json_text(poisoned_json)
            self.assertEqual(verdict["schema"], EXTERNAL_VERDICT_SCHEMA)
            self.assertEqual(verdict["status"], "FAIL_CLOSED", f"escape={escape}: {verdict}")
            self.assertEqual(
                verdict["checks_passed"],
                [],
                f"surrogate isolado {escape} deve falhar na fronteira sintática antes da verificação",
            )
            self.assertTrue(
                any("surrogate" in err.lower() for err in verdict["errors"]),
                f"escape={escape}: {verdict}",
            )

        # Surrogate isolado direto na string de entrada ou em chave JSON também deve falhar fechado.
        direct_surrogate_verdict = verify_receipt_json_text(
            valid_json.replace(provider_tx_id, f"{provider_tx_id}\ud800", 1)
        )
        self.assertEqual(direct_surrogate_verdict["status"], "FAIL_CLOSED")
        self.assertEqual(direct_surrogate_verdict["checks_passed"], [])
        self.assertTrue(
            any("surrogate" in err.lower() for err in direct_surrogate_verdict["errors"]),
            direct_surrogate_verdict,
        )

        key_surrogate_json = '{"bad\\ud800key": 1, ' + valid_json[1:]
        key_verdict = verify_receipt_json_text(key_surrogate_json)
        self.assertEqual(key_verdict["status"], "FAIL_CLOSED")
        self.assertEqual(key_verdict["checks_passed"], [])
        self.assertTrue(
            any("surrogate" in err.lower() for err in key_verdict["errors"]),
            key_verdict,
        )

        # 2. verify_receipt_dict deve retornar FAIL_CLOSED sem lançar UnicodeEncodeError.
        dict_with_surrogate = _build_valid_test_receipt("stripe")
        dict_with_surrogate["settlement"]["provider_tx_id"] = f"{provider_tx_id}\ud800"
        dict_verdict = verify_receipt_dict(dict_with_surrogate)
        self.assertEqual(dict_verdict["schema"], EXTERNAL_VERDICT_SCHEMA)
        self.assertEqual(dict_verdict["status"], "FAIL_CLOSED")
        self.assertEqual(dict_verdict["checks_passed"], [])
        self.assertTrue(
            any("surrogate" in err.lower() for err in dict_verdict["errors"]),
            dict_verdict,
        )

        # Travessia iterativa não deve sofrer RecursionError em aninhamento profundo (>1000 níveis).
        deep: Any = "ok\ud800"
        for _ in range(1500):
            deep = [deep]
        deep_verdict = verify_receipt_dict({"nested": deep})
        self.assertEqual(deep_verdict["status"], "FAIL_CLOSED")
        self.assertEqual(deep_verdict["checks_passed"], [])
        self.assertTrue(
            any("surrogate" in err.lower() for err in deep_verdict["errors"]),
            deep_verdict,
        )

        # 3. canonical_json_bytes deve falhar com ValueError explícito (não UnicodeEncodeError).
        for bad_payload in ({"x": "\ud800"}, {"\udfff": "ok"}, ["a", ["\udc00"]]):
            with self.assertRaises(ValueError) as ctx:
                canonical_json_bytes(bad_payload)
            self.assertNotIsInstance(ctx.exception, UnicodeEncodeError)
            self.assertIn("surrogate", str(ctx.exception).lower())

        # Controle positivo: caractere suplementar válido (par surrogate decodificado) é aceito.
        decoded_pair = _loads_strict_json(r'{"emoji": "\ud83d\ude00"}')
        self.assertEqual(canonical_json_bytes(decoded_pair), '{"emoji":"😀"}'.encode())

        # 4. CLI main() deve emitir veredito JSON FAIL_CLOSED estruturado e retornar código 1.
        cli_payload = valid_json.replace(
            f'"provider_tx_id": "{provider_tx_id}"',
            f'"provider_tx_id": "{provider_tx_id}\\ud800"',
            1,
        )
        stdout_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO(cli_payload)),
            contextlib.redirect_stdout(stdout_buf),
        ):
            rc = main(["-"])
        self.assertEqual(rc, 1)
        cli_verdict = _loads_strict_json(stdout_buf.getvalue())
        self.assertEqual(cli_verdict["schema"], EXTERNAL_VERDICT_SCHEMA)
        self.assertEqual(cli_verdict["status"], "FAIL_CLOSED")
        self.assertEqual(cli_verdict["checks_passed"], [])
        self.assertTrue(
            any("surrogate" in err.lower() for err in cli_verdict["errors"]),
            cli_verdict,
        )

    def test_rejects_oversized_stdin_and_file_fail_closed(self) -> None:
        import contextlib
        import io
        import tempfile
        from unittest import mock

        valid_json = json.dumps(_build_valid_test_receipt("stripe"), allow_nan=False)
        valid_bytes = valid_json.encode("utf-8")
        self.assertLess(len(valid_bytes), MAX_RECEIPT_BYTES)

        # Controle positivo no teto exato MAX_RECEIPT_BYTES: recibo válido preenchido com espaços deve passar.
        at_limit_json = valid_json + (" " * (MAX_RECEIPT_BYTES - len(valid_bytes)))
        self.assertEqual(len(at_limit_json.encode("utf-8")), MAX_RECEIPT_BYTES)
        stdout_ok = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO(at_limit_json)),
            contextlib.redirect_stdout(stdout_ok),
        ):
            rc_ok = main(["-"])
        self.assertEqual(rc_ok, 0)
        verdict_ok = _loads_strict_json(stdout_ok.getvalue())
        self.assertEqual(verdict_ok["status"], "PASS")

        # Payload válido preenchido até MAX_RECEIPT_BYTES + 1 bytes: sem o teto seria PASS, com o teto deve ser FAIL_CLOSED.
        oversized_json = at_limit_json + " "
        self.assertEqual(len(oversized_json.encode("utf-8")), MAX_RECEIPT_BYTES + 1)

        # 1. Stdin texto (StringIO) acima do limite falha fechado com exit code 1.
        stdout_stdin_text = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO(oversized_json)),
            contextlib.redirect_stdout(stdout_stdin_text),
        ):
            rc_stdin_text = main(["-"])
        self.assertEqual(rc_stdin_text, 1)
        verdict_stdin_text = _loads_strict_json(stdout_stdin_text.getvalue())
        self.assertEqual(verdict_stdin_text["schema"], EXTERNAL_VERDICT_SCHEMA)
        self.assertEqual(verdict_stdin_text["status"], "FAIL_CLOSED")
        self.assertEqual(verdict_stdin_text["checks_passed"], [])
        self.assertTrue(
            any("MAX_RECEIPT_BYTES" in err for err in verdict_stdin_text["errors"]),
            verdict_stdin_text,
        )

        # 2. Stdin binário (TextIOWrapper sobre BytesIO) acima do limite falha fechado com exit code 1.
        stdout_stdin_bin = io.StringIO()
        binary_stdin = io.TextIOWrapper(
            io.BytesIO(oversized_json.encode("utf-8")), encoding="utf-8"
        )
        with (
            mock.patch.object(sys, "stdin", binary_stdin),
            contextlib.redirect_stdout(stdout_stdin_bin),
        ):
            rc_stdin_bin = main(["-"])
        self.assertEqual(rc_stdin_bin, 1)
        verdict_stdin_bin = _loads_strict_json(stdout_stdin_bin.getvalue())
        self.assertEqual(verdict_stdin_bin["schema"], EXTERNAL_VERDICT_SCHEMA)
        self.assertEqual(verdict_stdin_bin["status"], "FAIL_CLOSED")
        self.assertEqual(verdict_stdin_bin["checks_passed"], [])
        self.assertTrue(
            any("MAX_RECEIPT_BYTES" in err for err in verdict_stdin_bin["errors"]),
            verdict_stdin_bin,
        )

        # 3. Arquivo acima do limite falha fechado com exit code 1.
        with tempfile.TemporaryDirectory() as tmpdir:
            oversized_path = Path(tmpdir) / "oversized_receipt.json"
            oversized_path.write_bytes(oversized_json.encode("utf-8"))
            stdout_file = io.StringIO()
            with contextlib.redirect_stdout(stdout_file):
                rc_file = main([str(oversized_path)])
        self.assertEqual(rc_file, 1)
        verdict_file = _loads_strict_json(stdout_file.getvalue())
        self.assertEqual(verdict_file["schema"], EXTERNAL_VERDICT_SCHEMA)
        self.assertEqual(verdict_file["status"], "FAIL_CLOSED")
        self.assertEqual(verdict_file["checks_passed"], [])
        self.assertTrue(
            any("MAX_RECEIPT_BYTES" in err for err in verdict_file["errors"]),
            verdict_file,
        )


class ReceiptInputTooLargeError(ValueError):
    """Erro fail-closed quando a entrada do recibo excede MAX_RECEIPT_BYTES."""


def _read_bounded_bytes(stream: Any, max_bytes: int = MAX_RECEIPT_BYTES) -> bytes:
    """Lê no máximo `max_bytes + 1` bytes e falha fechado se o limite for excedido."""
    data = stream.read(max_bytes + 1)
    if isinstance(data, str):
        raw_bytes = data.encode("utf-8", errors="surrogatepass")
    else:
        raw_bytes = bytes(data)
    if len(raw_bytes) > max_bytes:
        raise ReceiptInputTooLargeError(
            f"entrada excede o limite máximo de {max_bytes} bytes (MAX_RECEIPT_BYTES)"
        )
    return raw_bytes


def _read_bounded_receipt_input(receipt_path: str, max_bytes: int = MAX_RECEIPT_BYTES) -> str:
    """Lê recibo via stdin ('-') ou arquivo respeitando estritamente `max_bytes`."""
    if receipt_path == "-":
        stream = getattr(sys.stdin, "buffer", None)
        if stream is not None:
            return _read_bounded_bytes(stream, max_bytes).decode("utf-8")
        text = sys.stdin.read(max_bytes + 1)
        if len(text.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise ReceiptInputTooLargeError(
                f"entrada excede o limite máximo de {max_bytes} bytes (MAX_RECEIPT_BYTES)"
            )
        return text
    path = Path(receipt_path)
    with path.open("rb") as handle:
        return _read_bounded_bytes(handle, max_bytes).decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Verificador externo independente de recibos V1/H5 ("Cobrar R$ 1,00").'
    )
    parser.add_argument(
        "receipt_path",
        nargs="?",
        default="-",
        help="Caminho para o JSON do recibo V1/H5 ou '-' para leitura via stdin.",
    )
    args = parser.parse_args(argv)

    try:
        if args.receipt_path != "-":
            path = Path(args.receipt_path)
            if not path.is_file():
                verdict = _fail_verdict(
                    [f"FAIL_CLOSED: arquivo de recibo não encontrado: {path}"],
                    [],
                )
                print(json.dumps(verdict, ensure_ascii=False, sort_keys=True, allow_nan=False))
                return 1
        raw = _read_bounded_receipt_input(args.receipt_path)
    except (OSError, UnicodeDecodeError, ReceiptInputTooLargeError) as exc:
        verdict = _fail_verdict(
            [f"FAIL_CLOSED: falha ao ler entrada '{args.receipt_path}': {exc}"],
            [],
        )
        print(json.dumps(verdict, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return 1

    verdict = verify_receipt_json_text(raw)
    print(json.dumps(verdict, ensure_ascii=False, sort_keys=True, allow_nan=False))
    return 0 if verdict["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
