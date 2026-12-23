#!/usr/bin/env python3
"""Verificador externo independente de recibos V1/H5 (`arkhe-charge-receipt-v1-h5/v1`).

Executa validação estrutural, semântica e criptográfica *fail-closed* apenas com a
biblioteca padrão do Python, sem importar `arkhe-platform` ou qualquer crate emissora.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

VERIFIER_RESULT_SCHEMA = "arkhe-charge-receipt-v1-h5-verifier-result/v1"
CHARGE_RECEIPT_V1_H5_SCHEMA = "arkhe-charge-receipt-v1-h5/v1"
RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]"
V1_H5_RECONCILIATION_ROUTE = "FS -> R6 -> H5 + L5 + V1"

DOMAIN_V1_LOG = b"ARKHE:CHARGE:V1_LOG:v1\x00"
DOMAIN_H5_ANCHOR = b"ARKHE:CHARGE:H5_ANCHOR:v1\x00"
DOMAIN_RECEIPT_V1_H5 = b"ARKHE:CHARGE:RECEIPT_V1_H5:v1\x00"

ALLOWED_PSP_RAILS = frozenset({"stripe", "pix_automatico_med2"})

RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "schema",
        "receipt_id",
        "candidate_act_digest",
        "single_use_nonce_hex",
        "tenant_id",
        "psp_rail",
        "amount_minor",
        "currency",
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
SETTLEMENT_OPTIONAL_KEYS = frozenset({"pix_end_to_end_id", "med2_dispute_id"})
SETTLEMENT_ALLOWED_KEYS = SETTLEMENT_REQUIRED_KEYS | SETTLEMENT_OPTIONAL_KEYS

RING6_REQUIRED_KEYS = frozenset(
    {
        "escalation_path",
        "reconciliation_route",
        "verdict",
        "policy_epoch",
        "safety_plane_epoch",
    }
)

G0_ALLOW_REQUIRED_KEYS = frozenset({"decision", "receipt_digest_sha256"})


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex_lower(value: Any, expected_len: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == expected_len
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _is_valid_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and all(("a" <= ch <= "z") or ("0" <= ch <= "9") or ch == "-" for ch in value)
    )


def _is_valid_currency(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 3 and all("A" <= ch <= "Z" for ch in value)


def _is_valid_pix_e2e_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 32
        and value.startswith("E")
        and value.isascii()
        and value.isalnum()
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada '{key}'")
        obj[key] = value
    return obj


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _sha256_domain_hex(domain: bytes, payload: Any) -> str:
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(_canonical_json_bytes(payload))
    return hasher.hexdigest()


def _fail_result(errors: list[str]) -> dict[str, Any]:
    prefixed = [err if err.startswith("FAIL_CLOSED:") else f"FAIL_CLOSED: {err}" for err in errors]
    return {
        "schema": VERIFIER_RESULT_SCHEMA,
        "receipt_schema": CHARGE_RECEIPT_V1_H5_SCHEMA,
        "ok": False,
        "verdict": "FAIL_CLOSED",
        "receipt_id": None,
        "receipt_digest_sha256": None,
        "v1_log_digest": None,
        "h5_anchor_digest": None,
        "errors": prefixed,
    }


def _check_exact_keys(
    obj: dict[str, Any],
    required: frozenset[str],
    allowed: frozenset[str],
    context: str,
    errors: list[str],
) -> None:
    keys = set(obj.keys())
    missing = sorted(required - keys)
    extra = sorted(keys - allowed)
    if missing:
        errors.append(f"campos obrigatórios ausentes em {context}: {', '.join(missing)}")
    if extra:
        errors.append(f"campos desconhecidos proibidos em {context}: {', '.join(extra)}")


def _validate_settlement(
    settlement: Any,
    receipt_rail: Any,
    receipt_amount: Any,
    receipt_currency: Any,
    errors: list[str],
) -> dict[str, Any] | None:
    if not isinstance(settlement, dict):
        errors.append("settlement deve ser um objeto JSON")
        return None

    _check_exact_keys(
        settlement,
        SETTLEMENT_REQUIRED_KEYS,
        SETTLEMENT_ALLOWED_KEYS,
        "settlement",
        errors,
    )
    if errors:
        return None

    if settlement["psp_rail"] not in ALLOWED_PSP_RAILS:
        errors.append(f"settlement.psp_rail inválido '{settlement['psp_rail']}'")
    elif settlement["psp_rail"] != receipt_rail:
        errors.append(f"settlement.psp_rail '{settlement['psp_rail']}' diverge de '{receipt_rail}'")

    provider_tx_id = settlement["provider_tx_id"]
    if not isinstance(provider_tx_id, str) or not provider_tx_id.strip():
        errors.append("settlement.provider_tx_id deve ser texto não vazio")

    if not _is_strict_int(settlement["amount_minor"]) or settlement["amount_minor"] <= 0:
        errors.append("settlement.amount_minor deve ser inteiro estritamente positivo")
    elif settlement["amount_minor"] != receipt_amount:
        errors.append(
            f"settlement.amount_minor ({settlement['amount_minor']}) diverge de amount_minor ({receipt_amount})"
        )

    if not _is_valid_currency(settlement["currency"]):
        errors.append("settlement.currency inválido (exigido ISO-4217 maiúsculo)")
    elif settlement["currency"] != receipt_currency:
        errors.append(
            f"settlement.currency '{settlement['currency']}' diverge de '{receipt_currency}'"
        )

    if not _is_strict_int(settlement["settled_at_unix"]) or settlement["settled_at_unix"] < 0:
        errors.append("settlement.settled_at_unix deve ser inteiro >= 0")

    if not isinstance(settlement["simulated"], bool):
        errors.append("settlement.simulated deve ser booleano")

    for opt_key in ("pix_end_to_end_id", "med2_dispute_id"):
        if opt_key in settlement and not isinstance(settlement[opt_key], str):
            errors.append(f"settlement.{opt_key} quando presente deve ser string")

    if receipt_rail == "pix_automatico_med2":
        if receipt_currency != "BRL":
            errors.append("Pix Automático / MED 2.0 exige moeda BRL")
        e2e = settlement.get("pix_end_to_end_id")
        if not _is_valid_pix_e2e_id(e2e):
            errors.append(
                "settlement.pix_end_to_end_id obrigatório no formato BCB de 32 caracteres iniciando em 'E'"
            )
        med2_id = settlement.get("med2_dispute_id")
        if not isinstance(med2_id, str) or not med2_id.strip():
            errors.append(
                "settlement.med2_dispute_id obrigatório e não vazio para Pix Automático / MED 2.0"
            )

    if errors:
        return None

    canonical: dict[str, Any] = {
        "amount_minor": settlement["amount_minor"],
        "currency": settlement["currency"],
        "provider_tx_id": settlement["provider_tx_id"],
        "psp_rail": settlement["psp_rail"],
        "settled_at_unix": settlement["settled_at_unix"],
        "simulated": settlement["simulated"],
    }
    if "pix_end_to_end_id" in settlement:
        canonical["pix_end_to_end_id"] = settlement["pix_end_to_end_id"]
    if "med2_dispute_id" in settlement:
        canonical["med2_dispute_id"] = settlement["med2_dispute_id"]
    return canonical


def _validate_ring6(ring6: Any, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(ring6, dict):
        errors.append("ring6 deve ser um objeto JSON")
        return None

    _check_exact_keys(ring6, RING6_REQUIRED_KEYS, RING6_REQUIRED_KEYS, "ring6", errors)
    if errors:
        return None

    if ring6["verdict"] != "admitted":
        errors.append(f"ring6.verdict deve ser 'admitted' (recebido '{ring6['verdict']}')")
    if ring6["escalation_path"] != RING6_CANONICAL_ESCALATION_PATH:
        errors.append("ring6.escalation_path diverge do caminho canônico Ring 6")
    if ring6["reconciliation_route"] != V1_H5_RECONCILIATION_ROUTE:
        errors.append("ring6.reconciliation_route diverge da rota canônica V1/H5")
    if not _is_strict_int(ring6["policy_epoch"]) or ring6["policy_epoch"] < 1:
        errors.append("ring6.policy_epoch deve ser inteiro >= 1")
    if not _is_strict_int(ring6["safety_plane_epoch"]) or ring6["safety_plane_epoch"] < 1:
        errors.append("ring6.safety_plane_epoch deve ser inteiro >= 1")

    if errors:
        return None

    return {
        "escalation_path": ring6["escalation_path"],
        "policy_epoch": ring6["policy_epoch"],
        "reconciliation_route": ring6["reconciliation_route"],
        "safety_plane_epoch": ring6["safety_plane_epoch"],
        "verdict": ring6["verdict"],
    }


def verify_receipt_dict(receipt: Any) -> dict[str, Any]:
    """Valida um dicionário JSON contra o contrato canônico `arkhe-charge-receipt-v1-h5/v1`."""
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return _fail_result(["raiz do recibo deve ser um objeto JSON"])

    _check_exact_keys(
        receipt,
        RECEIPT_REQUIRED_KEYS,
        RECEIPT_REQUIRED_KEYS,
        "recibo",
        errors,
    )
    if errors:
        return _fail_result(errors)

    if receipt["schema"] != CHARGE_RECEIPT_V1_H5_SCHEMA:
        errors.append(
            f"schema de recibo desconhecido '{receipt['schema']}' (esperado '{CHARGE_RECEIPT_V1_H5_SCHEMA}')"
        )
    if not _is_hex_lower(receipt["receipt_id"], 64):
        errors.append("receipt_id deve ter 64 caracteres hexadecimais minúsculos")
    if not _is_hex_lower(receipt["candidate_act_digest"], 64):
        errors.append("candidate_act_digest deve ter 64 caracteres hexadecimais minúsculos")
    if not _is_hex_lower(receipt["single_use_nonce_hex"], 32):
        errors.append("single_use_nonce_hex deve ter 32 caracteres hexadecimais minúsculos")
    if not _is_valid_id(receipt["tenant_id"]):
        errors.append("tenant_id fora dos limites válidos")
    if receipt["psp_rail"] not in ALLOWED_PSP_RAILS:
        errors.append(f"psp_rail inválido '{receipt['psp_rail']}'")
    if not _is_strict_int(receipt["amount_minor"]) or receipt["amount_minor"] <= 0:
        errors.append("amount_minor deve ser inteiro estritamente positivo")
    if not _is_valid_currency(receipt["currency"]):
        errors.append("currency inválido (exigido ISO-4217 maiúsculo)")
    if receipt["fs_state"] != "consumed":
        errors.append(
            f"recibo V1/H5 admitido exige fs_state == 'consumed' (recebido '{receipt['fs_state']}')"
        )
    if not _is_hex_lower(receipt["v1_log_digest"], 64):
        errors.append("v1_log_digest deve ter 64 caracteres hexadecimais minúsculos")
    if not _is_hex_lower(receipt["h5_anchor_digest"], 64):
        errors.append("h5_anchor_digest deve ter 64 caracteres hexadecimais minúsculos")
    if not _is_strict_int(receipt["issued_at_unix"]) or receipt["issued_at_unix"] < 0:
        errors.append("issued_at_unix deve ser inteiro >= 0")
    if not _is_hex_lower(receipt["receipt_digest_sha256"], 64):
        errors.append("receipt_digest_sha256 deve ter 64 caracteres hexadecimais minúsculos")

    if errors:
        return _fail_result(errors)

    canonical_settlement = _validate_settlement(
        receipt["settlement"],
        receipt["psp_rail"],
        receipt["amount_minor"],
        receipt["currency"],
        errors,
    )
    canonical_ring6 = _validate_ring6(receipt["ring6"], errors)

    g0 = receipt["g0_decision"]
    if not isinstance(g0, dict):
        errors.append("g0_decision deve ser um objeto JSON")
    else:
        _check_exact_keys(
            g0,
            G0_ALLOW_REQUIRED_KEYS,
            G0_ALLOW_REQUIRED_KEYS,
            "g0_decision",
            errors,
        )
        if not errors:
            if g0["decision"] != "allow":
                errors.append(
                    f"g0_decision.decision deve ser 'allow' (recebido '{g0['decision']}')"
                )
            if not _is_hex_lower(g0["receipt_digest_sha256"], 64):
                errors.append(
                    "g0_decision.receipt_digest_sha256 deve ter 64 caracteres hexadecimais minúsculos"
                )

    if errors or canonical_settlement is None or canonical_ring6 is None:
        return _fail_result(errors)

    expected_v1 = _sha256_domain_hex(
        DOMAIN_V1_LOG,
        {
            "candidate_act_digest": receipt["candidate_act_digest"],
            "issued_at_unix": receipt["issued_at_unix"],
            "settlement": canonical_settlement,
            "single_use_nonce_hex": receipt["single_use_nonce_hex"],
        },
    )
    if receipt["v1_log_digest"] != expected_v1:
        errors.append(
            f"v1_log_digest divergente (esperado {expected_v1}, recebido {receipt['v1_log_digest']})"
        )

    expected_h5 = _sha256_domain_hex(
        DOMAIN_H5_ANCHOR,
        {
            "fs_state": "consumed",
            "policy_epoch": canonical_ring6["policy_epoch"],
            "reconciliation_route": V1_H5_RECONCILIATION_ROUTE,
            "safety_plane_epoch": canonical_ring6["safety_plane_epoch"],
            "single_use_nonce_hex": receipt["single_use_nonce_hex"],
            "v1_log_digest": receipt["v1_log_digest"],
        },
    )
    if receipt["h5_anchor_digest"] != expected_h5:
        errors.append(
            f"h5_anchor_digest divergente (esperado {expected_h5}, recebido {receipt['h5_anchor_digest']})"
        )

    expected_receipt_digest = _sha256_domain_hex(
        DOMAIN_RECEIPT_V1_H5,
        {
            "amount_minor": receipt["amount_minor"],
            "candidate_act_digest": receipt["candidate_act_digest"],
            "currency": receipt["currency"],
            "fs_state": receipt["fs_state"],
            "h5_anchor_digest": receipt["h5_anchor_digest"],
            "issued_at_unix": receipt["issued_at_unix"],
            "psp_rail": receipt["psp_rail"],
            "ring6": canonical_ring6,
            "schema": receipt["schema"],
            "settlement": canonical_settlement,
            "single_use_nonce_hex": receipt["single_use_nonce_hex"],
            "tenant_id": receipt["tenant_id"],
            "v1_log_digest": receipt["v1_log_digest"],
        },
    )
    if receipt["receipt_digest_sha256"] != expected_receipt_digest:
        errors.append(
            f"receipt_digest_sha256 divergente (esperado {expected_receipt_digest}, recebido {receipt['receipt_digest_sha256']})"
        )
    if receipt["receipt_id"] != expected_receipt_digest:
        errors.append(
            f"receipt_id divergente do receipt_digest_sha256 calculado ({expected_receipt_digest})"
        )
    if g0["receipt_digest_sha256"] != expected_receipt_digest:
        errors.append(
            "g0_decision.receipt_digest_sha256 diverge do receipt_digest_sha256 calculado"
        )

    if errors:
        return _fail_result(errors)

    return {
        "schema": VERIFIER_RESULT_SCHEMA,
        "receipt_schema": CHARGE_RECEIPT_V1_H5_SCHEMA,
        "ok": True,
        "verdict": "VALID",
        "receipt_id": receipt["receipt_id"],
        "receipt_digest_sha256": expected_receipt_digest,
        "v1_log_digest": expected_v1,
        "h5_anchor_digest": expected_h5,
        "errors": [],
    }


def verify_receipt_json(raw_text: str) -> dict[str, Any]:
    """Analisa JSON bruto com rejeição de chaves duplicadas e verifica o recibo V1/H5."""
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as exc:
        return _fail_result([f"JSON inválido: {exc}"])
    return verify_receipt_dict(parsed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica offline e de forma independente um recibo V1/H5 "
            "no esquema canônico 'arkhe-charge-receipt-v1-h5/v1'."
        )
    )
    parser.add_argument(
        "receipt_path",
        help="Caminho do arquivo JSON do recibo ou '-' para leitura via stdin.",
    )
    args = parser.parse_args(argv)

    try:
        if args.receipt_path == "-":
            raw_text = sys.stdin.read()
        else:
            raw_text = Path(args.receipt_path).read_text(encoding="utf-8")
    except OSError as exc:
        result = _fail_result([f"falha ao ler entrada '{args.receipt_path}': {exc}"])
        print(json.dumps(result, ensure_ascii=False))
        return 1
    except UnicodeDecodeError as exc:
        result = _fail_result([f"codificação UTF-8 inválida: {exc}"])
        print(json.dumps(result, ensure_ascii=False))
        return 1

    result = verify_receipt_json(raw_text)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
