#!/usr/bin/env python3
"""Verificador fail-closed do catálogo de `rule_id` e auditoria diferencial `arkhe-fpv-gate`.

Garante continuamente:
1. Conformidade estrita de `schemas/flight-config/fpv-gate-parity-vectors.v1.json` com o schema
   fechado Draft 2020-12 `fpv-gate-parity-vectors.v1.schema.json`.
2. Fechamento do catálogo `canonical_rule_ids` e `canonical_error_codes`: nenhum vetor pode
   referenciar `rule_id` ou código de erro fora do conjunto fechado declarado.
3. Auditoria diferencial opcional (ou obrigatória via `--require-differential`) quando o
   checkout irmão de `rafael-arkhe/arkhe-os` e/ou o binário `arkhe-fpv-gate` estiver disponível,
   falhando fechado em qualquer divergência de conjunto de `rule_id`, veredito ou código de erro.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas" / "flight-config"
PARITY_VECTORS_PATH = SCHEMAS_DIR / "fpv-gate-parity-vectors.v1.json"
PARITY_VECTORS_SCHEMA_PATH = SCHEMAS_DIR / "fpv-gate-parity-vectors.v1.schema.json"

_RUST_RULE_ID_RE = re.compile(r'rule_id:\s*"([A-Z0-9_]+)"\.to_string\(\)')


class ParityVerificationError(ValueError):
    """Erro fail-closed disparado ao detectar drift de catálogo, schema ou paridade diferencial."""


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ParityVerificationError(f"FAIL_CLOSED: arquivo obrigatório ausente: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ParityVerificationError(f"FAIL_CLOSED: UTF-8 inválido em {path}: {exc}") from exc
    try:
        return loads_strict_json_object(raw_text, context=str(path))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ParityVerificationError(f"FAIL_CLOSED: JSON inválido em {path}: {exc}") from exc


def _parse_gate_stdout_json(raw_stdout: str, context: str) -> dict[str, Any]:
    try:
        return loads_strict_json_object(raw_stdout, context=context)
    except (ValueError, json.JSONDecodeError) as exc:
        raise ParityVerificationError(
            f"FAIL_CLOSED: saída JSON estrita inválida de `arkhe-fpv-gate` ({context}): {exc}"
        ) from exc


def validate_parity_vectors_document(
    vectors_doc: dict[str, Any],
    schema_doc: dict[str, Any],
) -> list[str]:
    """Valida documento de vetores de paridade contra schema fechado e catálogo `canonical_rule_ids`."""
    from jsonschema import Draft202012Validator

    errors: list[str] = []

    validator = Draft202012Validator(schema_doc)
    for err in sorted(validator.iter_errors(vectors_doc), key=lambda e: (list(e.path), e.message)):
        loc = ".".join(str(part) for part in err.path) or "$"
        errors.append(f"schema:{loc}: {err.message}")

    schema_rule_enum = schema_doc.get("$defs", {}).get("canonical_rule_id", {}).get("enum", [])
    schema_error_enum = schema_doc.get("$defs", {}).get("canonical_error_code", {}).get("enum", [])

    canonical_rules = vectors_doc.get("canonical_rule_ids")
    if not isinstance(canonical_rules, list) or not all(
        isinstance(item, str) for item in canonical_rules
    ):
        errors.append("catalog: canonical_rule_ids deve ser lista de strings não vazia.")
        rule_set: set[str] = set()
    else:
        rule_set = set(canonical_rules)
        if len(rule_set) != len(canonical_rules):
            errors.append("catalog: canonical_rule_ids contém entradas duplicadas.")
        if canonical_rules != sorted(canonical_rules):
            errors.append("catalog: canonical_rule_ids deve estar ordenado lexicograficamente.")
        if set(schema_rule_enum) != rule_set:
            errors.append(
                "catalog: divergência entre canonical_rule_ids e enum do schema fechado "
                f"(somente no json={sorted(rule_set - set(schema_rule_enum))}, "
                f"somente no schema={sorted(set(schema_rule_enum) - rule_set)})."
            )

    canonical_errors = vectors_doc.get("canonical_error_codes")
    if not isinstance(canonical_errors, list) or not all(
        isinstance(item, str) for item in canonical_errors
    ):
        errors.append("catalog: canonical_error_codes deve ser lista de strings não vazia.")
        error_set: set[str] = set()
    else:
        error_set = set(canonical_errors)
        if len(error_set) != len(canonical_errors):
            errors.append("catalog: canonical_error_codes contém entradas duplicadas.")
        if canonical_errors != sorted(canonical_errors):
            errors.append("catalog: canonical_error_codes deve estar ordenado lexicograficamente.")
        if set(schema_error_enum) != error_set:
            errors.append(
                "catalog: divergência entre canonical_error_codes e enum do schema fechado."
            )

    for section in ("diff_all_vectors", "radio_profile_vectors", "bundle_vectors"):
        entries = vectors_doc.get(section)
        if not isinstance(entries, list):
            continue
        seen_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            vec_id = str(entry.get("id", "<sem-id>"))
            if vec_id in seen_ids:
                errors.append(f"catalog:{section}: id de vetor duplicado `{vec_id}`.")
            seen_ids.add(vec_id)

            rule_id = entry.get("arkhe_fpv_gate_rule")
            if rule_id is not None and rule_id not in rule_set:
                errors.append(
                    f"catalog:{section}[{vec_id}]: arkhe_fpv_gate_rule desconhecido "
                    f"`{rule_id}` fora de canonical_rule_ids."
                )

            err_code = entry.get("arkhe_fpv_gate_error")
            if err_code is not None and err_code not in error_set:
                errors.append(
                    f"catalog:{section}[{vec_id}]: arkhe_fpv_gate_error desconhecido "
                    f"`{err_code}` fora de canonical_error_codes."
                )

    return errors


def extract_rust_rule_ids(betaflight_elrs_rs: Path) -> set[str]:
    """Extrai o conjunto canônico de `rule_id` emitidos por `betaflight_elrs.rs` em `arkhe-os`."""
    if not betaflight_elrs_rs.is_file():
        raise ParityVerificationError(
            f"FAIL_CLOSED: arquivo-fonte Rust não encontrado: {betaflight_elrs_rs}"
        )
    content = betaflight_elrs_rs.read_text(encoding="utf-8")
    found = set(_RUST_RULE_ID_RE.findall(content))
    if not found:
        raise ParityVerificationError(
            f"FAIL_CLOSED: nenhum `rule_id` encontrado em {betaflight_elrs_rs}."
        )
    return found


def verify_source_rule_catalog_sync(
    vectors_doc: dict[str, Any],
    arkhe_os_dir: Path,
) -> list[str]:
    """Verifica sincronia exata entre `canonical_rule_ids` e `betaflight_elrs.rs` em `arkhe-os`."""
    source_rel = vectors_doc["canonical_authority"]["source_file"]
    rust_source = arkhe_os_dir / source_rel
    rust_rules = extract_rust_rule_ids(rust_source)
    declared_rules = set(vectors_doc["canonical_rule_ids"])
    errors: list[str] = []
    missing_in_chain = sorted(rust_rules - declared_rules)
    extra_in_chain = sorted(declared_rules - rust_rules)
    if missing_in_chain:
        errors.append(
            "differential:rule_catalog: regras presentes em arkhe-os mas ausentes em "
            f"canonical_rule_ids: {missing_in_chain}"
        )
    if extra_in_chain:
        errors.append(
            "differential:rule_catalog: regras declaradas em canonical_rule_ids mas inexistentes "
            f"em arkhe-os: {extra_in_chain}"
        )
    return errors


def _default_valid_elrs_profile() -> dict[str, Any]:
    return {
        "internal_rf": "CRSF",
        "channel_order": "AETR",
        "tx_version": "3.4.3",
        "rx_version": "3.3.2",
        "binding_phrase_configured": True,
        "packet_rate_hz": 250,
        "aux1_in_all_packets": True,
    }


def _invoke_arkhe_fpv_gate(
    binary: Path,
    diff_path: Path,
    radio_path: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            str(binary),
            "audit-flight",
            "--diff",
            str(diff_path),
            "--radio",
            str(radio_path),
            "--props-off-failsafe-verified",
            "true",
            "--no-dshot-bidir-support",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def run_differential_binary_audit(
    vectors_doc: dict[str, Any],
    arkhe_fpv_gate_bin: Path,
) -> list[str]:
    """Executa auditoria diferencial real contra o binário `arkhe-fpv-gate`."""
    if not arkhe_fpv_gate_bin.is_file():
        raise ParityVerificationError(
            f"FAIL_CLOSED: binário `arkhe-fpv-gate` não encontrado: {arkhe_fpv_gate_bin}"
        )

    errors: list[str] = []
    base_diff = vectors_doc["base_valid_diff_all"]

    with tempfile.TemporaryDirectory(prefix="arkhe_fpv_diff_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        base_diff_path = tmp_dir / "base_diff.txt"
        base_diff_path.write_text(base_diff, encoding="utf-8")

        base_radio_path = tmp_dir / "base_radio.json"
        base_radio_path.write_text(
            json.dumps(_default_valid_elrs_profile(), indent=2, allow_nan=False),
            encoding="utf-8",
        )

        for vec in vectors_doc["diff_all_vectors"]:
            vec_id = vec["id"]
            raw_diff = base_diff
            if "remove_lines" in vec:
                to_remove = {line.strip() for line in vec["remove_lines"]}
                lines = raw_diff.splitlines()
                filtered = [line for line in lines if line.strip() not in to_remove]
                if len(filtered) == len(lines):
                    errors.append(
                        f"differential:diff_all[{vec_id}]: remove_lines não removeu nenhuma linha "
                        f"de base_valid_diff_all: {vec['remove_lines']}"
                    )
                    continue
                raw_diff = "\n".join(filtered) + "\n"
            if "prefix" in vec:
                raw_diff = vec["prefix"] + raw_diff
            if "append_lines" in vec:
                raw_diff = raw_diff.rstrip("\n") + "\n" + "\n".join(vec["append_lines"]) + "\n"

            diff_path = tmp_dir / f"{vec_id}.txt"
            diff_path.write_text(raw_diff, encoding="utf-8")

            proc = _invoke_arkhe_fpv_gate(arkhe_fpv_gate_bin, diff_path, base_radio_path)
            expected = vec["expected"]
            expected_rule = vec.get("arkhe_fpv_gate_rule")
            expected_error = vec.get("arkhe_fpv_gate_error")

            if expected == "valid":
                if proc.returncode != 0:
                    errors.append(
                        f"differential:diff_all[{vec_id}]: esperado rc=0 (valid), "
                        f"obtido rc={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
                    )
                    continue
                payload = _parse_gate_stdout_json(proc.stdout, context=f"diff_all[{vec_id}]")
                if not payload.get("passed") or payload.get("failed_rule_ids"):
                    errors.append(
                        f"differential:diff_all[{vec_id}]: arkhe-fpv-gate reprovou vetor válido: "
                        f"failed_rule_ids={payload.get('failed_rule_ids')}"
                    )
            elif expected_error is not None:
                if proc.returncode != 1:
                    errors.append(
                        f"differential:diff_all[{vec_id}]: esperado rc=1 ({expected_error}), "
                        f"obtido rc={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
                    )
                elif f"[{expected_error}]" not in proc.stderr:
                    errors.append(
                        f"differential:diff_all[{vec_id}]: esperado código [{expected_error}] "
                        f"em stderr, obtido: {proc.stderr!r}"
                    )
            elif expected_rule is not None:
                if proc.returncode != 2:
                    errors.append(
                        f"differential:diff_all[{vec_id}]: esperado rc=2 (regra {expected_rule}), "
                        f"obtido rc={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
                    )
                    continue
                payload = _parse_gate_stdout_json(proc.stdout, context=f"diff_all[{vec_id}]")
                failed_rules = payload.get("failed_rule_ids", [])
                if payload.get("passed") is not False or expected_rule not in failed_rules:
                    errors.append(
                        f"differential:diff_all[{vec_id}]: esperado rule_id `{expected_rule}` em "
                        f"failed_rule_ids, obtido {failed_rules}"
                    )
            else:
                errors.append(
                    f"differential:diff_all[{vec_id}]: vetor não-válido sem `arkhe_fpv_gate_rule` "
                    "nem `arkhe_fpv_gate_error`."
                )

        for vec in vectors_doc["radio_profile_vectors"]:
            vec_id = vec["id"]
            radio_payload = _default_valid_elrs_profile()
            radio_payload["tx_version"] = vec["elrs_tx_version"]
            radio_payload["rx_version"] = vec["elrs_rx_version"]

            radio_path = tmp_dir / f"{vec_id}.json"
            radio_path.write_text(
                json.dumps(radio_payload, indent=2, allow_nan=False), encoding="utf-8"
            )

            proc = _invoke_arkhe_fpv_gate(arkhe_fpv_gate_bin, base_diff_path, radio_path)
            expected = vec["expected"]
            expected_rule = vec.get("arkhe_fpv_gate_rule")

            if expected == "valid":
                if proc.returncode != 0:
                    errors.append(
                        f"differential:radio[{vec_id}]: esperado rc=0 (valid), "
                        f"obtido rc={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
                    )
                    continue
                payload = _parse_gate_stdout_json(proc.stdout, context=f"radio[{vec_id}]")
                if not payload.get("passed") or payload.get("failed_rule_ids"):
                    errors.append(
                        f"differential:radio[{vec_id}]: arkhe-fpv-gate reprovou rádio válido: "
                        f"failed_rule_ids={payload.get('failed_rule_ids')}"
                    )
            else:
                if proc.returncode != 2:
                    errors.append(
                        f"differential:radio[{vec_id}]: esperado rc=2 (regra {expected_rule}), "
                        f"obtido rc={proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}"
                    )
                    continue
                payload = _parse_gate_stdout_json(proc.stdout, context=f"radio[{vec_id}]")
                failed_rules = payload.get("failed_rule_ids", [])
                if payload.get("passed") is not False or expected_rule not in failed_rules:
                    errors.append(
                        f"differential:radio[{vec_id}]: esperado rule_id `{expected_rule}` em "
                        f"failed_rule_ids, obtido {failed_rules}"
                    )

    return errors


def _discover_arkhe_os_dir(cli_value: Path | None) -> Path | None:
    if cli_value is not None:
        return cli_value
    env_dir = os.environ.get("ARKHE_OS_DIR")
    if env_dir:
        return Path(env_dir)
    sibling = REPO_ROOT.parent / "arkhe-os"
    if (sibling / "crates" / "arkhe-fpv-gate" / "src" / "betaflight_elrs.rs").is_file():
        return sibling
    return None


def _discover_binary(cli_value: Path | None, arkhe_os_dir: Path | None) -> Path | None:
    if cli_value is not None:
        return cli_value
    env_bin = os.environ.get("ARKHE_FPV_GATE_BIN")
    if env_bin:
        return Path(env_bin)
    if arkhe_os_dir is not None:
        for profile in ("release", "debug"):
            candidate = arkhe_os_dir / "target" / profile / "arkhe-fpv-gate"
            if candidate.is_file():
                return candidate
    return None


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Valida o catálogo fechado de `rule_id` em fpv-gate-parity-vectors.v1.json e "
            "executa auditoria diferencial fail-closed quando arkhe-os/arkhe-fpv-gate está disponível."
        )
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=PARITY_VECTORS_PATH,
        help="Caminho do arquivo fpv-gate-parity-vectors.v1.json.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=PARITY_VECTORS_SCHEMA_PATH,
        help="Caminho do JSON Schema fechado fpv-gate-parity-vectors.v1.schema.json.",
    )
    parser.add_argument(
        "--arkhe-os-dir",
        type=Path,
        default=None,
        help="Checkout local de rafael-arkhe/arkhe-os para checagem diferencial de código-fonte.",
    )
    parser.add_argument(
        "--arkhe-fpv-gate-bin",
        type=Path,
        default=None,
        help="Binário compilado `arkhe-fpv-gate` para auditoria diferencial executável.",
    )
    parser.add_argument(
        "--require-differential",
        action="store_true",
        help="Falha fechado se nem `arkhe-os` nem o binário `arkhe-fpv-gate` estiverem disponíveis.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    try:
        vectors_doc = _load_json(args.vectors)
        schema_doc = _load_json(args.schema)
    except ParityVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    errors = validate_parity_vectors_document(vectors_doc, schema_doc)

    arkhe_os_dir = _discover_arkhe_os_dir(args.arkhe_os_dir)
    binary_path = _discover_binary(args.arkhe_fpv_gate_bin, arkhe_os_dir)

    differential_ran = False
    if arkhe_os_dir is not None:
        try:
            errors.extend(verify_source_rule_catalog_sync(vectors_doc, arkhe_os_dir))
            differential_ran = True
        except ParityVerificationError as exc:
            errors.append(str(exc))

    if binary_path is not None:
        try:
            errors.extend(run_differential_binary_audit(vectors_doc, binary_path))
            differential_ran = True
        except ParityVerificationError as exc:
            errors.append(str(exc))

    if args.require_differential and not differential_ran:
        errors.append(
            "FAIL_CLOSED: --require-differential exigido, mas nem checkout de `arkhe-os` "
            "nem binário `arkhe-fpv-gate` foram encontrados."
        )

    if errors:
        for err in errors:
            print(f"FAIL_CLOSED: {err}", file=sys.stderr)
        return 1

    mode = "catalog+differential" if differential_ran else "catalog-only"
    print(
        json.dumps(
            {
                "status": "ok",
                "mode": mode,
                "canonical_rule_ids_count": len(vectors_doc["canonical_rule_ids"]),
                "diff_all_vectors_count": len(vectors_doc["diff_all_vectors"]),
                "radio_profile_vectors_count": len(vectors_doc["radio_profile_vectors"]),
                "bundle_vectors_count": len(vectors_doc["bundle_vectors"]),
                "arkhe_os_source_checked": arkhe_os_dir is not None,
                "arkhe_fpv_gate_binary_checked": binary_path is not None,
            },
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
