#!/usr/bin/env python3
"""Exporta ABIs JSON determinísticos e versionados da pilha canônica AGIEVM/AGI-N1 via `forge inspect`.

Uso:
  python3 contracts/agi-n1/scripts/export_abis.py                              # regenera contracts/agi-n1/abi/
  python3 contracts/agi-n1/scripts/export_abis.py --check                      # valida ausência de drift em CI
  python3 contracts/agi-n1/scripts/export_abis.py --check-breaking origin/main # bloqueia quebra de ABI contra base_ref
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

SCHEMA_VERSION = "agi-n1-abi-v1"
ABI_BREAKING_SCHEMA_VERSION = "arkhe-abi-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"
SUBPROCESS_TIMEOUT_SECS = 30
SOURCE_REPO = "rafael-arkhe/arkhe-chain"
SOLC_VERSION = "0.8.28"
EVM_VERSION = "cancun"

AGI_N1_ROOT = Path(__file__).resolve().parent.parent
AGIEVM_ROOT = AGI_N1_ROOT.parent / "agievm"
ABI_DIR = AGI_N1_ROOT / "abi"
README_PATH = AGI_N1_ROOT / "README.md"
README_ABI_START = "<!-- BEGIN:AGI_N1_ABI_HASHES -->"
README_ABI_END = "<!-- END:AGI_N1_ABI_HASHES -->"

# (nome_logico, workspace_foundry, ref_forge_inspect, caminho_fonte_no_repo)
CONTRACTS: tuple[tuple[str, Path, str, str], ...] = (
    (
        "AgiN1GateFacade",
        AGIEVM_ROOT,
        "src/AgiN1GateFacade.sol:AgiN1GateFacade",
        "contracts/agievm/src/AgiN1GateFacade.sol",
    ),
    (
        "SafetyPlane",
        AGIEVM_ROOT,
        "src/SafetyPlane.sol:SafetyPlane",
        "contracts/agievm/src/SafetyPlane.sol",
    ),
    (
        "ModelRegistry",
        AGIEVM_ROOT,
        "src/ModelRegistry.sol:ModelRegistry",
        "contracts/agievm/src/ModelRegistry.sol",
    ),
    (
        "N1EpisodeAnchor",
        AGI_N1_ROOT,
        "N1EpisodeAnchor.sol:N1EpisodeAnchor",
        "contracts/agi-n1/N1EpisodeAnchor.sol",
    ),
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def _loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1)."""
    if not isinstance(raw_text, str):
        raise ValueError(
            f"FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str, obtido {type(raw_text).__name__}"
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
        ) from exc
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def inspect_abi(workspace_root: Path, contract_ref: str) -> list[dict]:
    """Executa `forge inspect <contrato> abi --json` no workspace Foundry apropriado."""
    try:
        result = subprocess.run(
            ["forge", "inspect", contract_ref, "abi", "--json"],
            cwd=workspace_root,
            check=True,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"FAIL_CLOSED: timeout ({SUBPROCESS_TIMEOUT_SECS}s) ao executar forge inspect para {contract_ref}"
        ) from exc
    return _loads_strict_json(result.stdout)


def canonical_abi_bytes(abi: list[dict]) -> bytes:
    """Serializa a ABI de forma canônica minificada para cálculo determinístico de SHA-256."""
    return json.dumps(abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")


@dataclass(frozen=True)
class AbiBreakingDiff:
    """Divergência incompatível detectada entre a ABI base e a ABI atual."""

    code: str
    contract: str
    kind: str
    signature: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "contract": self.contract,
            "kind": self.kind,
            "signature": self.signature,
            "detail": self.detail,
        }


def _canonical_abi_type(param: dict) -> str:
    """Normaliza o tipo Solidity de um parâmetro ABI (incluindo tuplas aninhadas e arrays)."""
    param_type = str(param.get("type", ""))
    if param_type.startswith("tuple"):
        suffix = param_type[len("tuple") :]
        components = param.get("components") or []
        inner = ",".join(_canonical_abi_type(comp) for comp in components)
        return f"({inner}){suffix}"
    return param_type


def canonical_abi_signatures(abi: list[dict]) -> dict[str, dict[str, dict[str, object]]]:
    """Extrai assinaturas canônicas determinísticas de funções, eventos e erros de uma ABI."""
    signatures: dict[str, dict[str, dict[str, object]]] = {
        "function": {},
        "event": {},
        "error": {},
    }
    for entry in abi:
        if not isinstance(entry, dict):
            continue
        item_type = entry.get("type")
        if item_type not in signatures:
            continue
        name = str(entry.get("name", ""))
        inputs = entry.get("inputs") or []
        input_types = [_canonical_abi_type(param) for param in inputs]
        sig = f"{name}({','.join(input_types)})"
        if item_type == "function":
            outputs = entry.get("outputs") or []
            signatures["function"][sig] = {
                "outputs": [_canonical_abi_type(param) for param in outputs],
                "stateMutability": str(entry.get("stateMutability", "")),
            }
        elif item_type == "event":
            signatures["event"][sig] = {
                "indexed": [bool(param.get("indexed", False)) for param in inputs],
                "anonymous": bool(entry.get("anonymous", False)),
            }
        else:
            signatures["error"][sig] = {}
    return signatures


def diff_abi_compatibility(
    contract_name: str,
    base_abi: list[dict],
    head_abi: list[dict],
) -> list[AbiBreakingDiff]:
    """Compara ABIs base vs head e retorna todas as quebras de compatibilidade retroativa."""
    base_sigs = canonical_abi_signatures(base_abi)
    head_sigs = canonical_abi_signatures(head_abi)
    diffs: list[AbiBreakingDiff] = []

    for sig, base_meta in sorted(base_sigs["function"].items()):
        head_meta = head_sigs["function"].get(sig)
        if head_meta is None:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_REMOVED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=f"função removida ou assinatura de entrada alterada em {contract_name}: {sig}",
                )
            )
            continue
        if head_meta["outputs"] != base_meta["outputs"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_OUTPUT_CHANGED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=(
                        f"retorno alterado em {contract_name}.{sig}: "
                        f"base={base_meta['outputs']} head={head_meta['outputs']}"
                    ),
                )
            )
        if head_meta["stateMutability"] != base_meta["stateMutability"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_MUTABILITY_CHANGED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=(
                        f"stateMutability alterado em {contract_name}.{sig}: "
                        f"base={base_meta['stateMutability']} head={head_meta['stateMutability']}"
                    ),
                )
            )

    for sig, base_meta in sorted(base_sigs["event"].items()):
        head_meta = head_sigs["event"].get(sig)
        if head_meta is None:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_EVENT_REMOVED",
                    contract=contract_name,
                    kind="event",
                    signature=sig,
                    detail=f"evento removido ou assinatura alterada em {contract_name}: {sig}",
                )
            )
            continue
        if (
            head_meta["indexed"] != base_meta["indexed"]
            or head_meta["anonymous"] != base_meta["anonymous"]
        ):
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_EVENT_SIGNATURE_CHANGED",
                    contract=contract_name,
                    kind="event",
                    signature=sig,
                    detail=(
                        f"metadados de tópico alterados no evento {contract_name}.{sig}: "
                        f"base={base_meta} head={head_meta}"
                    ),
                )
            )

    for sig in sorted(base_sigs["error"]):
        if sig not in head_sigs["error"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_ERROR_REMOVED",
                    contract=contract_name,
                    kind="error",
                    signature=sig,
                    detail=f"erro customizado removido ou alterado em {contract_name}: {sig}",
                )
            )

    diffs.sort(key=lambda item: (item.contract, item.kind, item.signature, item.code))
    return diffs


def _extract_abi_entries(raw_json: str, source_label: str) -> list[dict]:
    """Extrai a lista `abi` de um arquivo JSON versionado (ou lista ABI direta)."""
    parsed = _loads_strict_json(raw_json)
    if isinstance(parsed, dict) and isinstance(parsed.get("abi"), list):
        return parsed["abi"]
    if isinstance(parsed, list):
        return parsed
    raise ValueError(f"formato ABI JSON inválido em {source_label}")


def _resolve_git_repo_root(start_dir: Path) -> Path | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(start_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    root = proc.stdout.strip()
    return Path(root).resolve() if root else None


def check_breaking_against_ref(
    base_ref: str,
    *,
    allow_breaking: bool = False,
    abi_dir: Path | None = None,
    repo_root: Path | None = None,
) -> tuple[int, dict[str, object]]:
    """Compara ABIs atuais em `abi_dir` contra `<base_ref>` via git em modo fail-closed."""
    target_abi_dir = (abi_dir or ABI_DIR).resolve()
    resolved_repo_root = (
        repo_root.resolve() if repo_root is not None else _resolve_git_repo_root(target_abi_dir)
    )
    if resolved_repo_root is None:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"repositório git não encontrado para resolver base_ref '{base_ref}'",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        verify_proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved_repo_root),
                "rev-parse",
                "--verify",
                f"{base_ref}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"timeout ou falha ao resolver base_ref '{base_ref}' no git: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }
    if verify_proc.returncode != 0:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"base_ref inválido ou inacessível no git: '{base_ref}'",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        abi_rel_dir = target_abi_dir.relative_to(resolved_repo_root).as_posix()
    except ValueError as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"diretório ABI fora do repositório git: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        ls_proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved_repo_root),
                "ls-tree",
                "--name-only",
                base_ref,
                "--",
                f"{abi_rel_dir}/",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"timeout ou falha ao listar ABIs em {base_ref}:{abi_rel_dir}: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }
    if ls_proc.returncode != 0:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"falha ao listar ABIs em {base_ref}:{abi_rel_dir}: {ls_proc.stderr.strip()}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    base_paths = [
        line.strip()
        for line in ls_proc.stdout.splitlines()
        if line.strip().endswith(".json") and Path(line.strip()).name != "manifest.json"
    ]

    all_diffs: list[AbiBreakingDiff] = []
    contracts_checked = 0
    hard_failure = False

    for rel_path in sorted(base_paths):
        filename = Path(rel_path).name
        contract_name = Path(filename).stem
        contracts_checked += 1

        try:
            show_proc = subprocess.run(
                ["git", "-C", str(resolved_repo_root), "show", f"{base_ref}:{rel_path}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=SUBPROCESS_TIMEOUT_SECS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_BASE_REF",
                    contract=contract_name,
                    kind="contract",
                    signature=rel_path,
                    detail=f"timeout ou falha ao ler {base_ref}:{rel_path}: {exc}",
                )
            )
            continue
        if show_proc.returncode != 0:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_BASE_REF",
                    contract=contract_name,
                    kind="contract",
                    signature=rel_path,
                    detail=f"falha ao ler {base_ref}:{rel_path}",
                )
            )
            continue

        head_file = target_abi_dir / filename
        if not head_file.is_file():
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_CONTRACT_REMOVED",
                    contract=contract_name,
                    kind="contract",
                    signature=filename,
                    detail=f"arquivo ABI removido em relação a {base_ref}: {rel_path}",
                )
            )
            continue

        try:
            base_abi = _extract_abi_entries(show_proc.stdout, f"{base_ref}:{rel_path}")
            head_abi = _extract_abi_entries(head_file.read_text(encoding="utf-8"), str(head_file))
        except (json.JSONDecodeError, ValueError) as exc:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_JSON",
                    contract=contract_name,
                    kind="contract",
                    signature=filename,
                    detail=f"ABI JSON inválido em {rel_path}: {exc}",
                )
            )
            continue
        all_diffs.extend(diff_abi_compatibility(contract_name, base_abi, head_abi))

    all_diffs.sort(key=lambda item: (item.contract, item.kind, item.signature, item.code))

    if not all_diffs:
        status = "ok"
        rc = 0
    elif allow_breaking and not hard_failure:
        status = "breaking_allowed"
        rc = 0
    else:
        status = "breaking_rejected"
        rc = 1

    report: dict[str, object] = {
        "schema_version": ABI_BREAKING_SCHEMA_VERSION,
        "status": status,
        "base_ref": base_ref,
        "allow_breaking": allow_breaking,
        "contracts_checked": contracts_checked,
        "breaking_changes": [item.to_dict() for item in all_diffs],
    }
    return rc, report


def render_contract_payload(
    contract_name: str, source_path: str, abi: list[dict]
) -> tuple[str, str]:
    """Gera o conteúdo JSON versionado de um contrato e seu SHA-256 canônico."""
    abi_sha256 = hashlib.sha256(canonical_abi_bytes(abi)).hexdigest()
    payload = {
        "schema_version": SCHEMA_VERSION,
        "source_repo": SOURCE_REPO,
        "source": source_path,
        "contract": contract_name,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "abi_sha256": abi_sha256,
        "abi": abi,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    return rendered, abi_sha256


def render_readme_abi_table(manifest_contracts: dict[str, dict[str, str]]) -> str:
    """Renderiza o bloco Markdown determinístico de hashes ABI para contracts/agi-n1/README.md."""
    lines = [
        README_ABI_START,
        "| Contrato | Arquivo ABI | `SHA-256` (JSON canônico minificado) |",
        "| --- | --- | --- |",
    ]
    for contract_name, _, _, source_path in CONTRACTS:
        entry = manifest_contracts[contract_name]
        lines.append(
            f"| `{contract_name}` (`{source_path}`) | `abi/{entry['file']}` | `{entry['abi_sha256']}` |"
        )
    lines.append(README_ABI_END)
    return "\n".join(lines)


def update_readme_abi_block(readme_text: str, manifest_contracts: dict[str, dict[str, str]]) -> str:
    """Substitui o bloco marcado de hashes ABI no README.md de forma determinística."""
    start_idx = readme_text.find(README_ABI_START)
    end_idx = readme_text.find(README_ABI_END)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError(
            f"Marcadores {README_ABI_START} / {README_ABI_END} ausentes ou inválidos em README.md."
        )
    end_idx += len(README_ABI_END)
    table_block = render_readme_abi_table(manifest_contracts)
    return readme_text[:start_idx] + table_block + readme_text[end_idx:]


def check_readme_drift(manifest_contracts: dict[str, dict[str, str]]) -> list[str]:
    """Valida se contracts/agi-n1/README.md contém a tabela marcada sincronizada com manifest.json."""
    if not README_PATH.is_file():
        return [f"arquivo ausente: {README_PATH.relative_to(AGI_N1_ROOT)}"]

    actual_readme = README_PATH.read_text(encoding="utf-8")
    try:
        expected_readme = update_readme_abi_block(actual_readme, manifest_contracts)
    except ValueError as exc:
        return [f"drift detectado em README.md: {exc}"]

    drifts: list[str] = []
    if actual_readme != expected_readme:
        drifts.append(f"drift detectado em: {README_PATH.relative_to(AGI_N1_ROOT)}")

    for contract_name in sorted(manifest_contracts):
        abi_sha256 = manifest_contracts[contract_name]["abi_sha256"]
        if abi_sha256 not in actual_readme:
            drifts.append(
                f"abi_sha256 ausente ou divergente em README.md para {contract_name}: {abi_sha256}"
            )
    return drifts


def render_all() -> tuple[dict[Path, str], dict[str, dict[str, str]]]:
    """Gera todos os arquivos JSON determinísticos em memória."""
    outputs: dict[Path, str] = {}
    manifest_contracts: dict[str, dict[str, str]] = {}

    for contract_name, workspace_root, contract_ref, source_path in CONTRACTS:
        abi = inspect_abi(workspace_root, contract_ref)
        rendered, abi_sha256 = render_contract_payload(contract_name, source_path, abi)
        rel_file = f"{contract_name}.json"
        outputs[ABI_DIR / rel_file] = rendered
        manifest_contracts[contract_name] = {
            "file": rel_file,
            "source": source_path,
            "abi_sha256": abi_sha256,
            "file_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
        }

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "source_repo": SOURCE_REPO,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "contracts": manifest_contracts,
    }
    outputs[ABI_DIR / "manifest.json"] = (
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n"
    )
    return outputs, manifest_contracts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta ou valida ABIs JSON determinísticos da pilha canônica AGIEVM/AGI-N1."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida se os arquivos versionados em contracts/agi-n1/abi/ e README.md estão sem drift.",
    )
    parser.add_argument(
        "--check-breaking",
        metavar="BASE_REF",
        default=None,
        help="Compara funções, eventos e erros das ABIs atuais contra BASE_REF e bloqueia quebras retroativas.",
    )
    parser.add_argument(
        "--allow-breaking",
        action="store_true",
        help=(
            "Dispensa explícita para quebras de ABI em --check-breaking "
            f"(acionada em CI apenas com label `{BREAKING_OVERRIDE_LABEL}`)."
        ),
    )
    args = parser.parse_args(argv)

    if args.check_breaking is not None and not args.check:
        rc, report = check_breaking_against_ref(
            args.check_breaking,
            allow_breaking=args.allow_breaking,
        )
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        if rc != 0:
            print(
                f"Falha no gate de compatibilidade ABI AGI-N1 contra {args.check_breaking} "
                f"(use --allow-breaking / label `{BREAKING_OVERRIDE_LABEL}` para dispensa explícita).",
                file=sys.stderr,
            )
        elif report["status"] == "breaking_allowed":
            print(
                f"AVISO: quebras de ABI AGI-N1 dispensadas explicitamente via --allow-breaking ({BREAKING_OVERRIDE_LABEL}).",
                file=sys.stderr,
            )
        return rc

    expected_outputs, manifest_contracts = render_all()

    if args.check:
        drifts: list[str] = []
        for path, expected_content in expected_outputs.items():
            if not path.is_file():
                drifts.append(f"arquivo ausente: {path.relative_to(AGI_N1_ROOT)}")
                continue
            actual_content = path.read_text(encoding="utf-8")
            if actual_content != expected_content:
                drifts.append(f"drift detectado em: {path.relative_to(AGI_N1_ROOT)}")

        if ABI_DIR.is_dir():
            expected_paths = set(expected_outputs.keys())
            for existing in sorted(ABI_DIR.iterdir()):
                if existing.is_file() and existing not in expected_paths:
                    drifts.append(f"arquivo órfão em abi/: {existing.relative_to(AGI_N1_ROOT)}")

        drifts.extend(check_readme_drift(manifest_contracts))

        if drifts:
            print("Falha na verificação de drift de ABIs AGI-N1:", file=sys.stderr)
            for item in drifts:
                print(f"  - {item}", file=sys.stderr)
            print(
                "Execute `python3 contracts/agi-n1/scripts/export_abis.py` e atualize contracts/agi-n1/README.md.",
                file=sys.stderr,
            )
            return 1

        names = ", ".join(name for name, _, _, _ in CONTRACTS)
        print(f"ABIs AGI-N1 verificados sem drift ({names}, manifest, README.md).")
        if args.check_breaking is not None:
            rc, report = check_breaking_against_ref(
                args.check_breaking,
                allow_breaking=args.allow_breaking,
            )
            print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
            return rc
        return 0

    ABI_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in expected_outputs.items():
        path.write_text(content, encoding="utf-8")
        print(f"ABI exportado: {path.relative_to(AGI_N1_ROOT)}")

    if not README_PATH.is_file():
        print(f"Arquivo ausente: {README_PATH.relative_to(AGI_N1_ROOT)}", file=sys.stderr)
        return 1
    actual_readme = README_PATH.read_text(encoding="utf-8")
    updated_readme = update_readme_abi_block(actual_readme, manifest_contracts)
    README_PATH.write_text(updated_readme, encoding="utf-8")
    print(f"Tabela ABI sincronizada: {README_PATH.relative_to(AGI_N1_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
