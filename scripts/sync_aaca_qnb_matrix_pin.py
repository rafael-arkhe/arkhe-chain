#!/usr/bin/env python3
"""Sincronização determinística fail-closed do pin SHA-40/SHA-256 e fixture AACA-QNB.

Compara o arquivo SSOT ``docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`` de
``rafael-arkhe/arkhe-os`` com:
- os pinos ``ARKHE_OS_SSOT_SHA`` e ``ARKHE_OS_SSOT_SHA256`` em
  ``.github/workflows/python-monorepo-ci.yml``;
- o espelho canônico ``python/reality_compiler/fixtures/aaca_qnb_experiment_matrix_v0_1.fixture.json``;
- o digest RFC 8785 JCS esperado ``_EXPECTED_MATRIX_JCS_DIGEST_SHA256`` em
  ``python/reality_compiler/tests/test_aaca_qnb_matrix_parity.py``.

Implementação estritamente ``stdlib-only`` e sem instruções ``assert`` (100% segura sob
``python3 -O``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

WORKFLOW_REL_PATH = Path(".github/workflows/python-monorepo-ci.yml")
FIXTURE_REL_PATH = Path(
    "python/reality_compiler/fixtures/aaca_qnb_experiment_matrix_v0_1.fixture.json"
)
PARITY_TEST_REL_PATH = Path("python/reality_compiler/tests/test_aaca_qnb_matrix_parity.py")

_SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_WORKFLOW_SHA_RE = re.compile(r'(ARKHE_OS_SSOT_SHA:\s*")([0-9a-f]{40})(")')
_WORKFLOW_SHA256_RE = re.compile(r'(ARKHE_OS_SSOT_SHA256:\s*")([0-9a-f]{64})(")')
_TEST_JCS_DIGEST_RE = re.compile(
    r'(_EXPECTED_MATRIX_JCS_DIGEST_SHA256\s*=\s*\(\s*\n\s*")([0-9a-f]{64})("\s*\n\))'
)


class SyncAacaQnbError(ValueError):
    """Lançada em modo fail-closed quando entradas ou pinos AACA-QNB são inválidos."""


@dataclass(frozen=True)
class SyncResult:
    """Resultado determinístico da verificação/sincronização AACA-QNB."""

    drift_detected: bool
    sha256_diverged: bool
    fixture_diverged: bool
    jcs_diverged: bool
    pinned_sha: str
    pinned_sha256: str
    expected_jcs_sha256: str
    upstream_sha: str
    upstream_sha256: str
    upstream_jcs_sha256: str
    applied: bool


def _fail(message: str) -> None:
    raise SyncAacaQnbError(f"FAIL_CLOSED: {message}")


def validate_sha40(value: str, label: str = "ssot_sha") -> str:
    """Valida que ``value`` é um commit SHA-40 hexadecimal minúsculo estrito."""
    candidate = value.strip()
    if not _SHA40_RE.fullmatch(candidate):
        _fail(f"{label} deve ser um commit SHA-40 hexadecimal minúsculo; obtido {value!r}.")
    return candidate


def validate_sha256(value: str, label: str = "sha256") -> str:
    """Valida que ``value`` é um digest SHA-256 hexadecimal minúsculo estrito."""
    candidate = value.strip()
    if not _SHA256_RE.fullmatch(candidate):
        _fail(f"{label} deve ser um digest SHA-256 hexadecimal minúsculo; obtido {value!r}.")
    return candidate


def read_pinned_ci_values(workflow_path: Path) -> tuple[str, str]:
    """Extrai ``(ARKHE_OS_SSOT_SHA, ARKHE_OS_SSOT_SHA256)`` de ``python-monorepo-ci.yml``."""
    if not workflow_path.is_file():
        _fail(f"workflow ausente em {workflow_path!s}.")
    content = workflow_path.read_text(encoding="utf-8")
    sha_matches = _WORKFLOW_SHA_RE.findall(content)
    sha256_matches = _WORKFLOW_SHA256_RE.findall(content)
    if len(sha_matches) != 1:
        _fail(
            f"esperada exatamente 1 ocorrência de ARKHE_OS_SSOT_SHA em {workflow_path!s}; "
            f"encontradas {len(sha_matches)}."
        )
    if len(sha256_matches) != 1:
        _fail(
            f"esperada exatamente 1 ocorrência de ARKHE_OS_SSOT_SHA256 em {workflow_path!s}; "
            f"encontradas {len(sha256_matches)}."
        )
    return validate_sha40(sha_matches[0][1], "ARKHE_OS_SSOT_SHA"), validate_sha256(
        sha256_matches[0][1], "ARKHE_OS_SSOT_SHA256"
    )


def read_expected_jcs_digest(parity_test_path: Path) -> str:
    """Extrai ``_EXPECTED_MATRIX_JCS_DIGEST_SHA256`` da suíte de paridade."""
    if not parity_test_path.is_file():
        _fail(f"suíte de paridade ausente em {parity_test_path!s}.")
    content = parity_test_path.read_text(encoding="utf-8")
    matches = _TEST_JCS_DIGEST_RE.findall(content)
    if len(matches) != 1:
        _fail(
            "esperada exatamente 1 ocorrência de _EXPECTED_MATRIX_JCS_DIGEST_SHA256 em "
            f"{parity_test_path!s}; encontradas {len(matches)}."
        )
    return validate_sha256(matches[0][1], "_EXPECTED_MATRIX_JCS_DIGEST_SHA256")


def compute_ssot_digests(ssot_path: Path, repo_root: Path) -> tuple[bytes, str, str]:
    """Lê o SSOT em JSON estrito e retorna ``(raw_bytes, raw_sha256, jcs_sha256)``."""
    if not ssot_path.is_file():
        _fail(f"arquivo SSOT AACA-QNB ausente em {ssot_path!s}.")
    raw_bytes = ssot_path.read_bytes()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    python_root = str((repo_root / "python").resolve())
    if python_root not in sys.path:
        sys.path.insert(0, python_root)

    from reality_compiler.canonical_ids import loads_strict_json_object
    from reality_compiler.ir_contracts import sha256_jcs_digest

    try:
        raw_text = raw_bytes.decode("utf-8")
        matrix_obj = loads_strict_json_object(raw_text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise SyncAacaQnbError(f"FAIL_CLOSED: SSOT JSON inválido em {ssot_path!s}: {exc}") from exc

    jcs_sha256 = validate_sha256(sha256_jcs_digest(matrix_obj), "upstream_jcs_sha256")
    return raw_bytes, raw_sha256, jcs_sha256


def _apply_updates(
    *,
    workflow_path: Path,
    fixture_path: Path,
    parity_test_path: Path,
    ssot_bytes: bytes,
    upstream_sha: str,
    upstream_sha256: str,
    upstream_jcs_sha256: str,
) -> None:
    workflow_text = workflow_path.read_text(encoding="utf-8")
    updated_workflow, sha_count = _WORKFLOW_SHA_RE.subn(rf"\g<1>{upstream_sha}\g<3>", workflow_text)
    updated_workflow, sha256_count = _WORKFLOW_SHA256_RE.subn(
        rf"\g<1>{upstream_sha256}\g<3>", updated_workflow
    )
    if sha_count != 1 or sha256_count != 1:
        _fail(
            f"falha ao atualizar pinos em {workflow_path!s}: "
            f"ARKHE_OS_SSOT_SHA={sha_count}, ARKHE_OS_SSOT_SHA256={sha256_count}."
        )

    test_text = parity_test_path.read_text(encoding="utf-8")
    updated_test, jcs_count = _TEST_JCS_DIGEST_RE.subn(
        rf"\g<1>{upstream_jcs_sha256}\g<3>", test_text
    )
    if jcs_count != 1:
        _fail(
            "falha ao atualizar _EXPECTED_MATRIX_JCS_DIGEST_SHA256 em "
            f"{parity_test_path!s}: substituições={jcs_count}."
        )

    workflow_path.write_text(updated_workflow, encoding="utf-8")
    fixture_path.parent.mkdir(parents=True, exist_ok=True)
    fixture_path.write_bytes(ssot_bytes)
    parity_test_path.write_text(updated_test, encoding="utf-8")


def sync_aaca_qnb_matrix(
    repo_root: Path,
    ssot_path: Path,
    upstream_sha: str,
    *,
    apply: bool = False,
) -> SyncResult:
    """Detecta divergência entre o SSOT em ``arkhe-os`` e os artefatos em ``arkhe-chain``."""
    resolved_sha = validate_sha40(upstream_sha, "upstream_sha")
    workflow_path = repo_root / WORKFLOW_REL_PATH
    fixture_path = repo_root / FIXTURE_REL_PATH
    parity_test_path = repo_root / PARITY_TEST_REL_PATH

    pinned_sha, pinned_sha256 = read_pinned_ci_values(workflow_path)
    expected_jcs = read_expected_jcs_digest(parity_test_path)
    ssot_bytes, upstream_sha256, upstream_jcs = compute_ssot_digests(ssot_path, repo_root)

    fixture_bytes = fixture_path.read_bytes() if fixture_path.is_file() else b""
    sha256_diverged = upstream_sha256 != pinned_sha256
    fixture_diverged = fixture_bytes != ssot_bytes
    jcs_diverged = upstream_jcs != expected_jcs
    drift_detected = sha256_diverged or fixture_diverged or jcs_diverged

    applied = False
    if drift_detected and apply:
        _apply_updates(
            workflow_path=workflow_path,
            fixture_path=fixture_path,
            parity_test_path=parity_test_path,
            ssot_bytes=ssot_bytes,
            upstream_sha=resolved_sha,
            upstream_sha256=upstream_sha256,
            upstream_jcs_sha256=upstream_jcs,
        )
        applied = True

    return SyncResult(
        drift_detected=drift_detected,
        sha256_diverged=sha256_diverged,
        fixture_diverged=fixture_diverged,
        jcs_diverged=jcs_diverged,
        pinned_sha=pinned_sha,
        pinned_sha256=pinned_sha256,
        expected_jcs_sha256=expected_jcs,
        upstream_sha=resolved_sha,
        upstream_sha256=upstream_sha256,
        upstream_jcs_sha256=upstream_jcs,
        applied=applied,
    )


def _write_github_output(output_path: Path, result: SyncResult) -> None:
    lines = [
        f"drift_detected={'true' if result.drift_detected else 'false'}",
        f"sha256_diverged={'true' if result.sha256_diverged else 'false'}",
        f"fixture_diverged={'true' if result.fixture_diverged else 'false'}",
        f"jcs_diverged={'true' if result.jcs_diverged else 'false'}",
        f"pinned_sha={result.pinned_sha}",
        f"pinned_sha256={result.pinned_sha256}",
        f"expected_jcs_sha256={result.expected_jcs_sha256}",
        f"upstream_sha={result.upstream_sha}",
        f"upstream_sha256={result.upstream_sha256}",
        f"upstream_jcs_sha256={result.upstream_jcs_sha256}",
        f"applied={'true' if result.applied else 'false'}",
    ]
    with output_path.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Detecta divergência e sincroniza o pin SHA-40/SHA-256 e a fixture canônica "
            "de AACA-QNB-EXPERIMENT-MATRIX-v0.1 em arkhe-chain."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Raiz do checkout local de rafael-arkhe/arkhe-chain.",
    )
    parser.add_argument(
        "--ssot-file",
        type=Path,
        required=True,
        help="Caminho para docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json em arkhe-os.",
    )
    parser.add_argument(
        "--ssot-sha",
        type=str,
        required=True,
        help="Commit SHA-40 do checkout de rafael-arkhe/arkhe-os.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--check",
        action="store_true",
        help="Modo somente leitura: retorna 0 se sincronizado e 1 se houver divergência.",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Aplica atualização do pin SHA-40/SHA-256, fixture e digest JCS quando houver drift.",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Caminho opcional de GITHUB_OUTPUT para exportar variáveis do passo.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Imprime resumo estruturado em JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        result = sync_aaca_qnb_matrix(
            repo_root=args.repo_root.resolve(),
            ssot_path=args.ssot_file.resolve(),
            upstream_sha=args.ssot_sha,
            apply=bool(args.apply),
        )
    except SyncAacaQnbError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    if args.github_output is not None:
        _write_github_output(args.github_output, result)

    if result.drift_detected:
        print(
            "::warning title=AACA-QNB SSOT Matrix Drift::"
            f"SHA-256 em arkhe-os@{result.upstream_sha[:12]} ({result.upstream_sha256}) "
            f"diverge do pinado em python-monorepo-ci.yml ({result.pinned_sha256})."
        )

    if args.emit_json:
        print(json.dumps(result.__dict__, sort_keys=True, ensure_ascii=False))
    elif not result.drift_detected:
        print(
            "OK: AACA-QNB-EXPERIMENT-MATRIX-v0.1 sincronizada "
            f"(SHA-256={result.pinned_sha256}, JCS={result.expected_jcs_sha256})."
        )
    elif result.applied:
        print(
            "ATUALIZADO: pin SHA-40/SHA-256, fixture e digest JCS sincronizados para "
            f"arkhe-os@{result.upstream_sha} (SHA-256={result.upstream_sha256})."
        )

    if args.check and result.drift_detected:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
