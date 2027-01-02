"""Offline stdlib verifier for the Arkhe AGI external-audit handoff package."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

SPEC_REL = "docs/specs/AACA-EST-001-CANONICAL.md"
SHA256_HEX_RE: re.Pattern[str] = re.compile(r"\A[0-9a-f]{64}\Z")
REQUIRED_MANIFEST_PATHS: frozenset[str] = frozenset(
    {
        "docs/evidence/2026-12-26-agi-external-audit-handoff/README.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/B0-DOSSIER.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/THRESHOLD-RESOLUTION-MATRIX.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/threshold-matrix.json",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/AUDITOR-REPORT-TEMPLATE.md",
        "docs/evidence/2026-12-26-agi-external-audit-handoff/verify_handoff.py",
        "docs/specs/AACA-EST-001-CANONICAL.md",
        "config/release-gates.json",
        "config/capability-status.json",
        "formal/constitutional_invariants.json",
    }
)
VALID_HUMAN_APPROVAL_STATES: frozenset[str] = frozenset({"PENDING", "APPROVED", "REJECTED"})
ALLOWED_UNMANIFESTED_HANDOFF_NAMES: frozenset[str] = frozenset({"MANIFEST.sha256", "__pycache__"})
FORBIDDEN_PATTERNS = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)

# Regras declarativas de checagem cruzada de contagens (total_marker_occurrences, lines_with_marker)
# entre `threshold-matrix.json` e os documentos narrativos do pacote de handoff.
DOC_COUNT_CROSS_CHECK_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "README.md",
        re.compile(r"\*\*(\d+)\*\*\s+ocorr[eê]ncias\s+\(`(\d+)`\s+linhas\)"),
        "occurrences_and_lines",
    ),
    (
        "B0-DOSSIER.md",
        re.compile(r"`(\d+)`\s+ocorr[eê]ncias\s+\(`(\d+)`\s+linhas\)"),
        "occurrences_and_lines",
    ),
    (
        "THRESHOLD-RESOLUTION-MATRIX.md",
        re.compile(r"-\s+\*\*Linhas com marcador:\*\*\s+\*\*(\d+)\*\*"),
        "lines_only",
    ),
    (
        "THRESHOLD-RESOLUTION-MATRIX.md",
        re.compile(r"-\s+\*\*Total de ocorr[eê]ncias:\*\*\s+\*\*(\d+)\*\*"),
        "occurrences_only",
    ),
)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON em O(1) amortizado por chave rejeitando duplicatas, colisões NFC e UTF-8 inválido (F0.1)."""
    obj: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"chave JSON com UTF-8 inválido/surrogate proibida (F0.1): {key!r}"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in obj:
            raise ValueError(f"chave JSON duplicada detectada (F0.1): {key!r}")
        if nfc_key in seen_nfc:
            raise ValueError(
                f"colisão de chaves JSON após normalização NFC detectada (F0.1): {nfc_key!r}"
            )
        seen_nfc.add(nfc_key)
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`) conforme F0.1."""
    raise ValueError(f"constante JSON não-finita proibida (F0.1): {token!r}")


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em float finito O(1), rejeitando overflow IEEE-754 (F0.1)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            f"literal numérico JSON não-finito (overflow IEEE-754) proibido (F0.1): {token!r}"
        )
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    """Valida iterativamente em O(N) que todas as strings (chaves e valores) são UTF-8 válidas sem surrogates (F0.1)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "string JSON decodificada com surrogate/UTF-8 inválido proibida (F0.1)"
                ) from exc
        elif isinstance(current, dict):
            for key, val in current.items():
                stack.append(key)
                stack.append(val)
        elif isinstance(current, list):
            stack.extend(current)


def _strict_json_loads(raw: str) -> Any:
    """Parser JSON estrito 100% stdlib (F0.1): rejeita UTF-8/surrogates, duplicatas/colisões NFC, NaN/Infinity e overflow IEEE-754."""
    if not isinstance(raw, str):
        raise ValueError(f"entrada JSON estrita (F0.1) deve ser str, obtido {type(raw).__name__}")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("entrada JSON com UTF-8 inválido/surrogate proibida (F0.1)") from exc
    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class HandoffVerificationError(Exception):
    """Exceção tipada levantada quando a verificação fail-closed do handoff falha."""

    def __init__(self, errors: list[str] | tuple[str, ...]) -> None:
        self.errors: tuple[str, ...] = tuple(errors)
        super().__init__("; ".join(self.errors))


def _is_strict_int(value: Any) -> bool:
    """Retorna True somente para inteiros reais, rejeitando bool (subclasse de int em Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_valid_approved_value(value: Any) -> bool:
    """Valida approved_value de limiar APPROVED: rejeita None, bool, str vazia/whitespace e não-finitos."""
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return math.isfinite(value)
    if isinstance(value, str):
        return bool(value.strip())
    return False


def _validate_manifest_rel_path(
    rel_path: str,
    resolved_repo_root: Path,
) -> tuple[Path | None, str | None]:
    """Valida caminho relativo do manifesto contra path traversal, caminhos absolutos e escape."""
    if not rel_path or rel_path != rel_path.strip():
        return None, f"caminho vazio ou com espaços inválidos em MANIFEST.sha256: {rel_path!r}"
    if "\\" in rel_path or rel_path.startswith("/") or Path(rel_path).is_absolute():
        return None, f"caminho absoluto ou separador inválido em MANIFEST.sha256: {rel_path!r}"
    segments = rel_path.split("/")
    if ":" in segments[0] or any(seg in ("", ".", "..") for seg in segments):
        return None, f"path traversal detectado em MANIFEST.sha256: {rel_path!r}"
    target = (resolved_repo_root / rel_path).resolve()
    try:
        target.relative_to(resolved_repo_root)
    except ValueError:
        return None, f"symlink ou caminho fora de REPO_ROOT em MANIFEST.sha256: {rel_path!r}"
    return target, None


def verify_manifest_file(
    manifest_path: Path,
    repo_root: Path,
    handoff_dir: Path | None = None,
) -> tuple[bool, list[str]]:
    """Valida MANIFEST.sha256, caminhos obrigatórios e ausência de arquivos não manifestados."""
    if not manifest_path.is_file():
        return False, ["MANIFEST.sha256 ausente"]

    errors: list[str] = []
    resolved_repo_root = repo_root.resolve()
    seen_paths: set[str] = set()

    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"linha inválida em MANIFEST.sha256: {line}")
            continue
        expected_hash, rel_path = parts
        if not SHA256_HEX_RE.fullmatch(expected_hash) or expected_hash == "0" * 64:
            errors.append(f"hash invalido (SHA-256) em MANIFEST.sha256: {rel_path}")
            continue
        target, path_error = _validate_manifest_rel_path(rel_path, resolved_repo_root)
        if path_error is not None or target is None:
            errors.append(path_error or f"caminho inválido em MANIFEST.sha256: {rel_path}")
            continue
        if rel_path in seen_paths:
            errors.append(f"entrada duplicada em MANIFEST.sha256: {rel_path}")
            continue
        seen_paths.add(rel_path)
        if not target.is_file():
            errors.append(f"arquivo listado no manifesto não encontrado: {rel_path}")
            continue
        actual = sha256_file(target)
        if actual != expected_hash:
            errors.append(
                f"divergência SHA-256 em {rel_path}: esperado {expected_hash}, obtido {actual}"
            )

    if not seen_paths:
        errors.append("MANIFEST.sha256 vazio (nenhum arquivo verificado)")

    missing_reqs = sorted(REQUIRED_MANIFEST_PATHS - seen_paths)
    if missing_reqs:
        errors.append(
            f"artefatos obrigatórios ausentes em MANIFEST.sha256: {', '.join(missing_reqs)}"
        )

    effective_handoff_dir = (
        handoff_dir if handoff_dir is not None else manifest_path.parent
    ).resolve()
    try:
        handoff_rel_prefix = effective_handoff_dir.relative_to(resolved_repo_root).as_posix()
    except ValueError:
        errors.append(f"diretório de handoff fora da raiz do repositório: {effective_handoff_dir}")
        return False, errors

    present_handoff_paths: set[str] = set()
    for candidate in effective_handoff_dir.rglob("*"):
        rel_to_handoff = candidate.relative_to(effective_handoff_dir)
        if "__pycache__" in rel_to_handoff.parts:
            continue
        if rel_to_handoff.as_posix() in ALLOWED_UNMANIFESTED_HANDOFF_NAMES:
            continue
        if candidate.is_file() or candidate.is_symlink():
            present_handoff_paths.add(f"{handoff_rel_prefix}/{rel_to_handoff.as_posix()}")

    prefix_with_slash = f"{handoff_rel_prefix}/"
    manifest_handoff_paths = {p for p in seen_paths if p.startswith(prefix_with_slash)}
    for diff_path in sorted(present_handoff_paths ^ manifest_handoff_paths):
        if diff_path in present_handoff_paths:
            errors.append(f"arquivo não manifestado detectado no diretório do handoff: {diff_path}")

    return len(errors) == 0, errors


def verify_threshold_matrix_payload(
    matrix: Any,
    spec_sha256: str,
    spec_line_count: int,
    spec_occ_count: int,
) -> tuple[bool, list[str]]:
    """Valida payload de threshold-matrix.json com enum fechado e recomputação independente.

    Invariante EST-I12: a promoção somente pode ser desbloqueada (`est_i12_blocks_promotion=False`)
    quando todas as entradas estiverem aprovadas (`recomputed_approved == len(entries)` e
    `recomputed_pending == 0` e `recomputed_rejected == 0`), cada qual com `approved_value` válido
    segundo `_is_valid_approved_value`.
    """
    if not isinstance(matrix, dict):
        return False, ["threshold-matrix.json deve conter um objeto JSON na raiz"]

    errors: list[str] = []
    if matrix.get("authority") is not False:
        errors.append("threshold-matrix.json deve declarar authority=false")
    if matrix.get("canonical_spec_sha256") != spec_sha256:
        errors.append("canonical_spec_sha256 desatualizado em threshold-matrix.json")

    lines_with_marker = matrix.get("lines_with_marker")
    if not _is_strict_int(lines_with_marker) or lines_with_marker != spec_line_count:
        errors.append(
            f"lines_with_marker divergente: matriz={lines_with_marker} spec={spec_line_count}"
        )

    total_marker_occurrences = matrix.get("total_marker_occurrences")
    if not _is_strict_int(total_marker_occurrences) or total_marker_occurrences != spec_occ_count:
        errors.append(
            "total_marker_occurrences divergente: "
            f"matriz={total_marker_occurrences} spec={spec_occ_count}"
        )
    entries = matrix.get("entries")
    if not isinstance(entries, list):
        errors.append("campo entries em threshold-matrix.json deve ser uma lista")
        return False, errors
    if len(entries) != spec_occ_count:
        errors.append(
            "número de entradas em threshold-matrix.json divergente de total_marker_occurrences"
        )

    recomputed_pending = 0
    recomputed_approved = 0
    recomputed_rejected = 0
    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            errors.append(f"entrada inválida em threshold-matrix.json no índice #{idx}")
            continue
        entry_id = entry.get("index", idx)
        approval = entry.get("human_approval")
        if not isinstance(approval, str) or approval not in VALID_HUMAN_APPROVAL_STATES:
            errors.append(
                f"human_approval invalido (fora do enum fechado) em item #{entry_id}: {approval!r}"
            )
            continue
        if approval in ("PENDING", "REJECTED"):
            if approval == "PENDING":
                recomputed_pending += 1
            else:
                recomputed_rejected += 1
            if entry.get("approved_value") is not None:
                errors.append(f"valor fabricado detectado para item {approval} #{entry_id}")
        elif approval == "APPROVED":
            recomputed_approved += 1
            approved_val = entry.get("approved_value")
            if not _is_valid_approved_value(approved_val):
                errors.append(
                    f"item APPROVED sem approved_value válido em #{entry_id}: {approved_val!r}"
                )

    declared_pending = matrix.get("pending_count")
    if not _is_strict_int(declared_pending) or declared_pending != recomputed_pending:
        errors.append(
            f"pending_count divergente: declarado={declared_pending!r}, "
            f"recomputado={recomputed_pending}"
        )

    declared_approved = matrix.get("approved_count")
    if not _is_strict_int(declared_approved) or declared_approved != recomputed_approved:
        errors.append(
            f"approved_count divergente: declarado={declared_approved!r}, "
            f"recomputado={recomputed_approved}"
        )

    expected_blocks_promotion = (
        recomputed_approved < len(entries) or recomputed_pending > 0 or recomputed_rejected > 0
    )
    declared_blocks_promotion = matrix.get("est_i12_blocks_promotion")
    if (
        not isinstance(declared_blocks_promotion, bool)
        or declared_blocks_promotion is not expected_blocks_promotion
    ):
        if expected_blocks_promotion:
            errors.append(
                "EST-I12 violado: entradas não aprovadas "
                f"(approved={recomputed_approved}/{len(entries)}, "
                f"pending={recomputed_pending}, rejected={recomputed_rejected}) "
                "exigem est_i12_blocks_promotion=true"
            )
        else:
            errors.append(
                f"est_i12_blocks_promotion divergente: declarado={declared_blocks_promotion!r}, "
                f"esperado={expected_blocks_promotion}"
            )

    return len(errors) == 0, errors


def verify_handoff_directory(
    handoff_dir: Path,
    repo_root: Path,
    *,
    raise_on_error: bool = False,
) -> tuple[bool, list[str]]:
    """Executa todas as verificações fail-closed sobre o diretório do handoff sem sys.exit()."""
    errors: list[str] = []

    _, manifest_errors = verify_manifest_file(
        handoff_dir / "MANIFEST.sha256",
        repo_root,
        handoff_dir=handoff_dir,
    )
    errors.extend(manifest_errors)

    spec_path = repo_root / SPEC_REL
    spec_line_count: int | None = None
    spec_occ_count: int | None = None
    if not spec_path.is_file():
        errors.append(f"especificação canônica ausente: {SPEC_REL}")
    else:
        spec_lines = spec_path.read_text(encoding="utf-8").splitlines()
        spec_line_count = sum(1 for line in spec_lines if "THRESHOLD_PENDING_VALIDATION" in line)
        spec_occ_count = sum(line.count("THRESHOLD_PENDING_VALIDATION") for line in spec_lines)
        spec_sha256 = sha256_file(spec_path)

        matrix_path = handoff_dir / "threshold-matrix.json"
        if not matrix_path.is_file():
            errors.append("threshold-matrix.json ausente")
        else:
            try:
                matrix = _strict_json_loads(matrix_path.read_text(encoding="utf-8"))
            except ValueError as exc:
                errors.append(
                    f"threshold-matrix.json inválido sob parsing JSON estrito F0.1: {exc}"
                )
            else:
                _, matrix_errors = verify_threshold_matrix_payload(
                    matrix,
                    spec_sha256=spec_sha256,
                    spec_line_count=spec_line_count,
                    spec_occ_count=spec_occ_count,
                )
                errors.extend(matrix_errors)

    # Cross-check narrative counts in README.md, B0-DOSSIER.md, and THRESHOLD-RESOLUTION-MATRIX.md
    doc_texts_cache: dict[str, str] = {}
    if spec_line_count is not None and spec_occ_count is not None:
        for doc_name, pattern, mode in DOC_COUNT_CROSS_CHECK_RULES:
            doc_path = handoff_dir / doc_name
            if not doc_path.is_file():
                errors.append(f"documento narrativo ausente: {doc_name}")
                continue
            if doc_name not in doc_texts_cache:
                doc_texts_cache[doc_name] = doc_path.read_text(encoding="utf-8")
            doc_match = pattern.search(doc_texts_cache[doc_name])
            if doc_match is None:
                errors.append(f"contagem de limiares ausente ou malformada em {doc_name}")
                continue
            if mode == "occurrences_and_lines":
                doc_occ = int(doc_match.group(1))
                doc_lines = int(doc_match.group(2))
                if doc_occ != spec_occ_count or doc_lines != spec_line_count:
                    errors.append(
                        f"contagem divergente em {doc_name}: documento={doc_occ}/{doc_lines}, "
                        f"threshold-matrix.json={spec_occ_count}/{spec_line_count}"
                    )
            elif mode == "lines_only":
                doc_lines = int(doc_match.group(1))
                if doc_lines != spec_line_count:
                    errors.append(
                        f"lines_with_marker divergente em {doc_name}: documento={doc_lines}, "
                        f"threshold-matrix.json={spec_line_count}"
                    )
            elif mode == "occurrences_only":
                doc_occ = int(doc_match.group(1))
                if doc_occ != spec_occ_count:
                    errors.append(
                        f"total_marker_occurrences divergente em {doc_name}: "
                        f"documento={doc_occ}, threshold-matrix.json={spec_occ_count}"
                    )

    # Verify B0-01..B0-20 completeness
    b0_path = handoff_dir / "B0-DOSSIER.md"
    if not b0_path.is_file():
        errors.append("B0-DOSSIER.md ausente")
    else:
        b0_text = doc_texts_cache.get("B0-DOSSIER.md") or b0_path.read_text(encoding="utf-8")
        for i in range(1, 21):
            token = f"`B0-{i:02d}`"
            if token not in b0_text:
                errors.append(f"item ausente em B0-DOSSIER.md: {token}")

    # Verify EST-G0..EST-G6 completeness in auditor template
    tpl_path = handoff_dir / "AUDITOR-REPORT-TEMPLATE.md"
    if not tpl_path.is_file():
        errors.append("AUDITOR-REPORT-TEMPLATE.md ausente")
    else:
        tpl_text = tpl_path.read_text(encoding="utf-8")
        for g in range(7):
            token = f"`EST-G{g}`"
            if token not in tpl_text:
                errors.append(f"portão ausente em AUDITOR-REPORT-TEMPLATE.md: {token}")

    # Check forbidden markers across markdown/json artifacts
    for name in (
        "README.md",
        "B0-DOSSIER.md",
        "THRESHOLD-RESOLUTION-MATRIX.md",
        "AUDITOR-REPORT-TEMPLATE.md",
        "threshold-matrix.json",
    ):
        artifact_path = handoff_dir / name
        if not artifact_path.is_file():
            continue
        txt = doc_texts_cache.get(name) or artifact_path.read_text(encoding="utf-8")
        for label, pat in FORBIDDEN_PATTERNS:
            m = pat.search(txt)
            if m:
                errors.append(f"{label} encontrado em {name}: {m.group(0)!r}")

    if errors and raise_on_error:
        raise HandoffVerificationError(errors)

    return len(errors) == 0, errors


def main() -> int:
    ok, errors = verify_handoff_directory(HERE, REPO_ROOT)
    if not ok:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        sys.exit(1)

    spec_lines = (REPO_ROOT / SPEC_REL).read_text(encoding="utf-8").splitlines()
    spec_line_count = sum(1 for line in spec_lines if "THRESHOLD_PENDING_VALIDATION" in line)
    spec_occ_count = sum(line.count("THRESHOLD_PENDING_VALIDATION") for line in spec_lines)
    print(
        f"PASS: handoff verificado ({len(REQUIRED_MANIFEST_PATHS)} arquivos no MANIFEST.sha256, "
        f"{spec_occ_count} limiares pendentes em {spec_line_count} linhas, "
        f"B0-01..B0-20 e EST-G0..EST-G6 completos, EST-I12 fail-closed ativo)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
