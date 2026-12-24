"""Testes automatizados de integridade normativa para docs/specs/AACA-F0.1-CANONICAL.md."""

from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = REPO_ROOT / "docs" / "specs" / "AACA-F0.1-CANONICAL.md"

UNICODE_15_0_0_NORMALIZATION_TEST_SHA256 = (
    "fb9ac8cc154a80cad6caac9897af55a4e75176af6f4e2bb6edc2bf8b1d57f326"
)
EMPTY_MERKLE_ROOT_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

MERKLE_VECTORS_RE = re.compile(
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:START -->\s*```json\s*(\{.*?\})\s*```\s*"
    r"<!-- AACA-F0\.1-MERKLE-VECTORS-1-9:END -->",
    re.DOTALL,
)

PLACEHOLDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("legacy_unicode_placeholder", re.compile(r"f2e5f7c", re.IGNORECASE)),
    ("truncated_hex_digest", re.compile(r"\b[0-9a-f]{6,}\.\.\.", re.IGNORECASE)),
    ("todo_tbd_fixme_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
)


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_leaf(data: bytes) -> bytes:
    return _sha256(b"\x00" + data)


def _hash_node(left: bytes, right: bytes) -> bytes:
    return _sha256(b"\x01" + left + right)


def reconstruct_rfc9162_iterative(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path: list[bytes],
) -> bytes:
    """Reconstrução iterativa de raiz Merkle conforme RFC 9162 §2.1.4.2."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError("ERR_B25_INVALID_INDEX")
    if len(leaf_hash) != 32:
        raise ValueError("ERR_B25_INVALID_LEAF_HASH")

    fn = leaf_index
    sn = tree_size - 1
    current = leaf_hash

    for sibling in audit_path:
        if len(sibling) != 32:
            raise ValueError("ERR_B25_INVALID_PATH_NODE")
        if sn == 0:
            raise ValueError("ERR_B25_EXTRA_PATH_NODES")
        if (fn & 1) == 1 or fn == sn:
            current = _hash_node(sibling, current)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            current = _hash_node(current, sibling)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise ValueError("ERR_B25_INCOMPLETE_PATH")
    return current


def _mth_reference(leaves: list[bytes]) -> bytes:
    """Referência RFC 9162 §2.1.1 usada para validação cruzada dos vetores 1..9."""
    n = len(leaves)
    if n == 0:
        return _sha256(b"")
    if n == 1:
        return _hash_leaf(leaves[0])
    k = 1
    while (k << 1) < n:
        k <<= 1
    return _hash_node(_mth_reference(leaves[:k]), _mth_reference(leaves[k:]))


def extract_merkle_vectors_payload(spec_text: str) -> dict:
    match = MERKLE_VECTORS_RE.search(spec_text)
    if not match:
        raise ValueError("Bloco JSON de vetores Merkle 1..9 ausente na especificação.")
    return json.loads(match.group(1))


def validate_aaca_f01_canonical_spec(spec_text: str) -> list[str]:
    """Valida a integridade normativa completa de AACA-F0.1-CANONICAL.md."""
    violations: list[str] = []

    # 1. Ausência absoluta de placeholders
    for name, pattern in PLACEHOLDER_PATTERNS:
        if pattern.search(spec_text):
            violations.append(f"placeholder proibido detectado: {name}")

    # 2. Prontidão e separação epistêmica
    required_epistemic = (
        "READY_FOR_IMPLEMENTATION",
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "AACA-F0.1",
        "v2.2.16-R4",
    )
    for token in required_epistemic:
        if token not in spec_text:
            violations.append(f"marcador epistêmico/versão ausente: {token}")

    # 3. Tabelas de estados Q/R
    for state in (
        "UNRESERVED",
        "RESERVED",
        "CONFIRMED",
        "ABANDONED",
        "PENDING",
        "RESOLVED",
        "REJECTED",
        "RECONCILED",
    ):
        if f"`{state}`" not in spec_text:
            violations.append(f"estado normativo Q/R ausente: {state}")

    # 4. Cobertura integral dos blocos B22..B28
    for block_num in range(22, 29):
        block_id = f"B{block_num}"
        if f"Bloco {block_id}" not in spec_text:
            violations.append(f"seção normativa ausente: Bloco {block_id}")

    # 5. B22: matriz exaustiva P1..P13, fechamento decimal->binary64 e limites agregados
    for idx in range(1, 14):
        if f"| `P{idx}` |" not in spec_text:
            violations.append(f"predicado B22 ausente na matriz: P{idx}")
    for token in (
        "binary64",
        "RFC 8785",
        "-0.0",
        "MAX_PAYLOAD_BYTES",
        "MAX_JSON_DEPTH",
        "MAX_OBJECT_KEYS",
        "MAX_ARRAY_ELEMENTS",
        "MAX_STRING_BYTES",
        "MAX_TOTAL_NODES",
    ):
        if token not in spec_text:
            violations.append(f"requisito numérico/limite B22 ausente: {token}")

    # 6. B23: SQLite WAL + synchronous=FULL + idempotency_key antes de RESERVED
    for token in (
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = FULL;",
        "BEGIN IMMEDIATE",
        "Confirm(",
        "Abandon(",
        "ERR_IDEMPOTENCY_CONFLICT",
        "ERR_INVALID_STATE_TRANSITION",
    ):
        if token not in spec_text:
            violations.append(f"requisito B23 ausente: {token}")

    confirm_idx = spec_text.find("FUNC Confirm(")
    if confirm_idx == -1:
        violations.append("pseudocódigo normativo FUNC Confirm() ausente em B23")
    else:
        confirm_slice = spec_text[confirm_idx : confirm_idx + 1400]
        idem_pos = confirm_slice.find("FROM idempotency_log")
        reserved_pos = confirm_slice.find("row.state != 'RESERVED'")
        if idem_pos == -1 or reserved_pos == -1 or idem_pos >= reserved_pos:
            violations.append(
                "B23 violado: consulta a idempotency_log deve preceder checagem de estado RESERVED"
            )

    # 7. B24: CauseResolutionEvent / TC-236 com resolved_index > introduced_index estrito
    for token in (
        "CauseResolutionEvent",
        "TC-236",
        "resolved_index > introduced_index",
        "resolved_index == introduced_index",
        "ERR_CAUSE_RESOLUTION_ORDER",
    ):
        if token not in spec_text:
            violations.append(f"requisito B24 ausente: {token}")

    # 8. B25: algoritmo iterativo RFC 9162 §2.1.4.2 + domain separation 0x00/0x01 + vetores 1..9
    for token in (
        "RFC 9162 §2.1.4.2",
        "0x00",
        "0x01",
        "def reconstruct_iterative(",
        EMPTY_MERKLE_ROOT_SHA256,
    ):
        if token not in spec_text:
            violations.append(f"requisito B25 ausente: {token}")

    rec_fn_start = spec_text.find("def reconstruct_iterative(")
    if rec_fn_start != -1:
        rec_fn_body = spec_text[
            rec_fn_start + len("def reconstruct_iterative(") : rec_fn_start + 900
        ]
        rec_fn_end = rec_fn_body.find("```")
        if rec_fn_end != -1:
            rec_fn_body = rec_fn_body[:rec_fn_end]
        if "reconstruct_iterative(" in rec_fn_body:
            violations.append("B25 violado: reconstruct_iterative não pode ser recursivo")

    try:
        payload = extract_merkle_vectors_payload(spec_text)
        vectors = payload.get("vectors", [])
        if [v.get("id") for v in vectors] != list(range(1, 10)):
            violations.append("B25 violado: vetores Merkle devem cobrir exatamente ids 1..9")
        if [v.get("tree_size") for v in vectors] != list(range(1, 10)):
            violations.append("B25 violado: vetores Merkle devem cobrir tree_size 1..9")
        for vec in vectors:
            leaf_bytes = vec["leaf_utf8"].encode("utf-8")
            computed_leaf = _hash_leaf(leaf_bytes)
            if computed_leaf.hex() != vec["leaf_hash"]:
                violations.append(f"B25 vetor {vec['id']}: leaf_hash divergente")
            reconstructed = reconstruct_rfc9162_iterative(
                bytes.fromhex(vec["leaf_hash"]),
                vec["leaf_index"],
                vec["tree_size"],
                [bytes.fromhex(node) for node in vec["audit_path"]],
            )
            if reconstructed.hex() != vec["expected_root"]:
                violations.append(f"B25 vetor {vec['id']}: raiz reconstruída divergente")
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        violations.append(f"B25 falha ao validar vetores Merkle 1..9: {exc}")

    # 9. B26: framing binário inequívoco de ResultDigestInput e TransitionDigestInput
    for token in (
        "ResultDigestInput",
        "TransitionDigestInput",
        "AACA-F0.1:RESULT_DIGEST:v1\\x00",
        "AACA-F0.1:TRANSITION_DIGEST:v1\\x00",
        "LP32(",
        "u32_be(",
        "u64_be(",
    ):
        if token not in spec_text:
            violations.append(f"requisito B26 ausente: {token}")

    # 10. B27: Unicode 15.0.0 NFC -> JCS e SHA-256 verificado de NormalizationTest.txt
    for token in (
        "Unicode 15.0.0",
        "NormalizationTest.txt",
        UNICODE_15_0_0_NORMALIZATION_TEST_SHA256,
    ):
        if token not in spec_text:
            violations.append(f"requisito B27 ausente: {token}")

    # 11. B28: disciplina epistêmica AACA
    for token in ("AACA-I9", "AACA-I12"):
        if token not in spec_text:
            violations.append(f"requisito B28 ausente: {token}")

    return violations


def test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28() -> None:
    """Teste consumidor obrigatório: falha se qualquer bloco B22–B28 ou digest for removido."""
    assert SPEC_PATH.is_file(), f"Especificação canônica ausente: {SPEC_PATH}"
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_aaca_f01_canonical_spec(spec_text)
    assert violations == [], "Violações normativas em AACA-F0.1-CANONICAL.md:\n" + "\n".join(
        violations
    )


MUTATION_CASES: tuple[tuple[str, str], ...] = (
    ("Bloco B22", "Bloco REMOVIDO"),
    ("Bloco B23", "Bloco REMOVIDO"),
    ("Bloco B24", "Bloco REMOVIDO"),
    ("Bloco B25", "Bloco REMOVIDO"),
    ("Bloco B26", "Bloco REMOVIDO"),
    ("Bloco B27", "Bloco REMOVIDO"),
    ("Bloco B28", "Bloco REMOVIDO"),
    ("| `P13` |", "| `REMOVIDO` |"),
    ("resolved_index > introduced_index", "resolved_index >= introduced_index"),
    ("def reconstruct_iterative(", "def reconstruct_recursive("),
    (UNICODE_15_0_0_NORMALIZATION_TEST_SHA256, "f2e5f7c..."),
)


def _assert_raises_value_error(pattern: str, fn, *args) -> None:
    try:
        fn(*args)
    except ValueError as exc:
        if pattern not in str(exc):
            raise AssertionError(
                f"ValueError esperado contendo {pattern!r}, recebido: {exc}"
            ) from exc
        return
    raise AssertionError(f"Era esperado ValueError({pattern!r}), mas nenhuma exceção ocorreu.")


def test_b25_merkle_vectors_1_to_9_verify_cryptographically_and_reject_tampering() -> None:
    """Valida cruzadamente todos os 9 vetores RFC 9162 §2.1.4.2 e casos negativos fail-closed."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    payload = extract_merkle_vectors_payload(spec_text)
    assert payload["empty_root"] == EMPTY_MERKLE_ROOT_SHA256
    assert payload["leaf_prefix_hex"] == "00"
    assert payload["node_prefix_hex"] == "01"

    all_leaves = [f"aaca-f01-leaf-{i}".encode("ascii") for i in range(9)]
    for vec in payload["vectors"]:
        tree_size = vec["tree_size"]
        expected_mth = _mth_reference(all_leaves[:tree_size]).hex()
        assert vec["expected_root"] == expected_mth
        reconstructed = reconstruct_rfc9162_iterative(
            bytes.fromhex(vec["leaf_hash"]),
            vec["leaf_index"],
            tree_size,
            [bytes.fromhex(node) for node in vec["audit_path"]],
        )
        assert reconstructed.hex() == expected_mth

    # Casos negativos fail-closed do algoritmo iterativo RFC 9162 §2.1.4.2
    vec8 = payload["vectors"][7]
    leaf8 = bytes.fromhex(vec8["leaf_hash"])
    path8 = [bytes.fromhex(node) for node in vec8["audit_path"]]

    _assert_raises_value_error(
        "ERR_B25_INVALID_INDEX", reconstruct_rfc9162_iterative, leaf8, 8, 8, path8
    )
    _assert_raises_value_error(
        "ERR_B25_INCOMPLETE_PATH",
        reconstruct_rfc9162_iterative,
        leaf8,
        vec8["leaf_index"],
        8,
        path8[:-1],
    )
    _assert_raises_value_error(
        "ERR_B25_EXTRA_PATH_NODES",
        reconstruct_rfc9162_iterative,
        leaf8,
        vec8["leaf_index"],
        8,
        [*path8, b"\xaa" * 32],
    )

    tampered_path = [bytes([path8[0][0] ^ 0xFF]) + path8[0][1:], *path8[1:]]
    tampered_root = reconstruct_rfc9162_iterative(leaf8, vec8["leaf_index"], 8, tampered_path)
    assert tampered_root.hex() != vec8["expected_root"]


def test_validator_fails_closed_when_normative_requirement_mutated() -> None:
    """Garante que o validador falha imediatamente sob remoção ou injeção de placeholder."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    for target, replacement in MUTATION_CASES:
        assert target in spec_text, f"Alvo de mutação ausente: {target!r}"
        mutated = spec_text.replace(target, replacement)
        violations = validate_aaca_f01_canonical_spec(mutated)
        assert violations, f"Validador deveria falhar ao substituir {target!r} por {replacement!r}"


class TestAacaF01CanonicalSpec(unittest.TestCase):
    """Compatibilidade com descoberta padrão `python3 -m unittest discover -s scripts/tests`."""

    def test_canonical_spec_integrity(self) -> None:
        test_aaca_f01_canonical_has_no_placeholders_and_covers_b22_to_b28()

    def test_merkle_vectors_1_to_9(self) -> None:
        test_b25_merkle_vectors_1_to_9_verify_cryptographically_and_reject_tampering()

    def test_mutation_fail_closed(self) -> None:
        test_validator_fails_closed_when_normative_requirement_mutated()


if __name__ == "__main__":
    unittest.main()
